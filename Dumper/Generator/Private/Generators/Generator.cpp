
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <cstdint>
#include <ctime>
#include <iomanip>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "Generators/Generator.h"
#include "Generators/CppGenerator.h"
#include "Managers/StructManager.h"
#include "Managers/EnumManager.h"
#include "Managers/MemberManager.h"
#include "Managers/PackageManager.h"

#include "HashStringTable.h"
#include "Utils.h"
#include "Menu/Logger.h"
#include "Unreal/NameArray.h"

inline void InitSettings()
{
	Settings::InitWeakObjectPtrSettings();
	Settings::InitLargeWorldCoordinateSettings();

	Settings::InitObjectPtrPropertySettings();
	Settings::InitArrayDimSizeSettings();
}

/* Scan __TEXT for the first IDA pattern that hits, ADRL-decode at hit+step,
 * and return the result as an imagebase-relative offset (the form
 * ObjectArray::Init / FName::Init expect). Returns 0 on failure.
 *
 * Lifted straight from Mj0x's UEGameProfile GetNamesPtr / GetGUObjectArrayPtr
 * idiom — paste a vector of {ida_pattern, step} pairs and call. */
static int32 gPUBGGNameFuncRVA = 0;

static uintptr_t ResolveARM64BL(uintptr_t Addr)
{
	if (!Addr) return 0;
	const uint32_t Insn = *reinterpret_cast<const uint32_t*>(Addr);
	if ((Insn & 0xFC000000u) != 0x94000000u)
		return 0;
	const int32_t Imm26 = (static_cast<int32_t>(Insn) << 6) >> 6;
	return Addr + (static_cast<intptr_t>(Imm26) << 2);
}

static int32 FindOffsetByIDAPatterns(std::initializer_list<std::pair<const char*, int>> Patterns, const char* Label, const char* ModuleName = nullptr, uintptr_t* OutHit = nullptr)
{
	const auto [ImageBase, ImageSize, Header, Slide] = GetImageBaseAndSize(ModuleName);
	if (!ImageBase) { LogError("FindOffsetByIDAPatterns[%s]: module not found", Label); return 0; }

	int Idx = 0;
	for (const auto& [Pattern, Step] : Patterns)
	{
		++Idx;
		uintptr_t Hit = reinterpret_cast<uintptr_t>(FindPattern(Pattern, "__TEXT", 0));
		if (!Hit) continue;

		uintptr_t Resolved = ASMUtils::ResolveADRL(Hit + Step);
		if (!Resolved || Resolved < ImageBase || Resolved >= (ImageBase + ImageSize)) continue;

		if (OutHit) *OutHit = Hit;
		const int32 Offset = static_cast<int32>(Resolved - ImageBase);
		LogInfo("FindOffsetByIDAPatterns[%s]: pattern #%d hit @ +0x%lX -> 0x%X", Label, Idx, Hit - ImageBase, Offset);
		return Offset;
	}
	LogError("FindOffsetByIDAPatterns[%s]: no pattern matched", Label);
	return 0;
}


bool Generator::InitEngineCore()
{
	LogInfo("Initializing Engine Core...");

	/* ------------------------------------------------------------------
	 * PUBG Mobile (UE 4.18, fixed TUObjectArray) detection.
	 * Patterns/resolution taken from Mj0x's iOS_UEDumper PUBG profile.
	 * ------------------------------------------------------------------ */
	const int32 PUBGGObjectsOff = FindOffsetByIDAPatterns({
		{"80 B9 ? ? ? ? ? ? ? 91 ? ? 40 F9 ? 03 80 52", 2},
	}, "PUBG GObjects");

	uintptr_t GNamesHit = 0;
	const int32 PUBGGNamesOff = FindOffsetByIDAPatterns({
		{"ff c3 01 91 c0 03 5f d6 ? ? ? ? ? ? ? 91 ? ? ? 94 ? ? ? 34 ff ? ? ? ? ? ? ? ? ? ? 91", 0x1c},
	}, "PUBG GNames", nullptr, &GNamesHit);

	if (GNamesHit != 0)
	{
		const auto [ImageBase, ImageSize, Header, Slide] = GetImageBaseAndSize(nullptr);
		const uintptr_t BLTarget = ResolveARM64BL(GNamesHit + 0x10);
		if (BLTarget && BLTarget >= ImageBase && BLTarget < (ImageBase + ImageSize))
		{
			gPUBGGNameFuncRVA = static_cast<int32>(BLTarget - ImageBase);
			Off::InSDK::NameArray::GNameFunc = gPUBGGNameFuncRVA;
			LogInfo("PUBG gNameaddr: RVA=0x%X (IDA=0x%lX)", gPUBGGNameFuncRVA, static_cast<uintptr_t>(0x100000000ULL + gPUBGGNameFuncRVA));
		}
	}
	if (PUBGGNamesOff != 0)
		Off::InSDK::NameArray::GNameData = PUBGGNamesOff;

	Settings::Internal::bIsPUBGProfile = (PUBGGObjectsOff != 0 || PUBGGNamesOff != 0);
	if (Settings::Internal::bIsPUBGProfile)
		LogInfo("PUBG Mobile profile active (GObjects=%s, GNames=%s)",
			PUBGGObjectsOff != 0 ? "yes" : "no", PUBGGNamesOff != 0 ? "yes" : "no");

	if (PUBGGObjectsOff != 0)
	{
		/* The ADRP+ADD resolves to FUObjectArray; ObjObjects sits at +0x10.
		 * UE <= 4.19 uses a flat (non-chunked) TUObjectArray relative to it:
		 *   TUObjectArray.Objects      = +0x00  (FUObjectItem*)
		 *   TUObjectArray.MaxElements  = +0x08
		 *   TUObjectArray.NumElements  = +0x0C */
		const int32 PUBGObjObjectsOff = PUBGGObjectsOff + 0x10;

		const FFixedUObjectArrayLayout PUBGLayout
		{
			.ObjectsOffset    = 0x0,
			.MaxObjectsOffset = 0x8,
			.NumObjectsOffset = 0xC,
		};

		LogInfo("Detected PUBG Mobile GObjects (FUObjectArray+0x10) at 0x%X (fixed TUObjectArray)", PUBGObjObjectsOff);
		ObjectArray::Init(PUBGObjObjectsOff, PUBGLayout, Settings::General::DefaultModuleName);
	}
	else
	{
		ObjectArray::Init();
	}

	if (ObjectArray::DEBUGGetGObjects() == nullptr)
	{
		LogError("Dump aborted: GObjects (global object array) was not found. "
		         "This game/version is not supported by the current auto-scan.");
		return false;
	}

	const int32 NumObjects = ObjectArray::Num();
	LogInfo("GObjects NumElements: %d", NumObjects);
	if (NumObjects <= 0 || NumObjects > 0x400000)
	{
		LogError("Dump aborted: GObjects looks invalid (NumElements=%d). "
		         "Wait until the game is fully loaded, then press Start Dump again.", NumObjects);
		return false;
	}

	/* Per-game FName decryption hooks. Install BEFORE FName::Init.
	 * Pick whichever match the target game; unused hooks default to identity.
	 *
	 *   (1) Raw FNameEntry-bytes transform — header itself is encrypted.
	 *       Returns a (possibly scratch) entry pointer the reader uses instead.
	 * InitNameEntryDecryption([](uint8_t* Entry) -> uint8_t* {
	 *     // ... bytes-in / bytes-out ...
	 *     return Entry;
	 * });
	 *
	 *   (2) Output std::string transform — DeltaForce. Header is plaintext,
	 *       chars are XOR'd. Runs at the tail of FNameEntry::GetString on the
	 *       already-decoded std::string.
	 * InitNameStringDecryption([](std::string Decoded) -> std::string {
	 *     // ... XOR Decoded chars in-place, see DeltaForce example in ReadMe.md ...
	 *     return Decoded;
	 * });
	 *
	 *   (3) TNameEntryArray pointer chain — PUBG (UE 4.17, bIsNamePool == false):
	 * InitNameArrayDecryption([](uintptr_t Start) -> uintptr_t {
	 *     // ... pointer-chain walk, see PUBG example in ReadMe.md ...
	 *     return Start;
	 * });
	 *
	 *   (4) FNamePool pointer indirection — Valorant (UE 4.23+, bIsNamePool == true):
	 * InitNamePoolDecryption([](uintptr_t Start) -> uintptr_t {
	 *     // ... reassemble pointer from scattered bytes ...
	 *     return Start;
	 * });
	 */

	/* Optional per-game GNames override. Only applied when its signature actually
	 * matches this binary; otherwise we fall back to full auto-detection so the
	 * dumper works on non-NGR games instead of dereferencing garbage. */
	bool bNameInitialized = false;

	/* PUBG Mobile (UE 4.18): GNames is an encrypted TNameEntryArray.
	 * ADRP+ADD resolves to [int32 Header | ptr FirstHop]; walking
	 * Hops = (Header - 100) / 3 yields TNameEntryArray** (the runtime
	 * dereferences once more inside NameArray::TryInit). */
	if (PUBGGNamesOff != 0)
	{
		LogInfo("Detected PUBG Mobile GNames at 0x%X (encrypted TNameEntryArray)", PUBGGNamesOff);

		InitNameArrayDecryption([](uintptr_t RawAddr) -> uintptr_t
		{
			if (!RawAddr || IsBadReadPtr((void*)RawAddr) || IsBadReadPtr((void*)(RawAddr + 8)))
				return 0;

			const int32_t Header = *reinterpret_cast<int32_t*>(RawAddr);
			if (Header < 100) return 0;

			uint32_t Hops = (uint32_t)((Header - 100) / 3);
			if (Hops == 0 || Hops > 16) return 0;

			uint64_t Chain[16]{};
			Chain[Hops - 1] = *reinterpret_cast<int64_t*>(RawAddr + 8);

			while (Hops >= 2)
			{
				const uintptr_t Next = Chain[Hops - 1];
				if (!Next || IsBadReadPtr((void*)Next)) return 0;
				Chain[Hops - 2] = *reinterpret_cast<int64_t*>(Next);
				--Hops;
			}

			return Chain[0]; // TNameEntryArray** — NameArray::TryInit derefs once
		});

		FName::Init(PUBGGNamesOff, FName::EOffsetOverrideType::GNames, false, Settings::General::DefaultModuleName);
		bNameInitialized = FName::IsInitialized();

		if (!bNameInitialized)
		{
			/* Pattern matched but the chain produced an unusable array. Reset
			 * to identity so the generic auto-detection below isn't poisoned
			 * by the PUBG-specific decryption hook. */
			InitNameArrayDecryption([](uintptr_t RawAddr) -> uintptr_t { return RawAddr; });
			LogError("PUBG GNames override failed; falling back to auto-detection");
		}
	}

	if (!bNameInitialized)
	{
		const int32 GNamesOff = FindOffsetByIDAPatterns({
			{"? ? ? ? 29 01 15 91 28 21 08 8B", 0}, // HOK: World / NGR
		}, "GNames");

		if (GNamesOff != 0)
		{
			/* "NGR" is only valid as a module name when that image is actually loaded. */
			const char* const ModuleName = GetModuleBase("NGR") != 0 ? "NGR" : nullptr;
			LogInfo("Applying per-game GNames override at 0x%X (module: %s)", GNamesOff, ModuleName ? ModuleName : "main executable");
			FName::Init(GNamesOff, FName::EOffsetOverrideType::GNames, true, ModuleName);
			bNameInitialized = FName::IsInitialized();
		}
	}

	if (!bNameInitialized)
	{
		LogInfo("No matching GNames override; trying automatic FName/GNames detection...");
		FName::Init(true);
		bNameInitialized = FName::IsInitialized();
	}

	if (!bNameInitialized)
	{
		LogError("Dump aborted: FName/GNames could not be initialized. "
		         "The game is likely encrypted or uses an unsupported FNamePool layout.");
		return false;
	}

	/* PUBG Mobile is UE 4.18: FName is { int32 ComparisonIndex; int32 Number; }.
	 * The generic heuristic in OffsetFinder::InitFNameSettings() reads GObjects[0]
	 * ('None' => both int32s are 0) and would wrongly conclude that the game uses
	 * WITH_CASE_PRESERVING_NAME + FNAME_OUTLINE_NUMBER. */
	if (PUBGGObjectsOff != 0 || PUBGGNamesOff != 0)
	{
		Settings::Internal::bForcedLegacyFNameLayout = true;
		LogInfo("PUBG profile: forcing legacy FName layout (UE <= 4.19)");
	}

	Off::Init();
	PropertySizes::Init();
	Off::InSDK::ProcessEvent::InitPE(); //Must be at this position, relies on offsets initialized in Off::Init()

	Off::InSDK::World::InitGWorld(); //Must be at this position, relies on offsets initialized in Off::Init()

	Off::InSDK::Text::InitTextOffsets(); //Must be at this position, relies on offsets initialized in Off::InitPE()

	InitSettings();
	LogSuccess("Engine Core initialized successfully");
	return true;
}

bool Generator::InitInternal()
{
	LogInfo("Initializing Internal Generator...");

	// Initialize PackageManager with all packages, their names, structs, classes enums, functions and dependencies
	PackageManager::Init();

	// Initialize StructManager with all structs and their names
	StructManager::Init();

	// Initialize EnumManager with all enums and their names
	EnumManager::Init();

	// Initialized all Member-Name collisions
	MemberManager::Init();

	// Post-Initialize PackageManager after StructManager has been initialized. 'PostInit()' handles Cyclic-Dependencies detection
	PackageManager::PostInit();

	LogSuccess("Internal Generator initialized successfully");
	return true;
}

bool Generator::SetupDumperFolder()
{
	try
	{
		/* PUBG mirrors the layout produced by SDKGen: a stable "SDKGen" root
		 * that contains Offsets.txt / LastStatus.txt / BootLog.txt and a
		 * "<Game>_(v<Version>)_64Bit" per-game folder.  Other games keep the
		 * historical "<Version>-<Game>" root. */
		std::string FolderName = Settings::Internal::bIsPUBGProfile
			? std::string("SDKGen")
			: (Settings::Generator::GameVersion + '-' + Settings::Generator::GameName);

		FileNameHelper::MakeValidFileName(FolderName);

		DumperFolder = fs::path(Settings::Generator::SDKGenerationPath) / "Documents" / FolderName;

		if (fs::exists(DumperFolder))
		{
			fs::path Old = DumperFolder.generic_string() + "_OLD";

			fs::remove_all(Old);

			fs::rename(DumperFolder, Old);
		}

		fs::create_directories(DumperFolder);
	}
	catch (const std::filesystem::filesystem_error& fe)
	{
		LogError("Could not create required folders! Info: %s", fe.what());
		return false;
	}

	LogSuccess("Dumper folder created: %s", DumperFolder.string().c_str());
	return true;
}

bool Generator::SetupFolders(std::string& FolderName, fs::path& OutFolder)
{
	fs::path Dummy;
	std::string EmptyName = "";
	return SetupFolders(FolderName, OutFolder, EmptyName, Dummy);
}

bool Generator::SetupFolders(std::string& FolderName, fs::path& OutFolder, std::string& SubfolderName, fs::path& OutSubFolder)
{
	FileNameHelper::MakeValidFileName(FolderName);
	FileNameHelper::MakeValidFileName(SubfolderName);

	try
	{
		OutFolder = DumperFolder / FolderName;
		OutSubFolder = OutFolder / SubfolderName;

		if (fs::exists(OutFolder))
		{
			fs::path Old = OutFolder.generic_string() + "_OLD";

			fs::remove_all(Old);

			fs::rename(OutFolder, Old);
		}

		fs::create_directories(OutFolder);

		if (!SubfolderName.empty())
			fs::create_directories(OutSubFolder);
	}
	catch (const std::filesystem::filesystem_error& fe)
	{
		LogError("Could not create required folders! Info: %s", fe.what());
		return false;
	}

	return true;
}


// iOS port: stub. Upstream emits a Metadata.json describing editor-only properties.
// The iOS port doesn't yet expose Off::FField::EditorOnlyMetadata; skipping for KISS.
void DumpEditorOnlyMetadata(const fs::path& /*DumperFolder*/)
{
}

/* Emit a single-header summary of every offset Dumper-7 discovered + the runtime
 * pointers that drive the SDK. Consumed by external tooling (iOS_UEDumper-style
 * profiles, debug helpers) that wants Dumper-7's results without parsing the full
 * Cpp SDK. Mirrors the layout of iOS_UEDumper's UE_Offsets struct. */
void DumpUEOffsetsHeader(const fs::path& DumperFolder)
{
	const fs::path OutPath = DumperFolder / "UEOffsets.hpp";
	std::ofstream Out(OutPath);
	if (!Out)
	{
		LogError("DumpUEOffsetsHeader: failed to open %s", OutPath.string().c_str());
		return;
	}

	const uintptr_t ImageBase = GetModuleBase();
	auto Addr = [ImageBase](uintptr_t off) { return off ? ImageBase + off : 0; };

	/* Live pointers where possible.  Off::InSDK::NameArray::GNames is the
	 * address of the GNames global (which may be encrypted on PUBG), while
	 * NameArray::DEBUGGetGNames() returns the decrypted TNameEntryArray*. */
	const uintptr_t LiveNames = reinterpret_cast<uintptr_t>(NameArray::DEBUGGetGNames());
	const uintptr_t LiveObjects = reinterpret_cast<uintptr_t>(ObjectArray::DEBUGGetGObjects());
	const uintptr_t NamesPtr = LiveNames ? LiveNames : Addr(Off::InSDK::NameArray::GNames);
	const uintptr_t ObjectsInner = LiveObjects ? LiveObjects : Addr(Off::InSDK::ObjArray::GObjects);
	/* Fixed (UE <= 4.19) layouts expose the inner TUObjectArray at
	 * FUObjectArray+0x10.  Chunked layouts are already scanned from their
	 * own base, so keep GObjects as-is there. */
	const uintptr_t ObjectsBase = ObjectsInner
		? (Off::FUObjectArray::bIsChunked ? ObjectsInner : ObjectsInner - 0x10)
		: 0;
	const uintptr_t WorldPtr = Addr(Off::InSDK::World::GWorld);

	Out << "#pragma once\n";
	Out << "// Auto-generated by Dumper-7 (iOS port).\n";
	Out << "// All offsets discovered for the target game by OffsetFinder + InitPE + InitGWorld.\n\n";
	Out << "#include <cstdint>\n\n";
	Out << "namespace UEOffsets\n{\n\n";

	Out << "namespace Config\n{\n";
	Out << "    constexpr bool isUsingCasePreservingName = " << (Settings::Internal::bUseCasePreservingName ? "true" : "false") << ";\n";
	Out << "    constexpr bool IsUsingFNamePool          = " << (Settings::Internal::bUseNamePool ? "true" : "false") << ";\n";
	Out << "    constexpr bool isUsingOutlineNumberName  = " << (Settings::Internal::bUseOutlineNumberName ? "true" : "false") << ";\n";
	Out << "}\n\n";

	Out << std::hex << std::showbase;

	Out << "namespace FName\n{\n";
	Out << "    constexpr uintptr_t ComparisonIndex = " << Off::FName::CompIdx << ";\n";
	Out << "    constexpr uintptr_t Number          = " << Off::FName::Number << ";\n";
	Out << "    constexpr uintptr_t DisplayIndex    = " << (Settings::Internal::bUseCasePreservingName ? Off::FName::CompIdx + 4 : 0) << ";\n";
	Out << "    constexpr uintptr_t Size            = " << Off::InSDK::Name::FNameSize << ";\n";
	Out << "}\n\n";

	Out << "namespace FNamePool\n{\n";
	Out << std::dec;
	Out << "    constexpr int32_t  Stride       = " << Off::InSDK::NameArray::FNameEntryStride << ";\n";
	Out << "    constexpr int32_t  BlocksBit    = " << Off::InSDK::NameArray::FNamePoolBlockOffsetBits << ";\n";
	Out << std::hex << std::showbase;
	Out << "    constexpr uintptr_t BlocksOff   = " << Off::NameArray::ChunksStart << ";\n";
	Out << "}\n\n";

	Out << "namespace FNamePoolEntry\n{\n";
	Out << "    constexpr uintptr_t Header = " << Off::FNameEntry::NamePool::HeaderOffset << ";\n";
	Out << "    constexpr uintptr_t Name   = " << Off::FNameEntry::NamePool::StringOffset << ";\n";
	Out << "}\n\n";

	Out << "namespace FUObjectArray\n{\n";
	Out << "    // Off::InSDK::ObjArray::GObjects points at the ObjObjects sub-struct.\n";
	Out << "    constexpr uintptr_t ObjObjects = " << 0 << ";\n";
	Out << "}\n\n";

	Out << "namespace TUObjectArray\n{\n";
	if (Off::FUObjectArray::bIsChunked)
	{
		Out << "    constexpr uintptr_t Objects             = " << Off::FUObjectArray::ChunkedFixedLayout.ObjectsOffset << ";\n";
		Out << "    constexpr uintptr_t NumElements         = " << Off::FUObjectArray::ChunkedFixedLayout.NumElementsOffset << ";\n";
		Out << "    constexpr uintptr_t NumElementsPerChunk = " << Off::InSDK::ObjArray::ChunkSize << ";\n";
	}
	else
	{
		Out << "    constexpr uintptr_t Objects             = " << Off::FUObjectArray::FixedLayout.ObjectsOffset << ";\n";
		Out << "    constexpr uintptr_t NumElements         = " << Off::FUObjectArray::FixedLayout.NumObjectsOffset << ";\n";
		Out << "    constexpr uintptr_t NumElementsPerChunk = 0;\n";
	}
	Out << "}\n\n";

	Out << "namespace FUObjectItem\n{\n";
	Out << "    constexpr uintptr_t Object = " << Off::InSDK::ObjArray::FUObjectItemInitialOffset << ";\n";
	Out << "    constexpr uintptr_t Size   = " << Off::InSDK::ObjArray::FUObjectItemSize << ";\n";
	Out << "}\n\n";

	Out << "namespace UObject\n{\n";
	Out << "    constexpr uintptr_t Vft           = " << Off::UObject::Vft << ";\n";
	Out << "    constexpr uintptr_t ObjectFlags   = " << Off::UObject::Flags << ";\n";
	Out << "    constexpr uintptr_t InternalIndex = " << Off::UObject::Index << ";\n";
	Out << "    constexpr uintptr_t ClassPrivate  = " << Off::UObject::Class << ";\n";
	Out << "    constexpr uintptr_t NamePrivate   = " << Off::UObject::Name << ";\n";
	Out << "    constexpr uintptr_t OuterPrivate  = " << Off::UObject::Outer << ";\n";
	Out << "}\n\n";

	Out << "namespace UField\n{\n";
	Out << "    constexpr uintptr_t Next = " << Off::UField::Next << ";\n";
	Out << "}\n\n";

	Out << "namespace UEnum\n{\n";
	Out << "    constexpr uintptr_t Names = " << Off::UEnum::Names << ";\n";
	Out << "}\n\n";

	Out << "namespace UStruct\n{\n";
	Out << "    constexpr uintptr_t SuperStruct     = " << Off::UStruct::SuperStruct << ";\n";
	Out << "    constexpr uintptr_t Children        = " << Off::UStruct::Children << ";\n";
	Out << "    constexpr uintptr_t ChildProperties = " << Off::UStruct::ChildProperties << ";\n";
	Out << "    constexpr uintptr_t PropertiesSize  = " << Off::UStruct::Size << ";\n";
	Out << "    constexpr uintptr_t MinAlignment    = " << Off::UStruct::MinAlignment << ";\n";
	Out << "    // -1 if not present in this build (StructBaseChain enables a faster IsA path).\n";
	Out << "    constexpr int32_t  StructBaseChain  = " << std::dec << Off::UStruct::StructBaseChain << std::hex << std::showbase << ";\n";
	Out << "}\n\n";

	Out << "namespace UFunction\n{\n";
	Out << "    constexpr uintptr_t EFunctionFlags = " << Off::UFunction::FunctionFlags << ";\n";
	Out << "    constexpr uintptr_t Func           = " << Off::UFunction::ExecFunction << ";\n";
	Out << "    // NumParams / ParamSize: not exposed by Dumper-7 (derived by walking Children).\n";
	Out << "}\n\n";

	Out << "namespace UClass\n{\n";
	Out << "    constexpr uintptr_t CastFlags             = " << Off::UClass::CastFlags << ";\n";
	Out << "    constexpr uintptr_t ClassDefaultObject    = " << Off::UClass::ClassDefaultObject << ";\n";
	Out << "    constexpr uintptr_t ImplementedInterfaces = " << Off::UClass::ImplementedInterfaces << ";\n";
	Out << "}\n\n";

	if (Settings::Internal::bUseFProperty)
	{
		Out << "namespace FField\n{\n";
		Out << "    constexpr uintptr_t Vft          = " << Off::FField::Vft << ";\n";
		Out << "    constexpr uintptr_t ClassPrivate = " << Off::FField::Class << ";\n";
		Out << "    constexpr uintptr_t Owner        = " << Off::FField::Owner << ";\n";
		Out << "    constexpr uintptr_t Next         = " << Off::FField::Next << ";\n";
		Out << "    constexpr uintptr_t NamePrivate  = " << Off::FField::Name << ";\n";
		Out << "    constexpr uintptr_t FlagsPrivate = " << Off::FField::Flags << ";\n";
		Out << "    // -1 if not present (editor-only builds expose extra metadata).\n";
		Out << "    constexpr int32_t  EditorOnlyMetadata = " << std::dec << Off::FField::EditorOnlyMetadata << std::hex << std::showbase << ";\n";
		Out << "}\n\n";

		Out << "namespace FFieldClass\n{\n";
		Out << "    constexpr uintptr_t Name       = " << Off::FFieldClass::Name << ";\n";
		Out << "    constexpr uintptr_t Id         = " << Off::FFieldClass::Id << ";\n";
		Out << "    constexpr uintptr_t CastFlags  = " << Off::FFieldClass::CastFlags << ";\n";
		Out << "    constexpr uintptr_t ClassFlags = " << Off::FFieldClass::ClassFlags << ";\n";
		Out << "    constexpr uintptr_t SuperClass = " << Off::FFieldClass::SuperClass << ";\n";
		Out << "}\n\n";

		Out << "namespace FProperty\n{\n";
		Out << "    constexpr uintptr_t ArrayDim        = " << Off::Property::ArrayDim << ";\n";
		Out << "    constexpr uintptr_t ElementSize     = " << Off::Property::ElementSize << ";\n";
		Out << "    constexpr uintptr_t PropertyFlags   = " << Off::Property::PropertyFlags << ";\n";
		Out << "    constexpr uintptr_t Offset_Internal = " << Off::Property::Offset_Internal << ";\n";
		Out << "    constexpr uintptr_t Size            = " << Off::InSDK::Properties::PropertySize << ";\n";
		Out << "}\n\n";
	}
	else
	{
		Out << "namespace UProperty\n{\n";
		Out << "    constexpr uintptr_t ArrayDim        = " << Off::Property::ArrayDim << ";\n";
		Out << "    constexpr uintptr_t ElementSize     = " << Off::Property::ElementSize << ";\n";
		Out << "    constexpr uintptr_t PropertyFlags   = " << Off::Property::PropertyFlags << ";\n";
		Out << "    constexpr uintptr_t Offset_Internal = " << Off::Property::Offset_Internal << ";\n";
		Out << "    constexpr uintptr_t Size            = " << Off::InSDK::Properties::PropertySize << ";\n";
		Out << "}\n\n";
	}

	/* Per-property-type subclass offsets. All sub-offsets are relative to the property
	 * base (UProperty or FProperty depending on UE version). */
	Out << "namespace ByteProperty       { constexpr uintptr_t Enum               = " << Off::ByteProperty::Enum << "; }\n";
	Out << "namespace BoolProperty       { constexpr uintptr_t Base               = " << Off::BoolProperty::Base << "; }\n";
	Out << "namespace ObjectProperty     { constexpr uintptr_t PropertyClass      = " << Off::ObjectProperty::PropertyClass << "; }\n";
	Out << "namespace ClassProperty      { constexpr uintptr_t MetaClass          = " << Off::ClassProperty::MetaClass << "; }\n";
	Out << "namespace StructProperty     { constexpr uintptr_t Struct             = " << Off::StructProperty::Struct << "; }\n";
	Out << "namespace ArrayProperty      { constexpr uintptr_t Inner              = " << Off::ArrayProperty::Inner << "; }\n";
	Out << "namespace DelegateProperty   { constexpr uintptr_t SignatureFunction  = " << Off::DelegateProperty::SignatureFunction << "; }\n";
	Out << "namespace MapProperty        { constexpr uintptr_t Base               = " << Off::MapProperty::Base << "; }\n";
	Out << "namespace SetProperty        { constexpr uintptr_t ElementProp        = " << Off::SetProperty::ElementProp << "; }\n";
	Out << "namespace EnumProperty       { constexpr uintptr_t Base               = " << Off::EnumProperty::Base << "; }\n";
	Out << "namespace FieldPathProperty  { constexpr uintptr_t FieldClass         = " << Off::FieldPathProperty::FieldClass << "; }\n";
	Out << "namespace OptionalProperty   { constexpr uintptr_t ValueProperty      = " << Off::OptionalProperty::ValueProperty << "; }\n\n";

	/* Property sizes that vary by UE version / compiler. */
	Out << "namespace PropertySizes\n{\n";
	Out << "    constexpr int32_t DelegateProperty               = " << std::dec << PropertySizes::DelegateProperty << ";\n";
	Out << "    constexpr int32_t FieldPathProperty              = " << PropertySizes::FieldPathProperty << ";\n";
	Out << "    constexpr int32_t MulticastInlineDelegateProperty = " << PropertySizes::MulticastInlineDelegateProperty << ";\n";
	Out << "}\n\n";
	Out << std::hex << std::showbase;

	/* FName resolution helpers (used by SDK's runtime to call AppendString / GetNameEntryFromName). */
	Out << "namespace FNameResolver\n{\n";
	Out << "    constexpr bool      bUsesAppendString          = " << (Off::InSDK::Name::bIsUsingAppendStringOverToString ? "true" : "false") << ";\n";
	Out << "    constexpr bool      bAppendStringInlined       = " << (Off::InSDK::Name::bIsAppendStringInlinedAndUsed ? "true" : "false") << ";\n";
	Out << "    constexpr uintptr_t AppendNameToString_Offset  = " << Off::InSDK::Name::AppendNameToString << ";\n";
	Out << "    constexpr uintptr_t GetNameEntryFromName_Offset = " << Off::InSDK::Name::GetNameEntryFromName << ";\n";
	Out << "}\n\n";

	/* FText layout (used for FText::ToString in the SDK). */
	Out << "namespace FText\n{\n";
	Out << "    constexpr uintptr_t TextSize                = " << Off::InSDK::Text::TextSize << ";\n";
	Out << "    constexpr uintptr_t TextDatOffset           = " << Off::InSDK::Text::TextDatOffset << ";\n";
	Out << "    constexpr uintptr_t InTextDataStringOffset  = " << Off::InSDK::Text::InTextDataStringOffset << ";\n";
	Out << "}\n\n";

	/* Misc UE class field offsets that the SDK references. */
	Out << "namespace ULevel    { constexpr uintptr_t Actors = " << Off::InSDK::ULevel::Actors << "; }\n";
	Out << "namespace UDataTable { constexpr uintptr_t RowMap = " << Off::InSDK::UDataTable::RowMap << "; }\n\n";

	Out << "}  // namespace UEOffsets\n\n";

	Out << "namespace UEPointers\n{\n";
	Out << "    constexpr uintptr_t Names             = " << NamesPtr << ";\n";
	Out << "    // FUObjectArray base (same value as SDKGen's Offsets.txt 'uobject'\n";
	Out << "    // for legacy/fixed layouts).\n";
	Out << "    constexpr uintptr_t UObjectArray      = " << ObjectsBase << ";\n";
	Out << "    // Inner TUObjectArray (FUObjectArray + 0x10 on UE <= 4.19).\n";
	Out << "    constexpr uintptr_t ObjObjects        = " << ObjectsInner << ";\n";
	Out << "    // 0 when no stable GWorld slot exists; UWorld::GetWorld() then\n";
	Out << "    // falls back to UEngine::GameViewport->World.\n";
	Out << "    constexpr uintptr_t World             = " << WorldPtr << ";\n";
	Out << "    constexpr uintptr_t ProcessEvent      = " << Addr(Off::InSDK::ProcessEvent::PEOffset) << ";\n";
	Out << std::dec;
	Out << "    constexpr int32_t  ProcessEventIndex = " << Off::InSDK::ProcessEvent::PEIndex << ";\n";
	Out << "}\n";

	Out.close();
	LogSuccess("DumpUEOffsetsHeader: wrote %s", OutPath.string().c_str());
}


/* -------------------------------------------------------------------------
 * PUBG Mobile helpers
 * ---------------------------------------------------------------------- */

namespace
{
	enum class EPUBGOffsetKind : uint8_t
	{
		Reflected,  /* exact reflected member resolved from the live dump */
		Candidate,  /* likely member; emitted for verification on the target build */
		VTable,     /* native UFunction slot resolved from the live class vtable */
		Manual,     /* stable struct offset that reflection cannot discover */
	};

	enum class EPUBGResolve : uint8_t
	{
		Member,      /* exact member in the listed class hierarchy */
		DeepMember,  /* member discovered on any class matching Hints */
		VTable,      /* native UFunction -> vtable byte offset */
		Manual,      /* keep Fallback */
	};

	struct PUBGOffsetSpec
	{
		const char* Macro;
		const char* Classes;   /* comma separated UClass names (A/U prefix stripped) */
		const char* Member;
		uint32_t Fallback;
		EPUBGOffsetKind Kind = EPUBGOffsetKind::Reflected;
		const char* Note = nullptr;
		EPUBGResolve Resolve = EPUBGResolve::Member;
		const char* Hints = nullptr;                  /* '|' separated owner-class substrings */
		EClassCastFlags ExpectedType = EClassCastFlags::None;
	};

	/* The macro names/values are the ones used by the common PUBG iOS bases.
	 * Every entry is resolved from the live dump with the deepest strategy that
	 * can identify it: exact member, hinted deep member search (including a
	 * type filter), or native-function vtable scan.  Manual entries are stable
	 * struct offsets that reflection cannot discover.  Fallback is only used
	 * when the live build cannot identify the entry, and is always labelled. */
	const PUBGOffsetSpec GPUBGOffsetSpecs[] =
	{
		{ "kLineOfSightTo",              "Controller",                  "LineOfSightTo",           0x7A8, EPUBGOffsetKind::VTable,
		  "vtable slot of AController::LineOfSightTo", EPUBGResolve::VTable },
		{ "kPersistentLevel",            "World",                       "PersistentLevel",         0x30   },
		{ "kNetDriver",                  "World",                       "NetDriver",               0x38   },
		{ "kServerConnection",           "NetDriver",                   "ServerConnection",        0x78   },
		{ "kPlayerController",           "NetConnection",               "OwningActor",             0x98   },
		{ "klocalPlayerController",      "LocalPlayer",                 "PlayerController",        0x30   },
		{ "kPawn",                       "Controller",                  "Pawn",                    0x4B8  },
		{ "kCharacter",                  "Controller",                  "Character",               0x4C8  },
		{ "kControlRotation",            "Controller",                  "ControlRotation",         0x4E0  },
		{ "kMyTeam",                     "STExtraPlayerState,UAEPlayerState", "TeamID",            0x940  },
		{ "kCameraCache",                "PlayerCameraManager",         "CameraCache",             0x520  },
		{ "kViewTarget",                 "PlayerCameraManager",         "ViewTarget",              0x10A0 },
		{ "kPlayerCameraManager",        "PlayerController",            "PlayerCameraManager",     0x548  },
		{ "kHealth",                     "STExtraCharacter",            "Health",                  0x0E60 },
		{ "kHealthMax",                  "STExtraCharacter",            "HealthMax",               0x0E64 },
		{ "kbDead",                      "STExtraCharacter",            "bDead",                   0x0E7C },
		{ "kbIsGunADS",                  "STExtraCharacter",            "bIsGunADS",               0x1134 },
		{ "kCurrentVehicle",             "STExtraCharacter",            "CurrentVehicle",          0x0EB0 },
		{ "kNearDeatchComponent",        "STExtraBaseCharacter",        "NearDeatchComponent",     0x1C28 },
		{ "kbHidden",                    "Actor",                       "bHidden",                 0x00E8 },
		{ "kRootComponent",              "Actor",                       "RootComponent",           0x0208 },
		{ "kRepMovement",                "Actor",                       "ReplicatedMovement",      0x0110 },
		{ "kPlayerName",                 "UAECharacter",                "PlayerName",              0x0960 },
		{ "kPlayerUID",                  "UAECharacter",                "PlayerUID",               0x0988 },
		{ "kNation",                     "UAECharacter",                "Nation",                  0x0970 },
		{ "kTeamID",                     "UAECharacter",                "TeamID",                  0x0998 },
		{ "kbIsAI",                      "UAECharacter",                "bIsAI",                   0x0A40 },
		{ "kbIsMLAI",                    "UAECharacter",                "bIsMLAI",                 0x0A41 },
		{ "kMesh",                       "Character",                   "Mesh",                    0x0510 },
		{ "kStaticMesh",                 "StaticMeshComponent",         "StaticMesh",              0x08C8 },
		{ "kLastRenderTime",             "PrimitiveComponent",          "LastRenderTime",          0x0430 },
		{ "kVelocity",                   "MovementComponent",           "Velocity",                0x012C },
		{ "kRelativeLocation",           "SceneComponent",              "RelativeLocation",        0x01E4 },
		{ "kRelativeScale3D",            "SceneComponent",              "RelativeScale3D",         0x01FC },
		{ "kComponentVelocity",          "SceneComponent",              "ComponentVelocity",       0x02C0 },
		{ "kNearDeathBreath",            "STExtraBaseCharacter",        "NearDeathBreath",         0x1C40 },
		{ "kbIsWeaponFiring",            "STExtraBaseCharacter",        "bIsWeaponFiring",         0x1840 },
		{ "kWeaponManagerComponent",     "STExtraBaseCharacter",        "WeaponManagerComponent",  0x2628 },
		{ "kPoseState",                  "STExtraBaseCharacter",        "PoseState",               0x1738 },
		{ "kScopeFov",                   "STExtraBaseCharacter",        "ScopeFov",                0x1D3C },
		{ "kCurrentWeaponReplicated",    "WeaponManagerComponent",      "CurrentWeaponReplicated", 0x05E8 },
		{ "kShootWeaponEntityComponent", "STExtraShootWeaponComponent", "ShootWeaponEntityComponent", 0x330 },
		{ "kWeaponId",                   "ShootWeaponEntity",           "WeaponId",                0x01E0 },
		{ "kBulletFireSpeed",            "ShootWeaponEntity",           "BulletFireSpeed",         0x0560 },
		{ "kRecoilKickADS",              "ShootWeaponEntity",           "RecoilKickADS",           0x0CF0 },
		{ "kGameDeviationFactor",        "ShootWeaponEntity",           "GameDeviationFactor",     0x0C2C },
		{ "kShootWeaponComponent",       "STExtraShootWeapon",          "ShootWeaponComponent",    0x0FA0 },
		{ "kShootWeaponEntityComp",      "STExtraShootWeapon",          "ShootWeaponEntityComp",   0x1380 },
		{ "kShootWeaponEffectComp",      "STExtraShootWeapon",          "ShootWeaponEffectComp",   0x1388 },
		{ "kShootMode",                  "STExtraShootWeapon",          "ShootMode",               0x10F9 },
		{ "kVehicleCommon",              "STExtraVehicleBase",          "VehicleCommon",           0x0C08 },
		{ "kHP",                         "VehicleCommonComponent",      "Hp",                      0x0354 },
		{ "kHPMax",                      "VehicleCommonComponent",      "HPMax",                   0x0350 },
		{ "kFuel",                       "VehicleCommonComponent",      "Fuel",                    0x043C },
		{ "kFuelMax",                    "VehicleCommonComponent",      "FuelMax",                 0x0438 },
		{ "kPickUpDataList",             "PickUpListWrapperActor,PickUpDataComponent", "PickUpDataList", 0x08D0 },
		{ "kGoodsID",                    "",                            "",                        0x38, EPUBGOffsetKind::Manual,
		  "legacy box goods-ID offset; FPickUpItemData 0x38 is now OverrideDropGroundLifeSpan in 4.7 (not reflected)", EPUBGResolve::Manual },
		{ "kTableName",                  "BackpackBlueprintUtils",      "ItemTableName",           0x340, EPUBGOffsetKind::Reflected,
		  "backpack item table FString (4.6 was 0x910)" },
		{ "kCurrentStates",              "STExtraCharacter",            "CurrentStates",           0x1058 },
		{ "kFPS",                        "",                            "",                        0x1C4, EPUBGOffsetKind::Manual,
		  "legacy FPS offset kept for base compatibility (not reflected; usually unused)", EPUBGResolve::Manual },
		{ "kBP_MapUIMarkManager_C",      "BP_STExtraPlayerController_C,STExtraPlayerController_C,STExtraPlayerController,PlayerController",
		                                                                "MapUIMarkManager",        0x4270, EPUBGOffsetKind::Candidate,
		  "blueprint component pointer on the player controller", EPUBGResolve::DeepMember,
		  "BP_STExtraPlayerController|STExtraPlayerController|PlayerController",
		  EClassCastFlags::ObjectProperty },
		{ "kpExtraGameState",            "MapUIMarkManager",            "pExtraGameState",         0x0428 },
		{ "kAlivePlayerNum",             "STExtraGameStateBase",        "AlivePlayerNum",          0x0BB4 },
		{ "kPlayerNum",                  "STExtraGameStateBase",        "PlayerNum",               0x0818 },
		{ "kelapsedSeconds",             "GameState",                   "ElapsedTime",             0x04DC },
		{ "kPlayerState",                "Controller",                  "PlayerState",             0x04D0 },
		{ "kKill",                       "UAEPlayerState",              "Kills",                   0x06C8 },
		{ "kTPP",                        "STExtraBaseCharacter,STExtraPlayerCharacter", "ThirdPersonCamera",       0x1C50, EPUBGOffsetKind::Candidate,
		  "third-person camera component on the base character", EPUBGResolve::DeepMember,
		  "STExtraBaseCharacter|STExtraPlayerCharacter|BaseCharacter|Character",
		  EClassCastFlags::ObjectProperty },
		{ "kFPP",                        "STExtraBaseCharacter,STExtraPlayerCharacter", "FPPCamera",               0x1C60, EPUBGOffsetKind::Candidate,
		  "first-person camera component on the base character", EPUBGResolve::DeepMember,
		  "STExtraBaseCharacter|STExtraPlayerCharacter|BaseCharacter|Character",
		  EClassCastFlags::ObjectProperty },
		{ "kGameReplayType",             "UAEPlayerController",         "GameReplayType",          0x0944 },
		{ "kPickUpAnim",                 "STExtraBaseCharacter",        "MainCharAnimClass",       0x1E28, EPUBGOffsetKind::Reflected,
		  nullptr, EPUBGResolve::DeepMember,
		  "STExtraBaseCharacter|STExtraPlayerCharacter|BaseCharacter|Character" },
		{ "kPressingFireBtn",            "STExtraPlayerController",     "bIsPressingFireBtn",      0x33D0 },
		{ "kCurrentReloadWeapon",        "STExtraBaseCharacter",        "CurrentReloadWeapon",     0x2B58 },
		{ "kCachedBulletTrackComponent", "STExtraShootWeapon",          "CachedBulletTrackComponent", 0x0E28 },
		{ "wuhou",                       "SceneComponent",              "RelativeRotation",        0x190  },
		{ "kYaw",                        "PlayerController",            "AddYawInput",             0x888, EPUBGOffsetKind::VTable,
		  "vtable slot of APlayerController::AddYawInput", EPUBGResolve::VTable },
		{ "kRoll",                       "PlayerController",            "AddRollInput",            0x890, EPUBGOffsetKind::VTable,
		  "vtable slot of APlayerController::AddRollInput", EPUBGResolve::VTable },
		{ "kPitch",                      "PlayerController",            "AddPitchInput",           0x880, EPUBGOffsetKind::VTable,
		  "vtable slot of APlayerController::AddPitchInput", EPUBGResolve::VTable },
	};

	std::vector<std::string> SplitClassList(const char* List)
	{
		std::vector<std::string> Out;
		if (!List || !*List)
			return Out;

		std::string_view View(List);
		size_t Start = 0;
		while (Start <= View.size())
		{
			const size_t Comma = View.find(',', Start);
			const size_t End = Comma == std::string_view::npos ? View.size() : Comma;
			std::string Name(View.substr(Start, End - Start));
			if (!Name.empty())
				Out.push_back(std::move(Name));
			if (Comma == std::string_view::npos)
				break;
			Start = Comma + 1;
		}
		return Out;
	}

	bool FindMemberInHierarchy(UEStruct Struct, const std::string& MemberName, UEProperty& OutProperty, std::string& OutOwner)
	{
		for (UEStruct Current = Struct; Current && Current.GetAddress(); )
		{
			if (UEProperty Property = Current.FindMember(MemberName))
			{
				OutProperty = Property;
				OutOwner = Current.GetName();
				return true;
			}

			UEStruct Super = Current.GetSuper();
			if (Super.GetAddress() == Current.GetAddress())
				break;
			Current = Super;
		}
		return false;
	}

	std::vector<std::string> SplitHintList(const char* List)
	{
		std::vector<std::string> Out;
		if (!List || !*List)
			return Out;

		std::string_view View(List);
		size_t Start = 0;
		while (Start <= View.size())
		{
			const size_t Pipe = View.find('|', Start);
			const size_t End = Pipe == std::string_view::npos ? View.size() : Pipe;
			std::string Hint(View.substr(Start, End - Start));
			if (!Hint.empty())
				Out.push_back(str_tolower(std::move(Hint)));
			if (Pipe == std::string_view::npos)
				break;
			Start = Pipe + 1;
		}
		return Out;
	}

	int32 MatchHintRank(const std::string& LowerClassName, const std::vector<std::string>& Hints)
	{
		for (size_t i = 0; i < Hints.size(); ++i)
		{
			if (LowerClassName.find(Hints[i]) != std::string::npos)
				return static_cast<int32>(i);
		}
		return -1;
	}

	bool IsExecutablePointer(uintptr_t Address)
	{
		if (!Address)
			return false;

		const uintptr_t Pointer = Address & 0x0000FFFFFFFFFFFFULL;
		if ((Pointer & 0x3) != 0)
			return false;

		const MachImageInfo Image = GetImageBaseAndSize();
		if (!Image.Header)
			return false;

		uintptr_t CommandPtr = reinterpret_cast<uintptr_t>(Image.Header + 1);
		for (uint32_t i = 0; i < Image.Header->ncmds; ++i)
		{
			const auto* Command = reinterpret_cast<const struct load_command*>(CommandPtr);
			if (Command->cmd == LC_SEGMENT_64)
			{
				const auto* Segment = reinterpret_cast<const struct segment_command_64*>(Command);
				if ((Segment->initprot & VM_PROT_EXECUTE) != 0)
				{
					const uintptr_t Start = Segment->vmaddr + Image.Slide;
					if (Pointer >= Start && Pointer < Start + Segment->vmsize)
						return true;
				}
			}
			CommandPtr += Command->cmdsize;
		}
		return false;
	}

	UEFunction FindFunctionInHierarchy(UEClass Class, const std::string& FunctionName)
	{
		for (UEStruct Current = Class; Current && Current.GetAddress(); )
		{
			for (UEField Field = Current.GetChild(); Field; Field = Field.GetNext())
			{
				if (Field.IsA(EClassCastFlags::Function) && Field.GetName() == FunctionName)
					return Field.Cast<UEFunction>();
			}

			UEStruct Super = Current.GetSuper();
			if (Super.GetAddress() == Current.GetAddress())
				break;
			Current = Super;
		}
		return nullptr;
	}

	uint32_t ScanVTableForPointer(UEClass Class, uintptr_t Function)
	{
		if (!Class || !Function)
			return UINT32_MAX;

		UEObject DefaultObject = Class.GetDefaultObject();
		if (!DefaultObject || !DefaultObject.GetAddress())
			return UINT32_MAX;

		void* VTable = DefaultObject.GetVft();
		if (!VTable || IsBadReadPtr(VTable))
			return UINT32_MAX;

		auto* Slots = reinterpret_cast<uintptr_t*>(VTable);
		const uintptr_t Target = Function & 0x0000FFFFFFFFFFFFULL;
		constexpr int32 MaxSlots = 4096;

		for (int32 Index = 0; Index < MaxSlots; ++Index)
		{
			if (IsBadReadPtr(&Slots[Index]))
				break;

			if ((Slots[Index] & 0x0000FFFFFFFFFFFFULL) == Target)
				return static_cast<uint32_t>(Index * static_cast<int32>(sizeof(void*)));
		}
		return UINT32_MAX;
	}

	/* Native UFUNCTIONs are registered through an exec thunk, so the pointer in
	 * UFunction::ExecFunction is usually not the vtable slot itself.  The thunk
	 * still performs the virtual dispatch, so decode its `load vptr -> load slot
	 * -> blr` chain and return the byte offset of the loaded slot. */
	uint32_t DecodeVTableSlotFromThunk(uintptr_t Function)
	{
		if (!IsExecutablePointer(Function))
			return UINT32_MAX;

		const uint32_t* Code = reinterpret_cast<const uint32_t*>(Function);

		enum ERegisterState : uint8_t { StateNone, StateObject, StateVTable, StateFunction };
		uint8_t State[31] = {};
		uint32_t Slot[31] = {};
		for (uint32_t& Value : Slot)
			Value = UINT32_MAX;
		State[0] = StateObject; /* x0 = Context (the UObject `this`) */

		auto LoadRegister = [&](int32 Destination, int32 Source, uint32_t Offset)
		{
			if (Destination >= 31 || Source >= 31)
				return;

			if (State[Source] == StateObject && Offset == 0)
			{
				/* vptr = *(void**)this */
				State[Destination] = StateVTable;
				Slot[Destination] = 0;
			}
			else if (State[Source] == StateVTable)
			{
				State[Destination] = StateFunction;
				Slot[Destination] = (Slot[Source] == UINT32_MAX ? 0 : Slot[Source]) + Offset;
			}
			else if (State[Source] == StateObject)
			{
				State[Destination] = StateObject;
				Slot[Destination] = UINT32_MAX;
			}
			else
			{
				State[Destination] = StateNone;
				Slot[Destination] = UINT32_MAX;
			}
		};

		constexpr int32 MaxInstructions = 192;
		for (int32 Index = 0; Index < MaxInstructions; ++Index)
		{
			if (IsBadReadPtr(&Code[Index]))
				break;

			const uint32_t Instruction = Code[Index];

			/* LDR Xt, [Xn, #imm12 * 8] */
			if ((Instruction & 0xFFC00000) == 0xF9400000)
			{
				const int32 Rt = Instruction & 0x1F;
				const int32 Rn = (Instruction >> 5) & 0x1F;
				const uint32_t Offset = ((Instruction >> 10) & 0xFFF) * 8;
				LoadRegister(Rt, Rn, Offset);
				continue;
			}

			/* LDUR Xt, [Xn, #simm9] */
			if ((Instruction & 0xFFE00C00) == 0xF8400000)
			{
				const int32 Rt = Instruction & 0x1F;
				const int32 Rn = (Instruction >> 5) & 0x1F;
				int32 Offset = static_cast<int32>((Instruction >> 12) & 0x1FF);
				if (Offset & 0x100)
					Offset |= ~0x1FF;
				if (Offset >= 0)
					LoadRegister(Rt, Rn, static_cast<uint32_t>(Offset));
				continue;
			}

			/* MOV Xd, Xm (ORR Xd, XZR, Xm) */
			if ((Instruction & 0xFFE0FFE0) == 0xAA0003E0)
			{
				const int32 Rd = Instruction & 0x1F;
				const int32 Rm = (Instruction >> 16) & 0x1F;
				State[Rd] = State[Rm];
				Slot[Rd] = Slot[Rm];
				continue;
			}

			/* ADD Xd, Xn, #imm12 (LSL #0) */
			if ((Instruction & 0xFFC00000) == 0x91000000)
			{
				const int32 Rd = Instruction & 0x1F;
				const int32 Rn = (Instruction >> 5) & 0x1F;
				const uint32_t Offset = (Instruction >> 10) & 0xFFF;
				if (State[Rn] == StateVTable)
				{
					State[Rd] = StateVTable;
					Slot[Rd] = (Slot[Rn] == UINT32_MAX ? 0 : Slot[Rn]) + Offset;
				}
				else
				{
					State[Rd] = State[Rn];
					Slot[Rd] = UINT32_MAX;
				}
				continue;
			}

			/* BLR Xn / BR Xn */
			if ((Instruction & 0xFFFFFC1F) == 0xD63F0000 ||
				(Instruction & 0xFFFFFC1F) == 0xD61F0000)
			{
				const int32 Rn = (Instruction >> 5) & 0x1F;
				if (State[Rn] == StateFunction && Slot[Rn] >= 0x100 && Slot[Rn] < 0x10000)
					return Slot[Rn];
			}
		}

		return UINT32_MAX;
	}

	bool IsVTableSlotExecutable(UEClass Class, uint32_t SlotOffset)
	{
		if ((SlotOffset & 0x7) != 0 || SlotOffset < 0x100 || SlotOffset >= 0x8000)
			return false;

		UEObject DefaultObject = Class.GetDefaultObject();
		if (!DefaultObject || !DefaultObject.GetAddress())
			return false;

		void* VTable = DefaultObject.GetVft();
		if (!VTable || IsBadReadPtr(VTable))
			return false;

		const uintptr_t* Slots = reinterpret_cast<const uintptr_t*>(VTable);
		const int32 Index = static_cast<int32>(SlotOffset / sizeof(void*));
		if (IsBadReadPtr(&Slots[Index]))
			return false;

		return IsExecutablePointer(Slots[Index]);
	}

	struct PUBGMemberMatch
	{
		bool bFound = false;
		uint32_t Offset = 0;
		std::string Owner;
		std::string Member;
	};

	struct PUBGResolveResult
	{
		bool bFound = false;
		uint32_t Offset = 0;
		std::string Owner;
		std::string Member;
		const char* Via = nullptr;
	};

	PUBGMemberMatch FindDeepMember(const PUBGOffsetSpec& Spec,
		const std::vector<std::pair<std::string, UEClass>>& AllClasses)
	{
		PUBGMemberMatch Best;
		int32 BestScore = -1;

		const std::vector<std::string> Hints = SplitHintList(Spec.Hints);
		const std::vector<std::string> Preferred = SplitClassList(Spec.Classes);
		const std::string Wanted = Spec.Member ? Spec.Member : "";
		const std::string WantedLower = str_tolower(Wanted);

		for (const auto& [ClassName, Class] : AllClasses)
		{
			const std::string LowerClassName = str_tolower(ClassName);
			const int32 Rank = Hints.empty() ? 0 : MatchHintRank(LowerClassName, Hints);
			if (Rank < 0)
				continue;

			int32 PreferredRank = -1;
			for (size_t i = 0; i < Preferred.size(); ++i)
			{
				if (ClassName == Preferred[i])
				{
					PreferredRank = static_cast<int32>(i);
					break;
				}
			}

			for (UEStruct Current = Class; Current && Current.GetAddress(); )
			{
				for (UEField Field = Current.GetChild(); Field; Field = Field.GetNext())
				{
					if (!Field.IsA(EClassCastFlags::Property))
						continue;

					UEProperty Property = Field.Cast<UEProperty>();
					if (Spec.ExpectedType != EClassCastFlags::None && !Property.IsA(Spec.ExpectedType))
						continue;

					const std::string PropertyName = Property.GetName();
					int32 Match = 0;
					if (PropertyName == Wanted)
					{
						Match = 3;
					}
					else if (!WantedLower.empty())
					{
						const std::string LowerName = str_tolower(PropertyName);
						if (LowerName == WantedLower)
							Match = 2;
						else if (LowerName.find(WantedLower) != std::string::npos)
							Match = 1;
					}

					if (Match == 0)
						continue;

					const int32 Offset = Property.GetOffset();
					if (Offset <= 0 || Offset >= 0x100000)
						continue;

					/* The listed class is a much stronger signal than a
					 * substring hit somewhere else in the hierarchy; the
					 * preferred-class bonus therefore outweighs one match
					 * level.  Rank only breaks ties between hinted classes. */
					const int32 MatchScore = Match == 3 ? 3000 : (Match == 2 ? 2000 : 1000);
					const int32 PreferredScore = PreferredRank >= 0 ? 4000 - PreferredRank : 0;
					const int32 Score = PreferredScore + MatchScore - Rank;

					const bool bBetter = (Score > BestScore)
						|| (Score == BestScore && Best.bFound && PropertyName.size() < Best.Member.size());

					if (bBetter)
					{
						BestScore = Score;
						Best.bFound = true;
						Best.Offset = static_cast<uint32_t>(Offset);
						Best.Owner = Current.GetName();
						Best.Member = PropertyName;
					}
				}

				UEStruct Super = Current.GetSuper();
				if (Super.GetAddress() == Current.GetAddress())
					break;
				Current = Super;
			}
		}

		return Best;
	}

	PUBGResolveResult ResolveVTableMember(UEClass Class, const std::string& FunctionName)
	{
		PUBGResolveResult Result;

		UEFunction Function = FindFunctionInHierarchy(Class, FunctionName);
		if (!Function)
			return Result;

		const uintptr_t Target = reinterpret_cast<uintptr_t>(Function.GetExecFunction()) & 0x0000FFFFFFFFFFFFULL;
		if (!IsExecutablePointer(Target))
			return Result;

		uint32_t SlotOffset = ScanVTableForPointer(Class, Target);
		if (SlotOffset != UINT32_MAX)
		{
			Result.bFound = true;
			Result.Offset = SlotOffset;
			Result.Owner = Function.GetOuter().GetName();
			Result.Member = FunctionName;
			Result.Via = "direct";
			return Result;
		}

		SlotOffset = DecodeVTableSlotFromThunk(Target);
		if (SlotOffset != UINT32_MAX && IsVTableSlotExecutable(Class, SlotOffset))
		{
			Result.bFound = true;
			Result.Offset = SlotOffset;
			Result.Owner = Function.GetOuter().GetName();
			Result.Member = FunctionName;
			Result.Via = "exec thunk";
		}

		return Result;
	}

	std::string TimestampNow()
	{
		std::time_t Now = std::time(nullptr);
		std::tm Local{};
#if defined(_WIN32)
		localtime_s(&Local, &Now);
#else
		localtime_r(&Now, &Local);
#endif
		char Buffer[64]{};
		std::strftime(Buffer, sizeof(Buffer), "%Y-%m-%d %H:%M:%S %z", &Local);
		return Buffer;
	}

	std::string SanitizeGameName(std::string Name)
	{
		for (char& C : Name)
		{
			if (C == '\r' || C == '\n' || C == '\t')
				C = ' ';
			if (static_cast<unsigned char>(C) < 0x20)
				C = ' ';
		}
		while (!Name.empty() && Name.front() == ' ') Name.erase(Name.begin());
		while (!Name.empty() && Name.back() == ' ')  Name.pop_back();
		return Name;
	}
}

void DumpPUBGOffsetsHeader(const fs::path& GameFolder)
{
	if (!Settings::Internal::bIsPUBGProfile)
		return;

	const fs::path OutPath = GameFolder / "PUBGOffsets.hpp";
	std::ofstream Out(OutPath);
	if (!Out)
	{
		LogError("DumpPUBGOffsetsHeader: failed to open %s", OutPath.string().c_str());
		return;
	}

	/* Gather all classes referenced by the table in a single pass.  Calling
	 * FindClassFast() per entry would rescan ~200k objects for every macro. */
	std::unordered_set<std::string> WantedClasses;
	for (const PUBGOffsetSpec& Spec : GPUBGOffsetSpecs)
	{
		for (const std::string& ClassName : SplitClassList(Spec.Classes))
			WantedClasses.insert(ClassName);
	}

	std::unordered_map<std::string, UEClass> Classes;
	std::vector<std::pair<std::string, UEClass>> AllClasses;
	for (UEObject Object : ObjectArray())
	{
		const void* Address = Object.GetAddress();
		if (!Address || IsBadReadPtr(Address))
			continue;
		if (!Object.IsA(EClassCastFlags::Class))
			continue;

		const std::string Name = Object.GetName();
		const UEClass Class = Object.Cast<UEClass>();
		AllClasses.emplace_back(Name, Class);

		if (WantedClasses.count(Name) && Classes.find(Name) == Classes.end())
			Classes.emplace(Name, Class);
	}

	LogInfo("DumpPUBGOffsetsHeader: indexed %zu reflection classes (%zu requested)",
		AllClasses.size(), WantedClasses.size());

	Out << "#ifndef PUBGOffsets_hpp\n";
	Out << "#define PUBGOffsets_hpp\n\n";
	Out << "// Auto-generated by Dumper-7 (iOS port) for PUBG Mobile.\n";
	Out << "// Values are resolved from the live SDK dump, deepest match first:\n";
	Out << "//   ClassName::Member   exact reflected member\n";
	Out << "//   candidate: ...      likely member found by a hinted deep search\n";
	Out << "//   vtable: ...         native UFunction slot resolved from the vtable\n";
	Out << "//   manual: ...         stable struct offset that reflection cannot see\n";
	Out << "//   fallback: ...       live build did not expose it; known 4.x value kept\n\n";

	size_t Resolved = 0;
	size_t Candidates = 0;
	size_t VTableOffsets = 0;
	size_t Manual = 0;
	size_t Fallbacks = 0;

	for (const PUBGOffsetSpec& Spec : GPUBGOffsetSpecs)
	{
		uint32_t Offset = Spec.Fallback;
		bool bFound = false;
		bool bVTable = false;
		PUBGResolveResult Result;

		if (Spec.Resolve == EPUBGResolve::VTable)
		{
			for (const std::string& ClassName : SplitClassList(Spec.Classes))
			{
				auto It = Classes.find(ClassName);
				if (It == Classes.end())
					continue;

				Result = ResolveVTableMember(It->second, Spec.Member);
				if (Result.bFound)
					break;
			}

			if (Result.bFound)
			{
				Offset = Result.Offset;
				bFound = true;
				bVTable = true;
			}
		}
		else if (Spec.Resolve == EPUBGResolve::DeepMember)
		{
			const PUBGMemberMatch Match = FindDeepMember(Spec, AllClasses);
			if (Match.bFound)
			{
				Result.bFound = true;
				Result.Offset = Match.Offset;
				Result.Owner = Match.Owner;
				Result.Member = Match.Member;
				Offset = Match.Offset;
				bFound = true;
			}
		}
		else if (Spec.Resolve == EPUBGResolve::Member)
		{
			for (const std::string& ClassName : SplitClassList(Spec.Classes))
			{
				auto It = Classes.find(ClassName);
				if (It == Classes.end())
					continue;

				UEProperty Property;
				std::string Owner;
				if (FindMemberInHierarchy(It->second, Spec.Member, Property, Owner))
				{
					const int32 FoundOffset = Property.GetOffset();
					if (FoundOffset > 0 && FoundOffset < 0x100000)
					{
						Result.bFound = true;
						Result.Offset = static_cast<uint32_t>(FoundOffset);
						Result.Owner = Owner;
						Result.Member = Spec.Member;
						Offset = static_cast<uint32_t>(FoundOffset);
						bFound = true;
					}
				}

				if (bFound)
					break;
			}
		}

		Out << "#define " << Spec.Macro << " \"0x"
			<< std::uppercase << std::hex << std::setw(4) << std::setfill('0') << Offset
			<< std::dec << std::nouppercase << std::setfill(' ') << "\"";

		if (Spec.Resolve == EPUBGResolve::Manual)
		{
			++Manual;
			Out << " // manual";
			if (Spec.Note && *Spec.Note)
				Out << ": " << Spec.Note;
		}
		else if (bFound)
		{
			const bool bCandidate = (Spec.Kind == EPUBGOffsetKind::Candidate);

			if (bVTable)
			{
				++VTableOffsets;
				Out << " // vtable: " << Result.Owner << "::" << Result.Member;
				if (Result.Via)
					Out << " (" << Result.Via << ")";
			}
			else if (bCandidate)
			{
				++Candidates;
				Out << " // candidate: " << Result.Owner << "::" << Result.Member;
				if (Spec.Note && *Spec.Note)
					Out << " (" << Spec.Note << ")";
			}
			else
			{
				++Resolved;
				Out << " // " << Result.Owner << "::" << Result.Member;
			}
		}
		else
		{
			++Fallbacks;
			Out << " // fallback";
			if (Spec.Note && *Spec.Note)
				Out << ": " << Spec.Note;
			Out << (bVTable || Spec.Resolve == EPUBGResolve::VTable ? " (slot not found)" : " (member not found)");
		}
		Out << "\n";
	}

	Out << "\n#endif // PUBGOffsets_hpp\n";
	Out.close();

	LogSuccess("DumpPUBGOffsetsHeader: wrote %s (%zu resolved, %zu candidates, %zu vtable, %zu manual, %zu fallbacks)",
		OutPath.string().c_str(), Resolved, Candidates, VTableOffsets, Manual, Fallbacks);
}

void DumpPUBGOffsetNamespaceHeader(const fs::path& GameFolder)
{
	if (!Settings::Internal::bIsPUBGProfile)
		return;

	const fs::path OutPath = GameFolder / "pubg_offset.h";
	std::ofstream Out(OutPath);
	if (!Out)
	{
		LogError("DumpPUBGOffsetNamespaceHeader: failed to open %s", OutPath.string().c_str());
		return;
	}

	std::unordered_map<std::string, UEClass> Classes;
	std::unordered_map<std::string, UEStruct> Structs;
	for (UEObject Object : ObjectArray())
	{
		const void* Address = Object.GetAddress();
		if (!Address || IsBadReadPtr(Address))
			continue;

		if (Object.IsA(EClassCastFlags::Class))
		{
			const std::string Name = Object.GetName();
			if (Classes.find(Name) == Classes.end())
				Classes.emplace(Name, Object.Cast<UEClass>());
		}
		else if (Object.IsA(EClassCastFlags::Struct))
		{
			const std::string Name = Object.GetName();
			if (Structs.find(Name) == Structs.end())
				Structs.emplace(Name, Object.Cast<UEStruct>());
		}
	}

	struct ResolvedOff
	{
		uint32_t Value = 0;
		bool bResolved = false;
		std::string Source;
	};

	auto ResolveMember = [&](const char* ClassList, std::initializer_list<const char*> Members, uint32_t Fallback) -> ResolvedOff
	{
		for (const std::string& ClassName : SplitClassList(ClassList))
		{
			auto It = Classes.find(ClassName);
			if (It == Classes.end())
				continue;

			for (const char* MemberName : Members)
			{
				UEProperty Prop;
				std::string Owner;
				if (FindMemberInHierarchy(It->second, MemberName, Prop, Owner))
				{
					const int32 Off = Prop.GetOffset();
					if (Off > 0 && Off < 0x100000)
						return { static_cast<uint32_t>(Off), true, Owner + "::" + MemberName };
				}
			}
		}
		return { Fallback, false, "fallback" };
	};

	auto ResolveStructMember = [&](const char* StructName, const char* MemberName, uint32_t Fallback) -> ResolvedOff
	{
		auto It = Structs.find(StructName);
		if (It != Structs.end())
		{
			UEProperty Prop;
			std::string Owner;
			if (FindMemberInHierarchy(It->second, MemberName, Prop, Owner))
			{
				const int32 Off = Prop.GetOffset();
				if (Off >= 0 && Off < 0x10000)
					return { static_cast<uint32_t>(Off), true, Owner + "::" + MemberName };
			}
		}
		return { Fallback, false, "fallback" };
	};

	auto ResolveStructSize = [&](const char* StructName, uint32_t Fallback) -> ResolvedOff
	{
		auto It = Structs.find(StructName);
		if (It != Structs.end())
		{
			const int32 Size = It->second.GetStructSize();
			if (Size > 0 && Size < 0x10000)
				return { static_cast<uint32_t>(Size), true, std::string("sizeof(") + StructName + ")" };
		}
		return { Fallback, false, "fallback" };
	};

	auto ResolveVTable = [&](const char* ClassList, std::initializer_list<const char*> FuncNames, uint32_t Fallback) -> ResolvedOff
	{
		for (const std::string& ClassName : SplitClassList(ClassList))
		{
			auto It = Classes.find(ClassName);
			if (It == Classes.end())
				continue;

			for (const char* FuncName : FuncNames)
			{
				const PUBGResolveResult Res = ResolveVTableMember(It->second, FuncName);
				if (Res.bFound)
					return { Res.Offset, true, std::string("vtable ") + Res.Owner + "::" + Res.Member };
			}
		}
		return { Fallback, false, "fallback" };
	};

	auto Hex = [](uint32_t Val) -> std::string
	{
		char Buf[32]{};
		std::snprintf(Buf, sizeof(Buf), "0x%x", Val);
		return Buf;
	};

	const ResolvedOff NetDriver            = ResolveMember("World", { "NetDriver" }, 0x38);
	const ResolvedOff ServerConnection     = ResolveMember("NetDriver", { "ServerConnection" }, 0x78);
	const ResolvedOff PlayerController     = ResolveMember("NetConnection,Player,LocalPlayer", { "PlayerController" }, 0x30);

	const ResolvedOff SelfOffset           = ResolveMember("STExtraPlayerController", { "STExtraBaseCharacter" }, 0x27a8);
	const ResolvedOff MouseOffset          = ResolveMember("Controller", { "ControlRotation" }, 0x478);
	const ResolvedOff CameraManagerOffset  = ResolveMember("PlayerController", { "PlayerCameraManager" }, 0x4e0);
	const ResolvedOff ViewTarget           = ResolveMember("PlayerCameraManager", { "ViewTarget" }, 0x1040);
	const ResolvedOff PovInner             = ResolveStructMember("TViewTarget", "POV", 0x10);
	const ResolvedOff LineOfSightTo        = ResolveVTable("Controller,PlayerController", { "LineOfSightTo" }, 0x7a8);

	const ResolvedOff ULevelOffset         = ResolveMember("World", { "PersistentLevel" }, 0x30);
	const uint32_t ObjectArrayOff          = (Off::InSDK::ULevel::Actors > 0) ? static_cast<uint32_t>(Off::InSDK::ULevel::Actors) : 0xA0u;
	const uint32_t ObjectCountOff          = ObjectArrayOff + 0x8u;

	const uint32_t ClassIdOff              = (Off::UObject::Name > 0) ? static_cast<uint32_t>(Off::UObject::Name) : 0x18u;
	const uint32_t ClassNameOff            = (!Settings::Internal::bUseNamePool && Off::FNameEntry::NameArray::StringOffset > 0)
		? static_cast<uint32_t>(Off::FNameEntry::NameArray::StringOffset)
		: 0xCu;

	const ResolvedOff AddYaw               = ResolveVTable("Pawn,PlayerController", { "AddControllerYawInput", "AddYawInput" }, 0x888);
	const ResolvedOff AddRoll              = ResolveVTable("Pawn,PlayerController", { "AddControllerRollInput", "AddRollInput" }, 0x880);
	const ResolvedOff AddPitch             = ResolveVTable("Pawn,PlayerController", { "AddControllerPitchInput", "AddPitchInput" }, 0x890);

	const ResolvedOff StatusOffset         = ResolveMember("STExtraCharacter", { "CurrentStates" }, 0xfa8);
	const ResolvedOff TeamOffset           = ResolveMember("UAECharacter", { "TeamID" }, 0x938);
	const ResolvedOff NameOffset           = ResolveMember("UAECharacter", { "PlayerName" }, 0x900);
	const ResolvedOff RobotOffset          = ResolveMember("UAECharacter", { "bEnsure", "bIsAI" }, 0x9e7);
	const ResolvedOff HpOffset             = ResolveMember("STExtraCharacter", { "Health" }, 0xdb8);
	const ResolvedOff HpmaxOffset          = ResolveMember("STExtraCharacter", { "HealthMax" }, 0xdbc);
	const ResolvedOff DeadOffset           = ResolveMember("STExtraCharacter", { "bDead" }, 0xdd4);

	const ResolvedOff VehicleCommon        = ResolveMember("STExtraVehicleBase", { "VehicleCommon" }, 0xbd8);
	const ResolvedOff VehicleHP            = ResolveMember("VehicleCommonComponent", { "HP", "Hp" }, 0x33c);
	const ResolvedOff VehicleHPMax         = ResolveMember("VehicleCommonComponent", { "HPMax" }, 0x338);
	const ResolvedOff VehicleFuel          = ResolveMember("VehicleCommonComponent", { "Fuel" }, 0x3fc);
	const ResolvedOff VehicleFuelMax       = ResolveMember("VehicleCommonComponent", { "FuelMax" }, 0x3f8);

	const ResolvedOff MoveCoordOffset      = ResolveMember("Actor", { "ReplicatedMovement" }, 0xb0);
	const ResolvedOff MeshOffset           = ResolveMember("Character", { "Mesh" }, 0x4a8);
	const ResolvedOff BoneCountOffset      = ResolveMember("SkinnedMeshComponent,SkeletalMeshComponent", { "SkeletalMesh" }, 0x838);

	const ResolvedOff RelativeScale3D      = ResolveMember("SceneComponent", { "RelativeScale3D" }, 0x19c);
	const uint32_t HumanOffset             = RelativeScale3D.bResolved
		? ((RelativeScale3D.Value + 0x0Cu + 0x0Fu) & ~0x0Fu)
		: 0x1b0u;
	const ResolvedOff MasterPose           = ResolveMember("SkinnedMeshComponent", { "MasterPoseComponent" }, 0x8a0);
	const uint32_t BonesOffset             = MasterPose.bResolved ? (MasterPose.Value + 0x08u) : 0x8a8u;

	const ResolvedOff OpenFireOffset       = ResolveMember("STExtraBaseCharacter", { "bIsWeaponFiring" }, 0x1708);
	const ResolvedOff OpenTheSightOffset   = ResolveMember("STExtraCharacter", { "bIsGunADS" }, 0x1071);
	const ResolvedOff LastUpdateStatus     = ResolveMember("STExtraBaseCharacter", { "LastUpdateStatusKeyList" }, 0x29d0);
	const ResolvedOff EquipWeaponInner     = ResolveStructMember("AnimStatusKeyList", "EquipWeapon", 0x20);

	const ResolvedOff MasterOffset         = ResolveMember("Actor", { "Owner" }, 0xB0);
	const ResolvedOff ShootModeOffset      = ResolveMember("STExtraShootWeapon", { "ShootMode" }, 0x1068);
	const ResolvedOff WeaponAttrOffset     = ResolveMember("STExtraShootWeapon", { "ShootWeaponEntityComp" }, 0x1250);
	const ResolvedOff BulletSpeedOffset    = ResolveMember("ShootWeaponEntity", { "BulletFireSpeed" }, 0x4c0);
	const ResolvedOff RecoilOffset         = ResolveMember("ShootWeaponEntity", { "RecoilKickADS" }, 0xc50);

	const ResolvedOff GoodsListOffset      = ResolveMember("PickUpListWrapperActor,PickUpDataComponent", { "PickUpDataList" }, 0x8b0);
	const ResolvedOff GoodsDataBase        = ResolveStructSize("PickUpItemData", 0x38);

	const ResolvedOff CoordOffset          = ResolveMember("Actor", { "RootComponent" }, 0x1b0);
	const ResolvedOff RelativeLocation     = ResolveMember("SceneComponent", { "RelativeLocation" }, 0x184);
	const uint32_t BoundsOriginOffset      = (RelativeLocation.bResolved && RelativeLocation.Value >= 0x1Cu)
		? (RelativeLocation.Value - 0x1Cu)
		: 0x168u;
	const uint32_t BoundsExtentZOffset     = (RelativeLocation.bResolved && RelativeLocation.Value >= 0x08u)
		? (RelativeLocation.Value - 0x08u)
		: 0x17Cu;

	auto Hex64 = [](uint64_t Val) -> std::string
	{
		char Buf[32]{};
		std::snprintf(Buf, sizeof(Buf), "0x%llX", static_cast<unsigned long long>(Val));
		return Buf;
	};

	const uint64_t WorldFuncIDA = Off::InSDK::World::GWorldFunc
		? (0x100000000ULL + static_cast<uint64_t>(static_cast<uint32_t>(Off::InSDK::World::GWorldFunc)))
		: 0ULL;
	const uint64_t WorldDataIDA = Off::InSDK::World::GWorldData
		? (0x100000000ULL + static_cast<uint64_t>(static_cast<uint32_t>(Off::InSDK::World::GWorldData)))
		: (Off::InSDK::World::GWorld ? (0x100000000ULL + static_cast<uint64_t>(static_cast<uint32_t>(Off::InSDK::World::GWorld))) : 0ULL);
	const int32 NameFuncRVA = Off::InSDK::NameArray::GNameFunc ? Off::InSDK::NameArray::GNameFunc : gPUBGGNameFuncRVA;
	const int32 NameDataRVA = Off::InSDK::NameArray::GNameData ? Off::InSDK::NameArray::GNameData : Off::InSDK::NameArray::GNames;
	const uint64_t NameFuncIDA = NameFuncRVA
		? (0x100000000ULL + static_cast<uint64_t>(static_cast<uint32_t>(NameFuncRVA)))
		: 0ULL;
	const uint64_t NameDataIDA = NameDataRVA
		? (0x100000000ULL + static_cast<uint64_t>(static_cast<uint32_t>(NameDataRVA)))
		: 0ULL;

	Out << "// Auto-generated by iOS-Dumper-7 (PubgOffset namespace format)\n";
	Out << "// Bundle: " << Settings::Generator::BundleIdentifier << "\n";
	Out << "// Dolphins.mm gWorld() / gName() addresses:\n";
	Out << "//   gWorldaddr = " << Hex64(WorldFuncIDA) << ";\n";
	Out << "//   gWorldData = " << Hex64(WorldDataIDA) << ";\n";
	Out << "//   gNameaddr  = " << Hex64(NameFuncIDA) << ";\n";
	Out << "//   gNameData  = " << Hex64(NameDataIDA) << ";\n";
	Out << "#pragma once\n";
	Out << "#include <stdio.h>\n";
	Out << "#include <string>\n";
	Out << "namespace PubgOffset {\n";
	Out << "namespace Global {\n";
	Out << "static constexpr long gWorldaddr = " << Hex64(WorldFuncIDA) << ";\n";
	Out << "static constexpr long gWorldData = " << Hex64(WorldDataIDA) << ";\n";
	Out << "static constexpr long gNameaddr  = " << Hex64(NameFuncIDA) << ";\n";
	Out << "static constexpr long gNameData  = " << Hex64(NameDataIDA) << ";\n";
	Out << "}\n";
	Out << "int PlayerControllerOffset[3] = {" << Hex(NetDriver.Value) << ", " << Hex(ServerConnection.Value) << ", " << Hex(PlayerController.Value) << "}; // "
		<< NetDriver.Source << ", " << ServerConnection.Source << ", " << PlayerController.Source << "\n";
	Out << "namespace PlayerControllerParam {\n";
	Out << "int SelfOffset = " << Hex(SelfOffset.Value) << "; // " << SelfOffset.Source << "\n";
	Out << "int MouseOffset = " << Hex(MouseOffset.Value) << "; // " << MouseOffset.Source << "\n";
	Out << "int CameraManagerOffset = " << Hex(CameraManagerOffset.Value) << "; // " << CameraManagerOffset.Source << "\n";
	Out << "namespace CameraManagerParam{\n";
	Out << "int PovOffset = " << Hex(ViewTarget.Value) << " + " << Hex(PovInner.Value) << "; // " << ViewTarget.Source << " + " << PovInner.Source << "\n";
	Out << "}\n";
	Out << "namespace ControllerFunction {\n";
	Out << "int LineOfSightToOffset = " << Hex(LineOfSightTo.Value) << "; // " << LineOfSightTo.Source << "\n";
	Out << "}\n";
	Out << "}\n";
	Out << "int ULevelOffset = " << Hex(ULevelOffset.Value) << "; // " << ULevelOffset.Source << "\n";
	Out << "namespace ULevelParam {\n";
	Out << "int ObjectArrayOffset = " << Hex(ObjectArrayOff) << "; // ULevel::Actors\n";
	Out << "int ObjectCountOffset = " << Hex(ObjectCountOff) << "; // ULevel::Actors + 0x8\n";
	Out << "}\n\n";

	Out << "namespace ObjectParam {\n";
	Out << "int ClassIdOffset = " << Hex(ClassIdOff) << "; // UObject::NamePrivate\n";
	Out << "int ClassNameOffset = " << Hex(ClassNameOff) << "; // FNameEntry::AnsiName\n\n";

	Out << "namespace PlayerFunction {\n";
	Out << "int AddControllerYawInputOffset = " << Hex(AddYaw.Value) << "; // " << AddYaw.Source << "\n";
	Out << "int AddControllerRollInputOffset = " << Hex(AddRoll.Value) << "; // " << AddRoll.Source << "\n";
	Out << "int AddControllerPitchInputOffset = " << Hex(AddPitch.Value) << "; // " << AddPitch.Source << "\n";
	Out << "}\n";
	Out << "int StatusOffset = " << Hex(StatusOffset.Value) << "; // " << StatusOffset.Source << "\n";
	Out << "int TeamOffset = " << Hex(TeamOffset.Value) << "; // " << TeamOffset.Source << "\n";
	Out << "int NameOffset = " << Hex(NameOffset.Value) << "; // " << NameOffset.Source << "\n";
	Out << "int RobotOffset = " << Hex(RobotOffset.Value) << "; // " << RobotOffset.Source << "\n";
	Out << "int HpOffset = " << Hex(HpOffset.Value) << "; // " << HpOffset.Source << "\n";
	Out << "int HpmaxOffset = " << Hex(HpmaxOffset.Value) << "; // " << HpmaxOffset.Source << "\n";
	Out << "int DeadOffset = " << Hex(DeadOffset.Value) << "; // " << DeadOffset.Source << "\n\n";

	Out << "int VehicleCommonComponentOffset = " << Hex(VehicleCommon.Value) << "; // " << VehicleCommon.Source << "\n";
	Out << "int VehicleHPOffset = " << Hex(VehicleHP.Value) << "; // " << VehicleHP.Source << "\n";
	Out << "int VehicleHPMaxOffset = " << Hex(VehicleHPMax.Value) << "; // " << VehicleHPMax.Source << "\n";
	Out << "int VehicleFuelOffset = " << Hex(VehicleFuel.Value) << "; // " << VehicleFuel.Source << "\n";
	Out << "int VehicleFuelMaxOffset = " << Hex(VehicleFuelMax.Value) << "; // " << VehicleFuelMax.Source << "\n\n";

	Out << "int MoveCoordOffset = " << Hex(MoveCoordOffset.Value) << "; // " << MoveCoordOffset.Source << "\n";
	Out << "int MeshOffset = " << Hex(MeshOffset.Value) << "; // " << MeshOffset.Source << "\n";
	Out << "int boneCountOffset = " << Hex(BoneCountOffset.Value) << "; // " << BoneCountOffset.Source << "\n";
	Out << "namespace MeshParam{\n";
	Out << "int HumanOffset = " << Hex(HumanOffset) << "; // align16(" << RelativeScale3D.Source << " + 0xC)\n";
	Out << "int BonesOffset = " << Hex(BonesOffset) << "; // " << MasterPose.Source << " + 0x8\n";
	Out << "}\n";
	Out << "int OpenFireOffset = " << Hex(OpenFireOffset.Value) << "; // " << OpenFireOffset.Source << "\n";
	Out << "int OpenTheSightOffset = " << Hex(OpenTheSightOffset.Value) << "; // " << OpenTheSightOffset.Source << "\n";
	Out << "int WeaponOneOffset = " << Hex(LastUpdateStatus.Value) << " + " << Hex(EquipWeaponInner.Value) << "; // " << LastUpdateStatus.Source << " + " << EquipWeaponInner.Source << "\n";
	Out << "namespace WeaponParam{\n";
	Out << "int MasterOffset = " << Hex(MasterOffset.Value) << "; // " << MasterOffset.Source << "\n";
	Out << "int ShootModeOffset = " << Hex(ShootModeOffset.Value) << "; // " << ShootModeOffset.Source << "\n";
	Out << "int WeaponAttrOffset = " << Hex(WeaponAttrOffset.Value) << "; // " << WeaponAttrOffset.Source << "\n";
	Out << "namespace WeaponAttrParam{\n";
	Out << "int BulletSpeedOffset = " << Hex(BulletSpeedOffset.Value) << "; // " << BulletSpeedOffset.Source << "\n";
	Out << "int RecoilOffset = " << Hex(RecoilOffset.Value) << "; // " << RecoilOffset.Source << "\n";
	Out << "}\n";
	Out << "}\n";
	Out << "int GoodsListOffset = " << Hex(GoodsListOffset.Value) << "; // " << GoodsListOffset.Source << "\n";
	Out << "namespace GoodsListParam {\n";
	Out << "int DataBase = " << Hex(GoodsDataBase.Value) << "; // " << GoodsDataBase.Source << "\n";
	Out << "}\n";
	Out << "int CoordOffset = " << Hex(CoordOffset.Value) << "; // " << CoordOffset.Source << "\n";
	Out << "namespace CoordParam {\n";
	Out << "int HeightOffset = " << Hex(BoundsExtentZOffset) << "; // " << RelativeLocation.Source << " - 0x8 (Bounds.BoxExtent.Z)\n";
	Out << "int CoordOffset = " << Hex(BoundsOriginOffset) << "; // " << RelativeLocation.Source << " - 0x1C (Bounds.Origin)\n";
	Out << "}\n";
	Out << "}\n";
	Out << "}\n";

	Out.close();
	LogSuccess("DumpPUBGOffsetNamespaceHeader: wrote %s", OutPath.string().c_str());
}

namespace
{
	struct FReportFunctionEntry
	{
		std::string ClassName;
		std::string FunctionName;
		std::string FullName;
		std::string Flags;
		std::string Params;
		const char* Net = "None";
		uintptr_t ExecAddress = 0;
		uintptr_t Rva = 0;
		uintptr_t Unslid = 0;
		uint32_t VTableOffset = UINT32_MAX;
		const char* VTableVia = nullptr;
		bool bNative = false;
		bool bKey = false;
	};

	bool IsReportRelatedText(const std::string& LowerText)
	{
		static const char* Tokens[] =
		{
			"report", "complaint", "anticheat", "anti_cheat", "anti-cheat", "reporter"
		};

		for (const char* Token : Tokens)
		{
			if (LowerText.find(Token) != std::string::npos)
				return true;
		}
		return false;
	}

	bool StartsWith(const std::string& Value, const char* Prefix)
	{
		const size_t Length = std::strlen(Prefix);
		return Value.size() >= Length && Value.compare(0, Length, Prefix) == 0;
	}

	bool IsKeyReportFunction(const std::string& FunctionName)
	{
		static const char* Keys[] =
		{
			"ServerReportWatchGamePlayerInfoButtonClick",
			"ServerReportNetCullDeviceGrade",
			"ServerReportVehicleDrag",
			"ServerReportProtection",
			"ServerReportOpPanelExceptionData",
			"ServerReportExceptionData",
			"ServerReportAudioDebugData",
			"ReportAntiCheatInfo",
			"ReportAntiCheatDetailData",
			"RPC_Client_ReportPlayerKillFlow",
			"ReportPlayerKillFlow",
			"CacheReportComplaintName",
			"ResetReportComplaintNames",
			"OnClientReportPeerVisualFieldActorList",
			"RPC_Server_ReportUInt8ArrayReliable",
			"RPC_Server_ReportUInt8ArrayUnreliable",
			"RPC_Server_ReportIntArrayReliable",
			"RPC_Server_ReportIntArrayUnreliable",
			"RPC_Server_ReportFloatArrayReliable",
			"RPC_Server_ReportFloatArrayUnreliable",
			"ReportUInt8ArrayData",
			"ReportIntArrayData",
			"ReportFloatArrayData"
		};

		for (const char* Key : Keys)
		{
			if (FunctionName == Key)
				return true;
		}

		/* Names drift between PUBG builds; keep the stable prefixes instead of
		 * depending only on the exact 4.7 spellings above. */
		return StartsWith(FunctionName, "ServerReport")
			|| StartsWith(FunctionName, "RPC_Server_Report")
			|| StartsWith(FunctionName, "RPC_Client_Report")
			|| StartsWith(FunctionName, "OnClientReportPeerVisualField")
			|| StartsWith(FunctionName, "ReportAntiCheat")
			|| StartsWith(FunctionName, "CatchReportAntiCheat")
			|| StartsWith(FunctionName, "CacheReportComplaint")
			|| StartsWith(FunctionName, "ResetReportComplaint")
			|| FunctionName.find("Complaint") != std::string::npos;
	}

	const char* NetDirectionOf(UEFunction Function)
	{
		if (!Function.HasFlags(EFunctionFlags::Net))
			return "None";
		if (Function.HasFlags(EFunctionFlags::NetServer))
			return "Server";
		if (Function.HasFlags(EFunctionFlags::NetClient))
			return "Client";
		if (Function.HasFlags(EFunctionFlags::NetMulticast))
			return "Multicast";
		return "Net";
	}

	uintptr_t MaskRuntimePointer(uintptr_t Address)
	{
		return Address & 0x0000FFFFFFFFFFFFULL;
	}

	std::string SanitizeFunctionIdentifier(const std::string& Value)
	{
		std::string Out;
		Out.reserve(Value.size() + 1);

		for (char C : Value)
		{
			const unsigned char U = static_cast<unsigned char>(C);
			if (std::isalnum(U) || C == '_')
				Out.push_back(C);
			else
				Out.push_back('_');
		}

		if (Out.empty() || std::isdigit(static_cast<unsigned char>(Out.front())))
			Out.insert(Out.begin(), '_');

		return Out;
	}

	std::string NetEnumToken(const char* Net)
	{
		const std::string Value = Net ? Net : "None";
		if (Value == "Server") return "Server";
		if (Value == "Client") return "Client";
		if (Value == "Multicast") return "Multicast";
		if (Value == "None") return "None";
		return "Other";
	}

	void WriteReportEntryDetailed(std::ostream& Out, const FReportFunctionEntry& Entry)
	{
		Out << (Entry.bKey ? "[KEY] " : "      ")
			<< Entry.ClassName << "::" << Entry.FunctionName << "\n";
		Out << "      full=" << Entry.FullName << "\n";
		Out << "      net=" << Entry.Net
			<< " native=" << (Entry.bNative ? "yes" : "no") << "\n";
		Out << "      exec=0x" << std::uppercase << std::hex << std::setw(16) << std::setfill('0') << Entry.ExecAddress
			<< " rva=0x" << std::setw(8) << Entry.Rva
			<< " unslid=0x" << std::setw(16) << Entry.Unslid
			<< std::dec << std::nouppercase << std::setfill(' ') << "\n";
		Out << "      vtable=";
		if (Entry.VTableOffset != UINT32_MAX)
		{
			Out << "0x" << std::uppercase << std::hex << std::setw(4) << std::setfill('0') << Entry.VTableOffset
				<< std::dec << std::nouppercase << std::setfill(' ')
				<< " (idx " << (Entry.VTableOffset / 8) << ") via " << (Entry.VTableVia ? Entry.VTableVia : "?");
		}
		else
		{
			Out << "-";
		}
		Out << "\n      flags=" << Entry.Flags << "\n";
		if (!Entry.Params.empty())
			Out << "      params=" << Entry.Params << "\n";
	}

	void WriteReportEntryCompact(std::ostream& Out, const FReportFunctionEntry& Entry)
	{
		Out << (Entry.bKey ? "[KEY] " : "      ")
			<< Entry.ClassName << "::" << Entry.FunctionName
			<< " | net=" << Entry.Net
			<< " | native=" << (Entry.bNative ? "yes" : "no")
			<< " | rva=0x" << std::uppercase << std::hex << std::setw(8) << std::setfill('0') << Entry.Rva
			<< " | vtable=";
		if (Entry.VTableOffset != UINT32_MAX)
		{
			Out << "0x" << std::setw(4) << Entry.VTableOffset
				<< "/idx=" << std::dec << (Entry.VTableOffset / 8);
		}
		else
		{
			Out << "-";
		}
		Out << std::dec << std::nouppercase << std::setfill(' ') << "\n";
	}
}

void DumpPUBGReportFunctions(const fs::path& GameFolder)
{
	if (!Settings::Internal::bIsPUBGProfile)
		return;

	const fs::path TxtPath = GameFolder / "PUBGReportFunctions.txt";
	const fs::path HppPath = GameFolder / "PUBGReportFunctions.hpp";

	const MachImageInfo Image = GetImageBaseAndSize();
	std::vector<FReportFunctionEntry> Entries;
	std::unordered_set<std::string> Seen;

	for (UEObject Object : ObjectArray())
	{
		const void* Address = Object.GetAddress();
		if (!Address || IsBadReadPtr(Address))
			continue;
		if (!Object.IsA(EClassCastFlags::Function))
			continue;

		const std::string FunctionName = Object.GetName();
		UEObject Outer = Object.GetOuter();
		const std::string ClassName = Outer ? Outer.GetName() : "None";

		const std::string LowerFunction = str_tolower(FunctionName);
		const std::string LowerClass = str_tolower(ClassName);
		if (!IsReportRelatedText(LowerFunction) && !IsReportRelatedText(LowerClass))
			continue;

		const std::string Key = ClassName + "::" + FunctionName;
		if (!Seen.insert(Key).second)
			continue;

		UEFunction Function = Object.Cast<UEFunction>();

		FReportFunctionEntry Entry;
		Entry.ClassName = ClassName;
		Entry.FunctionName = FunctionName;
		Entry.FullName = Function.GetFullName();
		Entry.Flags = Function.StringifyFlags(", ");
		Entry.Params = Function.GetParamStructName();
		Entry.Net = NetDirectionOf(Function);
		Entry.bNative = Function.HasFlags(EFunctionFlags::Native);
		Entry.bKey = IsKeyReportFunction(FunctionName);

		void* Exec = Function.GetExecFunction();
		Entry.ExecAddress = MaskRuntimePointer(reinterpret_cast<uintptr_t>(Exec));
		if (Entry.ExecAddress && Image.Base)
		{
			if (Entry.ExecAddress >= Image.Base)
				Entry.Rva = Entry.ExecAddress - Image.Base;
			Entry.Unslid = Entry.ExecAddress - static_cast<uintptr_t>(Image.Slide);
		}

		/* Vtable slots are only meaningful for reflected native functions.  For
		 * script functions ExecFunction usually points at the shared script VM
		 * thunk and must not be interpreted as a per-function native pointer. */
		if (Entry.bNative && Outer && Outer.IsA(EClassCastFlags::Class))
		{
			UEClass OwnerClass = Outer.Cast<UEClass>();
			const PUBGResolveResult VTable = ResolveVTableMember(OwnerClass, FunctionName);
			if (VTable.bFound)
			{
				Entry.VTableOffset = VTable.Offset;
				Entry.VTableVia = VTable.Via;
			}
		}

		Entries.push_back(std::move(Entry));
	}

	std::sort(Entries.begin(), Entries.end(), [](const FReportFunctionEntry& A, const FReportFunctionEntry& B)
	{
		if (A.ClassName != B.ClassName)
			return A.ClassName < B.ClassName;
		return A.FunctionName < B.FunctionName;
	});

	size_t NativeCount = 0;
	size_t KeyCount = 0;
	size_t VTableCount = 0;
	size_t NetServerCount = 0;
	size_t NetClientCount = 0;
	size_t NetMulticastCount = 0;

	for (const FReportFunctionEntry& Entry : Entries)
	{
		if (Entry.bNative) ++NativeCount;
		if (Entry.bKey) ++KeyCount;
		if (Entry.VTableOffset != UINT32_MAX) ++VTableCount;
		if (std::strcmp(Entry.Net, "Server") == 0) ++NetServerCount;
		else if (std::strcmp(Entry.Net, "Client") == 0) ++NetClientCount;
		else if (std::strcmp(Entry.Net, "Multicast") == 0) ++NetMulticastCount;
	}

	std::ofstream Out(TxtPath);
	if (!Out)
	{
		LogError("DumpPUBGReportFunctions: failed to open %s", TxtPath.string().c_str());
		return;
	}

	Out << "PUBG Mobile Report / Complaint functions\n";
	Out << "Generated from the live UObject reflection array.\n";
	Out << "Bundle: " << Settings::Generator::BundleIdentifier
		<< " | version: " << Settings::Generator::BundleVersion << "\n";
	Out << "Image base: 0x" << std::uppercase << std::hex << Image.Base
		<< " | slide: 0x" << static_cast<uintptr_t>(Image.Slide)
		<< std::dec << std::nouppercase << "\n";
	Out << "Functions: " << Entries.size()
		<< " | native: " << NativeCount
		<< " | net server/client/multicast: " << NetServerCount << "/" << NetClientCount << "/" << NetMulticastCount
		<< " | key: " << KeyCount
		<< " | vtable resolved: " << VTableCount << "\n\n";

	Out << "== QUICK ANSWERS ==\n";
	Out << "1. Exact UFunction names are in the FULL LIST below.\n";
	Out << "2. Server report RPC offsets are in KEY FUNCTIONS (look for ASTExtraPlayerController).\n";
	Out << "3. vtable values are only available for reflected native UFUNCTIONs. Raw C++\n";
	Out << "   virtuals such as UNetDriver::ServerReplicateActors and UActorChannel::SendBunch\n";
	Out << "   are not UFUNCTIONs and must be resolved from the NetDriver vtable in IDA.\n\n";

	Out << "== KEY REPORT/COMPLAINT FUNCTIONS ==\n";
	if (KeyCount == 0)
	{
		Out << "(none found in this build)\n";
	}
	else
	{
		for (const FReportFunctionEntry& Entry : Entries)
		{
			if (Entry.bKey)
				WriteReportEntryDetailed(Out, Entry);
		}
	}

	Out << "\n== FULL LIST ==\n";
	for (const FReportFunctionEntry& Entry : Entries)
		WriteReportEntryCompact(Out, Entry);

	Out << "\n== NOTES ==\n";
	Out << "- rva = runtime address - main image base (image-relative, no slide).\n";
	Out << "- unslid = runtime address - Mach-O slide (the static address used in IDA).\n";
	Out << "- vtable is a byte offset from the object vptr; idx = vtable / 8.\n";
	Out << "- exec is UFunction::ExecFunction. For native functions it is the exec thunk\n";
	Out << "  registered by UHT, not necessarily the C++ method body.\n";
	Out << "- script functions share a common VM thunk; their exec value is not unique.\n";

	Out.close();

	std::ofstream Hpp(HppPath);
	if (!Hpp)
	{
		LogError("DumpPUBGReportFunctions: failed to open %s", HppPath.string().c_str());
		return;
	}

	Hpp << "#ifndef PUBGReportFunctions_hpp\n";
	Hpp << "#define PUBGReportFunctions_hpp\n\n";
	Hpp << "// Auto-generated by Dumper-7 (iOS port) for PUBG Mobile.\n";
	Hpp << "// RVA values are image-relative offsets of UFunction::ExecFunction.\n";
	Hpp << "// VTable values are byte offsets from the object vptr; 0xFFFFFFFF means\n";
	Hpp << "// unresolved (non-virtual or not reflected). VTableIndex = VTable / 8.\n";
	Hpp << "// Net values are None, Server, Client, Multicast, or Other.\n\n";

	std::unordered_set<std::string> UsedMacros;
	for (const FReportFunctionEntry& Entry : Entries)
	{
		const std::string Base = "kFn_" + SanitizeFunctionIdentifier(Entry.ClassName)
			+ "_" + SanitizeFunctionIdentifier(Entry.FunctionName);

		std::string Name = Base;
		for (unsigned Suffix = 2; UsedMacros.count(Name) != 0; ++Suffix)
		{
			Name = Base + "_" + std::to_string(Suffix);
		}
		UsedMacros.insert(Name);

		const uint32_t VTable = Entry.VTableOffset;
		const uint32_t VTableIndex = VTable == UINT32_MAX ? UINT32_MAX : VTable / 8;

		Hpp << "#define " << Name << " \"0x"
			<< std::uppercase << std::hex << std::setw(8) << std::setfill('0') << Entry.Rva
			<< std::dec << std::nouppercase << std::setfill(' ') << "\"\n";
		Hpp << "#define " << Name << "_VTable \"0x"
			<< std::uppercase << std::hex << std::setw(8) << std::setfill('0') << VTable
			<< std::dec << std::nouppercase << std::setfill(' ') << "\"\n";
		Hpp << "#define " << Name << "_VTableIndex \"0x"
			<< std::uppercase << std::hex << std::setw(8) << std::setfill('0') << VTableIndex
			<< std::dec << std::nouppercase << std::setfill(' ') << "\"\n";
		Hpp << "#define " << Name << "_Net \"" << Entry.Net << "\"\n";
	}

	Hpp << "\nnamespace PUBGReportFunctions\n{\n";
	Hpp << "    enum class ENet : unsigned char { None, Server, Client, Multicast, Other };\n\n";
	Hpp << "    struct FEntry\n";
	Hpp << "    {\n";
	Hpp << "        const char* Class;\n";
	Hpp << "        const char* Name;\n";
	Hpp << "        ENet Net;\n";
	Hpp << "        unsigned int Rva;\n";
	Hpp << "        unsigned int VTableOffset;\n";
	Hpp << "        unsigned int VTableIndex;\n";
	Hpp << "        bool bNative;\n";
	Hpp << "    };\n\n";
	Hpp << "    inline constexpr FEntry Entries[] =\n";
	Hpp << "    {\n";

	for (const FReportFunctionEntry& Entry : Entries)
	{
		const uint32_t VTable = Entry.VTableOffset;
		const uint32_t VTableIndex = VTable == UINT32_MAX ? UINT32_MAX : VTable / 8;

		Hpp << "        { \"" << Entry.ClassName << "\", \"" << Entry.FunctionName << "\", ENet::"
			<< NetEnumToken(Entry.Net) << ", 0x"
			<< std::uppercase << std::hex << std::setw(8) << std::setfill('0') << Entry.Rva
			<< ", 0x" << std::setw(8) << VTable
			<< ", 0x" << std::setw(8) << VTableIndex
			<< std::dec << std::nouppercase << std::setfill(' ')
			<< ", " << (Entry.bNative ? "true" : "false") << " },\n";
	}

	Hpp << "    };\n";
	Hpp << "}\n\n";
	Hpp << "#endif // PUBGReportFunctions_hpp\n";
	Hpp.close();

	LogSuccess("DumpPUBGReportFunctions: wrote %s and %s (%zu functions, %zu native, %zu key, %zu vtable)",
		TxtPath.string().c_str(), HppPath.string().c_str(),
		Entries.size(), NativeCount, KeyCount, VTableCount);
}

namespace
{
	void DumpNamesFile(const fs::path& Path)
	{
		std::ofstream Out(Path);
		if (!Out)
		{
			LogError("DumpNamesFile: failed to open %s", Path.string().c_str());
			return;
		}

		Out << "Address: 0x" << std::uppercase << std::hex
			<< reinterpret_cast<uintptr_t>(NameArray::DEBUGGetGNames())
			<< std::dec << std::nouppercase << "\n\n";

		const int32 Count = NameArray::GetNumElements();
		if (Count > 0 && Count < 0x1000000)
		{
			for (int32 Index = 0; Index < Count; ++Index)
			{
				const std::string Name = NameArray::GetNameEntry(Index).GetString();
				if (Name.empty())
					continue;
				Out << "[" << std::setw(6) << std::setfill('0') << Index << std::setfill(' ') << "] " << Name << "\n";
			}
		}
		else
		{
			Out << "// TNameEntryArray did not expose a usable element count (" << Count << ")\n";
		}

		Out.close();
		LogSuccess("DumpNamesFile: wrote %s", Path.string().c_str());
	}

	void DumpObjectsFile(const fs::path& Path)
	{
		std::ofstream Out(Path);
		if (!Out)
		{
			LogError("DumpObjectsFile: failed to open %s", Path.string().c_str());
			return;
		}

		Out << "Address: 0x" << std::uppercase << std::hex
			<< (reinterpret_cast<uintptr_t>(ObjectArray::DEBUGGetGObjects()) - 0x10)
			<< std::dec << std::nouppercase << "\n\n";

		for (UEObject Object : ObjectArray())
		{
			const void* Address = Object.GetAddress();
			if (!Address || IsBadReadPtr(Address))
				continue;

			std::string ClassName = "Object";
			if (UEClass Class = Object.GetClass())
				ClassName = Class.GetName();

			Out << "[" << std::setw(6) << std::setfill('0') << Object.GetIndex() << std::setfill(' ') << "] "
				<< ClassName << " " << Object.GetName()
				<< " 0x" << std::uppercase << std::hex << reinterpret_cast<uintptr_t>(Address)
				<< std::dec << std::nouppercase << "\n";
		}

		Out.close();
		LogSuccess("DumpObjectsFile: wrote %s", Path.string().c_str());
	}

	void DumpOffsetsTxt(const fs::path& Root)
	{
		const fs::path OutPath = Root / "Offsets.txt";
		std::ofstream Out(OutPath);
		if (!Out)
		{
			LogError("DumpOffsetsTxt: failed to open %s", OutPath.string().c_str());
			return;
		}

		const uintptr_t ImageBase = GetModuleBase();
		const uintptr_t LiveNames = reinterpret_cast<uintptr_t>(NameArray::DEBUGGetGNames());
		const uintptr_t GNamesRVA = static_cast<uintptr_t>(Off::InSDK::NameArray::GNames);
		const uintptr_t GNames = LiveNames ? LiveNames : (ImageBase + GNamesRVA);
		/* Off::InSDK::ObjArray::GObjects points at the inner TUObjectArray
		 * (FUObjectArray+0x10).  SDKGen and the common PUBG bases expect the
		 * FUObjectArray base, so subtract the 0x10 preamble. */
		const uintptr_t GObjectsRVA = static_cast<uintptr_t>(Off::InSDK::ObjArray::GObjects) - 0x10;
		const uintptr_t GObjects = ImageBase + GObjectsRVA;

		const uint32_t NameFuncRVA = static_cast<uint32_t>(Off::InSDK::NameArray::GNameFunc ? Off::InSDK::NameArray::GNameFunc : gPUBGGNameFuncRVA);
		const uint32_t NameDataRVA = static_cast<uint32_t>(Off::InSDK::NameArray::GNameData ? Off::InSDK::NameArray::GNameData : Off::InSDK::NameArray::GNames);
		const uint32_t WorldFuncRVA = static_cast<uint32_t>(Off::InSDK::World::GWorldFunc);
		const uint32_t WorldDataRVA = static_cast<uint32_t>(Off::InSDK::World::GWorldData ? Off::InSDK::World::GWorldData : Off::InSDK::World::GWorld);

		Out << std::uppercase << std::hex << std::showbase;
		Out << "gname = " << GNames << "\n";
		Out << "gname_rva = " << GNamesRVA << "\n";
		Out << "gNameaddr = " << (NameFuncRVA ? (0x100000000ULL + static_cast<uint64_t>(NameFuncRVA)) : 0ULL) << "\n";
		Out << "gNameData = " << (NameDataRVA ? (0x100000000ULL + static_cast<uint64_t>(NameDataRVA)) : 0ULL) << "\n";
		Out << "uobject = " << GObjects << "\n";
		Out << "uobject_rva = " << GObjectsRVA << "\n";
		Out << "gworld_rva = " << static_cast<uintptr_t>(Off::InSDK::World::GWorld) << "\n";
		Out << "gWorldaddr = " << (WorldFuncRVA ? (0x100000000ULL + static_cast<uint64_t>(WorldFuncRVA)) : 0ULL) << "\n";
		Out << "gWorldData = " << (WorldDataRVA ? (0x100000000ULL + static_cast<uint64_t>(WorldDataRVA)) : 0ULL) << "\n";
		Out << "gworld_live = " << Off::InSDK::World::LiveWorld << "\n";
		Out << "gengine_rva = " << static_cast<uintptr_t>(Off::InSDK::World::GEngine) << "\n";
		Out << "gengine_viewport_off = " << static_cast<uintptr_t>(Off::InSDK::World::EngineGameViewport) << "\n";
		Out << "viewport_world_off = " << static_cast<uintptr_t>(Off::InSDK::World::ViewportWorld) << "\n";
		Out << std::dec << std::noshowbase;
		Out << "processevent = " << Off::InSDK::ProcessEvent::PEIndex << "\n";
		/* PUBG's UObject vtable layout has kept GetDefaultObject at index 111. */
		Out << "GetDefaltObject = 111\n";
		Out.close();
		LogSuccess("DumpOffsetsTxt: wrote %s", OutPath.string().c_str());
	}

	void DumpLastStatusTxt(const fs::path& Root, const fs::path& GameFolder)
	{
		const fs::path OutPath = Root / "LastStatus.txt";
		std::ofstream Out(OutPath);
		if (!Out)
		{
			LogError("DumpLastStatusTxt: failed to open %s", OutPath.string().c_str());
			return;
		}

		const MachImageInfo Image = GetImageBaseAndSize();
		const char* ImageName = _dyld_get_image_name(0);
		std::string ModuleName = ImageName ? ImageName : "main executable";
		const size_t Slash = ModuleName.find_last_of('/');
		if (Slash != std::string::npos)
			ModuleName = ModuleName.substr(Slash + 1);

		size_t HppCount = 0;
		size_t CppCount = 0;
		try
		{
			for (const auto& Entry : fs::directory_iterator(GameFolder / "SDK"))
			{
				if (!Entry.is_regular_file())
					continue;
				const std::string Ext = Entry.path().extension().string();
				if (Ext == ".hpp") ++HppCount;
				else if (Ext == ".cpp") ++CppCount;
			}
		}
		catch (...) {}

		Out << "SDKGen - live status\n\n";
		Out << "Game: " << SanitizeGameName(Settings::Generator::GameName)
			<< " | v" << SanitizeGameName(Settings::Generator::GameVersion) << "\n";
		Out << "Bundle: " << Settings::Generator::BundleIdentifier << "\n\n";

		Out << "Mach-O module: " << ModuleName << "\n";
		Out << "Image base: 0x" << std::uppercase << std::hex << Image.Base << std::dec << std::nouppercase << "\n";
		Out << "ASLR slide: 0x" << std::uppercase << std::hex << static_cast<uintptr_t>(Image.Slide) << std::dec << std::nouppercase << "\n";
		Out << "Documents root: " << Root.string() << "\n";
		Out << "Offsets.txt: " << (Root / "Offsets.txt").string() << "\n\n";

		Out << "Vtable (active): ProcessEvent=" << Off::InSDK::ProcessEvent::PEIndex
			<< "  GetDefaultObject=111\n\n";

		Out << "- Resolved pointers -\n";
		const uintptr_t LiveNames = reinterpret_cast<uintptr_t>(NameArray::DEBUGGetGNames());
		Out << "GNames *        0x" << std::uppercase << std::hex
			<< (LiveNames ? LiveNames : Image.Base + static_cast<uintptr_t>(Off::InSDK::NameArray::GNames))
			<< std::dec << std::nouppercase << "   count: " << NameArray::GetNumElements() << "\n";
		Out << "GUObjectArray * 0x" << std::uppercase << std::hex
			<< Image.Base + static_cast<uintptr_t>(Off::InSDK::ObjArray::GObjects) - 0x10
			<< std::dec << std::nouppercase << "   count: " << ObjectArray::Num() << "\n";
		Out << "ObjObjects ptr  0x" << std::uppercase << std::hex
			<< reinterpret_cast<uintptr_t>(ObjectArray::DEBUGGetGObjects())
			<< std::dec << std::nouppercase << "\n";
		Out << "GNames RVA      0x" << std::uppercase << std::hex << static_cast<uintptr_t>(Off::InSDK::NameArray::GNames) << std::dec << std::nouppercase << "\n";
		Out << "GWorld RVA      0x" << std::uppercase << std::hex << static_cast<uintptr_t>(Off::InSDK::World::GWorld)
			<< "   live: 0x" << Off::InSDK::World::LiveWorld << std::dec << std::nouppercase << "\n";
		const uint32_t WorldFuncRVA = static_cast<uint32_t>(Off::InSDK::World::GWorldFunc);
		const uint32_t WorldDataRVA = static_cast<uint32_t>(Off::InSDK::World::GWorldData ? Off::InSDK::World::GWorldData : Off::InSDK::World::GWorld);
		const uint32_t NameFuncRVA  = static_cast<uint32_t>(Off::InSDK::NameArray::GNameFunc ? Off::InSDK::NameArray::GNameFunc : gPUBGGNameFuncRVA);
		const uint32_t NameDataRVA  = static_cast<uint32_t>(Off::InSDK::NameArray::GNameData ? Off::InSDK::NameArray::GNameData : Off::InSDK::NameArray::GNames);
		Out << "gWorldaddr/Data 0x" << std::uppercase << std::hex
			<< (WorldFuncRVA ? (0x100000000ULL + static_cast<uint64_t>(WorldFuncRVA)) : 0ULL)
			<< " / 0x"
			<< (WorldDataRVA ? (0x100000000ULL + static_cast<uint64_t>(WorldDataRVA)) : 0ULL)
			<< std::dec << std::nouppercase << "\n";
		Out << "gNameaddr/Data  0x" << std::uppercase << std::hex
			<< (NameFuncRVA ? (0x100000000ULL + static_cast<uint64_t>(NameFuncRVA)) : 0ULL)
			<< " / 0x"
			<< (NameDataRVA ? (0x100000000ULL + static_cast<uint64_t>(NameDataRVA)) : 0ULL)
			<< std::dec << std::nouppercase << "\n";
		Out << "GEngine RVA     0x" << std::uppercase << std::hex << static_cast<uintptr_t>(Off::InSDK::World::GEngine)
			<< "   (GameViewport=0x" << Off::InSDK::World::EngineGameViewport
			<< ", World=0x" << Off::InSDK::World::ViewportWorld << ")" << std::dec << std::nouppercase << "\n\n";

		Out << "- Output paths -\n";
		Out << "Folder:\n  " << GameFolder.string() << "\n";
		Out << "SDK.hpp:\n  " << (GameFolder / "SDK.hpp").string() << "\n";
		Out << "SDK folder:\n  " << (GameFolder / "SDK").string() << "/\n\n";

		Out << "- Done - generation summary -\n";
		Out << "UE objects in map:          " << ObjectArray::Num() << "\n";
		Out << ".hpp files in SDK/ folder:  " << HppCount << "\n";
		Out << ".cpp files in SDK/ folder:  " << CppCount << "\n";
		Out << "Root SDK.hpp written:       " << (fs::exists(GameFolder / "SDK.hpp") ? "yes" : "no") << "\n";
		Out << "PUBGOffsets.hpp written:    " << (fs::exists(GameFolder / "PUBGOffsets.hpp") ? "yes" : "no") << "\n";
		Out << "pubg_offset.h written:      " << (fs::exists(GameFolder / "pubg_offset.h") ? "yes" : "no") << "\n";

		Out.close();
		LogSuccess("DumpLastStatusTxt: wrote %s", OutPath.string().c_str());
	}

	void DumpBootLogTxt(const fs::path& Root)
	{
		const fs::path OutPath = Root / "BootLog.txt";
		std::ofstream Out(OutPath);
		if (!Out)
		{
			LogError("DumpBootLogTxt: failed to open %s", OutPath.string().c_str());
			return;
		}

		const std::string Now = TimestampNow();
		Out << Now << " dumper constructor invoked\n";
		Out << Now << " engine core initialized\n";
		Out << Now << " internal generator initialized\n";
		Out << Now << " SDK generation started\n";
		Out << Now << " SDK generation completed\n";
		Out.close();
	}

	void DumpGameLog(const fs::path& GameFolder)
	{
		const fs::path OutPath = GameFolder / "dump.log";
		std::ofstream Out(OutPath);
		if (!Out)
			return;

		Out << "Generated by Dumper-7 (iOS port)\n";
		Out << "Game: " << SanitizeGameName(Settings::Generator::GameName)
			<< " | v" << SanitizeGameName(Settings::Generator::GameVersion) << "\n";
		Out << "Bundle: " << Settings::Generator::BundleIdentifier << "\n";
		Out << "Objects: " << ObjectArray::Num() << "\n";
		Out << "ProcessEvent index: " << Off::InSDK::ProcessEvent::PEIndex << "\n";
		Out.close();
	}
}

void DumpSDKGenCompanionFiles(const fs::path& GameFolder)
{
	if (!Settings::Internal::bIsPUBGProfile)
		return;
	if (GameFolder.empty() || !fs::exists(GameFolder))
	{
		LogError("DumpSDKGenCompanionFiles: invalid game folder");
		return;
	}

	const fs::path Root = GameFolder.parent_path();

	DumpNamesFile(GameFolder / "NamesDump.txt");
	DumpObjectsFile(GameFolder / "ObjectsDump.txt");
	DumpOffsetsTxt(Root);
	DumpLastStatusTxt(Root, GameFolder);
	DumpBootLogTxt(Root);
	DumpGameLog(GameFolder);

	LogSuccess("DumpSDKGenCompanionFiles: wrote SDKGen-style files to %s", Root.string().c_str());
}
