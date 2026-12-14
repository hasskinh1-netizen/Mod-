#include <algorithm>
#include <chrono>
#include <cstring>
#include <format>
#include <thread>
#include <unordered_map>
#include <vector>

#include "Utils.h"

#include "OffsetFinder/Offsets.h"
#include "OffsetFinder/OffsetFinder.h"

#include "Unreal/ObjectArray.h"
#include "Unreal/NameArray.h"

#include "Platform.h"
#include "Architecture.h"


#include "Menu/Logger.h"
void Off::InSDK::ProcessEvent::InitPE()
{
	UEObject FirstObj = ObjectArray::GetByIndex(0);
	if (!FirstObj.GetAddress())
	{
		LogError("InitPE: ObjectArray::GetByIndex(0) returned a null UObject");
		return;
	}

	void** Vft = *reinterpret_cast<void***>(FirstObj.GetAddress());
	if (!Vft || IsBadReadPtr(Vft))
	{
		LogError("InitPE: invalid vtable on UObject 0");
		return;
	}

	const int32_t FoundIdx = Architecture_x86_64::FindProcessEventIndex(Vft);
	const void*   FoundPtr = (FoundIdx >= 0) ? Vft[FoundIdx] : nullptr;

	if (!FoundPtr || FoundIdx < 0)
	{
		LogError("InitPE: ProcessEvent scorer found no candidate");
		return;
	}

	Off::InSDK::ProcessEvent::PEIndex  = FoundIdx;
	Off::InSDK::ProcessEvent::PEOffset = Platform::GetOffset(FoundPtr);

	LogInfo("PE-Index (auto): 0x%X", FoundIdx);
	LogInfo("PE-Offset: 0x%X", Off::InSDK::ProcessEvent::PEOffset);
}

void Off::InSDK::ProcessEvent::InitPE(const int32 Index, const char* const ModuleName)
{
	Off::InSDK::ProcessEvent::PEIndex = Index;

	void** VFT = *reinterpret_cast<void***>(ObjectArray::GetByIndex(0).GetAddress());

	Off::InSDK::ProcessEvent::PEOffset = Platform::GetOffset(VFT[Off::InSDK::ProcessEvent::PEIndex], ModuleName);

	LogInfo("PE-Index (manual): 0x%X", Index);
	LogInfo("PE-Offset: 0x%X", Off::InSDK::ProcessEvent::PEOffset);
}

namespace
{
	struct AddrRange
	{
		uintptr_t Start = 0;
		uintptr_t End   = 0;
	};

	bool InRanges(uintptr_t Addr, const std::vector<AddrRange>& Ranges)
	{
		for (const AddrRange& R : Ranges)
		{
			if (Addr >= R.Start && Addr < R.End)
				return true;
		}
		return false;
	}

	/* Verify that FuncAddr is a tiny read-only ARM64 leaf function (no calls,
	 * no non-SP stores, all local branches stay inside the window, ends in RET).
	 * Safe to invoke with a data pointer observed at its real callsites. */
	bool IsSafePureLeafGetter(uintptr_t FuncAddr, uintptr_t TextStart, uintptr_t TextEnd)
	{
		if ((FuncAddr & 0x3u) != 0 || FuncAddr < TextStart || FuncAddr + 4 > TextEnd)
			return false;

		constexpr size_t MaxInsns = 64;
		const uintptr_t WindowEnd = std::min(FuncAddr + MaxInsns * 4, TextEnd);
		const size_t Count = (WindowEnd - FuncAddr) / 4;
		const uint32_t* Code = reinterpret_cast<const uint32_t*>(FuncAddr);

		for (size_t i = 0; i < Count; ++i)
		{
			const uint32_t Insn = Code[i];
			const uintptr_t PC  = FuncAddr + i * 4;

			/* RET / RETAA / RETAB */
			if (Insn == 0xD65F03C0u || Insn == 0xD65F0AFFu || Insn == 0xD65F0BFFu)
				return true;

			/* Reject BL / BLR / BR / other indirect branches */
			if ((Insn & 0xFC000000u) == 0x94000000u) return false;
			if ((Insn & 0xFE000000u) == 0xD6000000u) return false;

			/* Reject SVC / HVC / SMC / BRK / HLT */
			if ((Insn & 0xFF000000u) == 0xD4000000u) return false;

			/* System instructions: allow NOP / PACIBSP / AUTIBSP / BTI hints only */
			if ((Insn & 0xFFC00000u) == 0xD5000000u)
			{
				if ((Insn & 0xFFFFF01Fu) != 0xD503201Fu)
					return false;
				continue;
			}

			/* Unconditional B: only allow local branch inside window */
			if ((Insn & 0xFC000000u) == 0x14000000u)
			{
				const int32_t Imm26 = (static_cast<int32_t>(Insn) << 6) >> 6;
				const uintptr_t Target = PC + (static_cast<intptr_t>(Imm26) << 2);
				if (Target < FuncAddr || Target >= WindowEnd)
					return false;
				continue;
			}

			/* Conditional B.cond / CBZ / CBNZ: target must stay inside window */
			if ((Insn & 0xFF000010u) == 0x54000000u || (Insn & 0x7E000000u) == 0x34000000u)
			{
				const int32_t Imm19 = (static_cast<int32_t>(Insn << 8)) >> 13;
				const uintptr_t Target = PC + (static_cast<intptr_t>(Imm19) << 2);
				if (Target < FuncAddr || Target >= WindowEnd)
					return false;
				continue;
			}

			/* TBZ / TBNZ: target must stay inside window */
			if ((Insn & 0x7E000000u) == 0x36000000u)
			{
				const int32_t Imm14 = (static_cast<int32_t>(Insn << 13)) >> 18;
				const uintptr_t Target = PC + (static_cast<intptr_t>(Imm14) << 2);
				if (Target < FuncAddr || Target >= WindowEnd)
					return false;
				continue;
			}

			/* Load/Store group: bit27 == 1 && bit25 == 0 */
			if ((Insn & 0x0A000000u) == 0x08000000u)
			{
				/* Reject load/store exclusive & LSE atomics */
				if ((Insn & 0x3F000000u) == 0x08000000u)
					return false;

				const uint32_t Rn = (Insn >> 5) & 0x1Fu;

				/* Load/store pair (LDP/STP): bit22 == 0 is store */
				if ((Insn & 0x3A000000u) == 0x28000000u)
				{
					const bool bIsLoad = ((Insn >> 22) & 0x1u) != 0;
					if (!bIsLoad && Rn != 31u)
						return false;
					continue;
				}

				/* Single-register load/store: opc == 0 (when V == 0) is store */
				if ((Insn & 0x3A000000u) == 0x38000000u)
				{
					const bool bIsSimd = ((Insn >> 26) & 0x1u) != 0;
					const uint32_t Opc = (Insn >> 22) & 0x3u;
					const bool bIsStore = bIsSimd ? ((Opc & 1u) == 0) : (Opc == 0);
					if (bIsStore && Rn != 31u)
						return false;
					continue;
				}
			}
		}

		return false;
	}

	/* Scan __TEXT,__text for `ADRP Xn, page; ADD X0, Xn, #off; [<=2 insns]; BL func`
	 * where Data lies in __DATA/__DATA_DIRTY/__DATA_CONST and `func` is a pure
	 * read-only leaf getter. Invoke top candidates to match LiveWorld (gWorldaddr/gWorldData)
	 * and optionally LiveGNames (gNameaddr/gNameData). */
	void DiscoverEncryptedGetters(uintptr_t LiveWorld, uintptr_t LiveGNames)
	{
		constexpr uintptr_t AddrMask = 0x0000FFFFFFFFFFFFULL;
		const uintptr_t WantedWorld = LiveWorld & AddrMask;
		const uintptr_t WantedNames = LiveGNames & AddrMask;
		const bool bWantWorld = (WantedWorld != 0 && (Off::InSDK::World::GWorldFunc == 0 || Off::InSDK::World::GWorldData == 0));
		const bool bWantNames = (WantedNames != 0 && (Off::InSDK::NameArray::GNameFunc == 0 || Off::InSDK::NameArray::GNameData == 0));

		if (!bWantWorld && !bWantNames)
			return;

		const MachImageInfo Image = GetImageBaseAndSize(Settings::General::DefaultModuleName);
		if (!Image.Header || !Image.Base)
			return;

		uintptr_t TextStart = 0;
		uintptr_t TextEnd   = 0;
		std::vector<AddrRange> DataRanges;

		uintptr_t CmdPtr = reinterpret_cast<uintptr_t>(Image.Header + 1);
		for (uint32_t i = 0; i < Image.Header->ncmds; ++i)
		{
			const auto* Cmd = reinterpret_cast<const struct load_command*>(CmdPtr);
			if (Cmd->cmd == LC_SEGMENT_64)
			{
				const auto* Seg = reinterpret_cast<const struct segment_command_64*>(Cmd);
				if (std::strcmp(Seg->segname, "__TEXT") == 0)
				{
					const auto* Secs = reinterpret_cast<const struct section_64*>(Seg + 1);
					for (uint32_t s = 0; s < Seg->nsects; ++s)
					{
						if (std::strcmp(Secs[s].sectname, "__text") == 0)
						{
							TextStart = Secs[s].addr + static_cast<uintptr_t>(Image.Slide);
							TextEnd   = TextStart + Secs[s].size;
							break;
						}
					}
				}
				else if (std::strcmp(Seg->segname, "__DATA") == 0 ||
				         std::strcmp(Seg->segname, "__DATA_DIRTY") == 0 ||
				         std::strcmp(Seg->segname, "__DATA_CONST") == 0)
				{
					const uintptr_t Start = Seg->vmaddr + static_cast<uintptr_t>(Image.Slide);
					DataRanges.push_back({ Start, Start + Seg->vmsize });
				}
			}
			CmdPtr += Cmd->cmdsize;
		}

		if (!TextStart || TextEnd <= TextStart + 16 || DataRanges.empty())
			return;

		std::unordered_map<uint64_t, uint32_t> PairCounts;
		PairCounts.reserve(4096);

		const uint32_t* Code = reinterpret_cast<const uint32_t*>(TextStart);
		const size_t TotalInsns = (TextEnd - TextStart) / 4;

		for (size_t i = 0; i + 4 < TotalInsns; ++i)
		{
			const uint32_t I0 = Code[i];
			/* ADRP Rd, #page */
			if ((I0 & 0x9F000000u) != 0x90000000u)
				continue;

			const uint32_t I1 = Code[i + 1];
			/* ADD X0, Rn, #imm12{, LSL #12} */
			if ((I1 & 0xFF80001Fu) != 0x91000000u)
				continue;

			const uint32_t AdrpRd = I0 & 0x1Fu;
			const uint32_t AddRn  = (I1 >> 5) & 0x1Fu;
			if (AdrpRd != AddRn)
				continue;

			/* Look up to 3 instructions ahead for BL target */
			uintptr_t FuncAddr = 0;
			for (size_t k = 2; k <= 4 && (i + k) < TotalInsns; ++k)
			{
				const uint32_t Ik = Code[i + k];
				if ((Ik & 0xFC000000u) == 0x94000000u)
				{
					const int32_t Imm26 = (static_cast<int32_t>(Ik) << 6) >> 6;
					FuncAddr = (TextStart + (i + k) * 4) + (static_cast<intptr_t>(Imm26) << 2);
					break;
				}
				/* Stop if X0 is written before BL */
				if ((Ik & 0x1Fu) == 0u && (Ik & 0x9F000000u) == 0x90000000u)
					break;
			}

			if (FuncAddr < TextStart || FuncAddr >= TextEnd)
				continue;

			const uintptr_t DataAddr = ASMUtils::ResolveADRL(TextStart + i * 4);
			if (!InRanges(DataAddr, DataRanges))
				continue;

			const uint32_t FuncRVA = static_cast<uint32_t>(FuncAddr - Image.Base);
			const uint32_t DataRVA = static_cast<uint32_t>(DataAddr - Image.Base);
			const uint64_t Key = (static_cast<uint64_t>(FuncRVA) << 32) | static_cast<uint64_t>(DataRVA);
			++PairCounts[Key];
		}

		struct Candidate
		{
			uint32_t FuncRVA;
			uint32_t DataRVA;
			uint32_t Count;
		};

		std::vector<Candidate> Candidates;
		Candidates.reserve(PairCounts.size());
		for (const auto& [Key, Count] : PairCounts)
		{
			if (Count >= 2)
			{
				Candidates.push_back({
					static_cast<uint32_t>(Key >> 32),
					static_cast<uint32_t>(Key & 0xFFFFFFFFu),
					Count
				});
			}
		}

		std::sort(Candidates.begin(), Candidates.end(),
			[](const Candidate& A, const Candidate& B) { return A.Count > B.Count; });

		std::unordered_map<uint32_t, bool> LeafCache;
		bool bFoundWorld = !bWantWorld;
		bool bFoundNames = !bWantNames;

		size_t Probed = 0;
		constexpr size_t MaxProbes = 256;

		for (const Candidate& C : Candidates)
		{
			if (bFoundWorld && bFoundNames)
				break;
			if (Probed >= MaxProbes)
				break;

			auto CacheIt = LeafCache.find(C.FuncRVA);
			bool bSafe = false;
			if (CacheIt != LeafCache.end())
			{
				bSafe = CacheIt->second;
			}
			else
			{
				bSafe = IsSafePureLeafGetter(Image.Base + C.FuncRVA, TextStart, TextEnd);
				LeafCache.emplace(C.FuncRVA, bSafe);
			}

			if (!bSafe)
				continue;

			++Probed;
			using GetterFn = uintptr_t(*)(uintptr_t);
			const auto Fn = reinterpret_cast<GetterFn>(Image.Base + C.FuncRVA);
			const uintptr_t Res = Fn(Image.Base + C.DataRVA);
			const uintptr_t CleanRes = Res & AddrMask;

			if (!bFoundWorld && CleanRes == WantedWorld)
			{
				Off::InSDK::World::GWorldFunc = static_cast<int32>(C.FuncRVA);
				Off::InSDK::World::GWorldData = static_cast<int32>(C.DataRVA);
				bFoundWorld = true;
				LogSuccess("DiscoverEncryptedGetters: gWorldaddr=0x%lX gWorldData=0x%lX (hits=%u)",
					static_cast<uintptr_t>(0x100000000ULL + C.FuncRVA),
					static_cast<uintptr_t>(0x100000000ULL + C.DataRVA),
					C.Count);
			}
			else if (!bFoundNames && CleanRes == WantedNames)
			{
				Off::InSDK::NameArray::GNameFunc = static_cast<int32>(C.FuncRVA);
				Off::InSDK::NameArray::GNameData = static_cast<int32>(C.DataRVA);
				bFoundNames = true;
				LogSuccess("DiscoverEncryptedGetters: gNameaddr=0x%lX gNameData=0x%lX (hits=%u)",
					static_cast<uintptr_t>(0x100000000ULL + C.FuncRVA),
					static_cast<uintptr_t>(0x100000000ULL + C.DataRVA),
					C.Count);
			}
		}

		LogInfo("DiscoverEncryptedGetters: scanned %zu callsite pairs, probed %zu pure-leaf getters (world=%s, names=%s)",
			Candidates.size(), Probed, bFoundWorld ? "ok" : "miss", bFoundNames ? "ok" : "miss");
	}
}

/* UWorld */
void Off::InSDK::World::InitGWorld()
{
	LogInfo("InitGWorld: searching for UWorld** GWorld via data-segment scan...");

	UEClass UWorld = ObjectArray::FindClassFast("World");
	if (!UWorld)
	{
		LogError("InitGWorld: UClass 'World' not found in ObjectArray");
		return;
	}

	/* Scan only the module's writable data segments.  The old implementation
	 * walked every Mach-O segment (including __PAGEZERO and unmapped ranges),
	 * which is both slow and unreliable on iOS 15+.  Every 8-byte slot is
	 * checked so an unstable hit (e.g. GActiveLogWorld) doesn't hide the real
	 * GWorld slot that follows it. */
	auto FindPointerInSegments = [](uintptr_t Target) -> void*
	{
		/* Same acceptance rule the reference ESP project uses for pointers
		 * (IsValidAddress): compare the 48-bit address only, so slots that hold
		 * a PAC-signed / tagged copy of the UWorld* / UEngine* are still found. */
		constexpr uintptr_t AddrMask = 0x0000FFFFFFFFFFFFULL;
		const uintptr_t Wanted = Target & AddrMask;

		const char* const Segments[] = { "__DATA", "__DATA_DIRTY", "__DATA_CONST" };
		for (const char* Segment : Segments)
		{
			SectionInfo Info = Platform::GetSectionInfo(Segment);
			if (!Info.IsValid())
				continue;

			void* Result = nullptr;
			Platform::IterateSectionWithCallback(Info, [&](void* Address) -> bool
			{
				if ((*reinterpret_cast<uintptr_t*>(Address) & AddrMask) != Wanted)
					return false;

				/* GWorld is stable; GActiveLogWorld changes while loading. */
				volatile uintptr_t* Slot = reinterpret_cast<volatile uintptr_t*>(Address);
				const uintptr_t First = *Slot & AddrMask;
				std::this_thread::sleep_for(std::chrono::milliseconds(1));
				const uintptr_t Second = *Slot & AddrMask;
				if (First != Wanted || Second != Wanted)
					return false;

				Result = Address;
				return true;
			}, alignof(uintptr_t));

			if (Result)
			{
				LogInfo("InitGWorld: pointer candidate in %s at 0x%lX", Segment, reinterpret_cast<uintptr_t>(Result));
				return Result;
			}
		}
		return nullptr;
	};

	/* Preferred source: the live GameViewport's World.  This is exactly what
	 * the generated UWorld::GetWorld() falls back to, so a stable slot for it
	 * is guaranteed to track map changes. */
	uintptr_t ViewportWorld = 0;
	uintptr_t EngineInstance = 0;
	{
		UEClass UEngine = ObjectArray::FindClassFast("Engine");
		UEClass UGameViewportClient = ObjectArray::FindClassFast("GameViewportClient");
		if (UEngine && UGameViewportClient)
		{
			UEProperty GameViewportProp = UEngine.FindMember("GameViewport");
			UEProperty WorldProp = UGameViewportClient.FindMember("World");

			if (GameViewportProp && WorldProp)
			{
				Off::InSDK::World::EngineGameViewport = GameViewportProp.GetOffset();
				Off::InSDK::World::ViewportWorld = WorldProp.GetOffset();

				for (UEObject Obj : ObjectArray())
				{
					const void* Address = Obj.GetAddress();
					if (!Address || IsBadReadPtr(Address))
						continue;
					if (Obj.HasAnyFlags(EObjectFlags::ClassDefaultObject) || !Obj.IsA(UEngine))
						continue;

					uint8* Engine = reinterpret_cast<uint8*>(Obj.GetAddress());
					uintptr_t GameViewport = *reinterpret_cast<uintptr_t*>(Engine + GameViewportProp.GetOffset());
					if (!GameViewport || IsBadReadPtr(GameViewport))
						continue;

					uintptr_t WorldPtr = *reinterpret_cast<uintptr_t*>(GameViewport + WorldProp.GetOffset());
					if (!WorldPtr || IsBadReadPtr(WorldPtr))
						continue;

					EngineInstance = reinterpret_cast<uintptr_t>(Engine);
					ViewportWorld = WorldPtr;
					Off::InSDK::World::LiveWorld = WorldPtr;
					LogInfo("InitGWorld: UEngine = 0x%lX, GameViewport->World = 0x%lX", EngineInstance, WorldPtr);
					break;
				}
			}
		}
	}

	if (EngineInstance != 0)
	{
		if (void* FoundEngine = FindPointerInSegments(EngineInstance))
		{
			Off::InSDK::World::GEngine = Platform::GetOffset(FoundEngine);
			LogSuccess("InitGWorld: GEngine-Offset = 0x%X (GameViewport=0x%X, World=0x%X)",
				Off::InSDK::World::GEngine, Off::InSDK::World::EngineGameViewport, Off::InSDK::World::ViewportWorld);
		}
	}

	if (ViewportWorld != 0)
	{
		DiscoverEncryptedGetters(ViewportWorld, reinterpret_cast<uintptr_t>(::NameArray::DEBUGGetGNames()));

		if (void* Found = FindPointerInSegments(ViewportWorld))
		{
			Off::InSDK::World::GWorld = Platform::GetOffset(Found);
			LogSuccess("InitGWorld: GWorld-Offset = 0x%X (via GameViewport)", Off::InSDK::World::GWorld);
			return;
		}
	}

	/* Fall back to any live UWorld instance (bounded to keep the scan quick). */
	std::vector<UEObject> Worlds;
	for (UEObject Obj : ObjectArray())
	{
		const void* Address = Obj.GetAddress();
		if (!Address || IsBadReadPtr(Address))
			continue;
		if (Obj.HasAnyFlags(EObjectFlags::ClassDefaultObject) || !Obj.IsA(UWorld))
			continue;

		if (reinterpret_cast<uintptr_t>(Address) == ViewportWorld)
			continue;

		Worlds.push_back(Obj);
		if (Worlds.size() >= 4)
			break;
	}

	LogInfo("InitGWorld: found %zu additional live UWorld instance(s)", Worlds.size());

	for (UEObject World : Worlds)
	{
		const uintptr_t WorldAddress = reinterpret_cast<uintptr_t>(World.GetAddress());
		if (void* Found = FindPointerInSegments(WorldAddress))
		{
			Off::InSDK::World::GWorld = Platform::GetOffset(Found);
			LogSuccess("InitGWorld: GWorld-Offset = 0x%X", Off::InSDK::World::GWorld);
			return;
		}
	}

	/* Not fatal: the generated UWorld::GetWorld() falls back to
	 * UEngine::GameViewport->World when Offsets::GWorld is zero. */
	LogInfo("InitGWorld: no stable GWorld slot found; SDK will use UEngine::GameViewport->World");
}

/* FText */
void Off::InSDK::Text::InitTextOffsets()
{
	LogInfo("InitTextOffsets: probing FText layout via Conv_StringToText...");

	if (!Off::InSDK::ProcessEvent::PEIndex)
	{
		LogError("InitTextOffsets: called before ProcessEvent was initialized (PEIndex == 0)");
		return;
	}

	auto IsValidPtr = [](void* a) -> bool
	{
		return !Platform::IsBadReadPtr(a) /* && (uintptr_t(a) & 0x1) == 0*/; // realistically, there wont be any pointers to unaligned memory
	};


	const UEFunction Conv_StringToText = ObjectArray::FindObjectFast<UEFunction>("Conv_StringToText", EClassCastFlags::Function);

	UEProperty InStringProp = nullptr;
	UEProperty ReturnProp = nullptr;

	if (!Conv_StringToText)
	{
		LogError("InitTextOffsets: Conv_StringToText UFunction not found");
		return;
	}

	for (UEProperty Prop : Conv_StringToText.GetProperties())
	{
		/* Func has 2 params, if the param is the return value assign to ReturnProp, else InStringProp*/
		if (Prop.HasPropertyFlags(EPropertyFlags::ReturnParm))
		{
			ReturnProp = Prop;
		}
		else
		{
			InStringProp = Prop;
		}
	}

	const int32 ParamSize = Conv_StringToText.GetStructSize();
	const int32 FTextSize = ReturnProp.GetSize();

	const int32 StringOffset = InStringProp.GetOffset();
	const int32 ReturnValueOffset = ReturnProp.GetOffset();

	Off::InSDK::Text::TextSize = FTextSize;


	/* Allocate and zero-initialize ParamStruct */
#pragma warning(disable: 6255)
	uint8_t* ParamPtr = static_cast<uint8_t*>(alloca(ParamSize));
	memset(ParamPtr, 0, ParamSize);

	/* Choose a, fairly random, string to later search for in FTextData */
	constexpr const TCHAR* StringText = TEXT("ThisIsAGoodString!");
	constexpr int32 StringLength = (sizeof(TEXT("ThisIsAGoodString!")) / sizeof(TCHAR));
	constexpr int32 StringLengthBytes = (sizeof(TEXT("ThisIsAGoodString!")));

	/* Initialize 'InString' in the ParamStruct */
	*reinterpret_cast<FString*>(ParamPtr + StringOffset) = StringText;

	/* This function is 'static' so the object on which we call it doesn't matter */
	ObjectArray::GetByIndex(0).ProcessEvent(Conv_StringToText, ParamPtr);

	uint8_t* FTextDataPtr = nullptr;

	/* Search for the first valid pointer inside of the FText and make the offset our 'TextDatOffset' */
	for (int32 i = 0; i < (FTextSize - sizeof(void*)); i += sizeof(void*))
	{
		void* PossibleTextDataPtr = *reinterpret_cast<void**>(ParamPtr + ReturnValueOffset + i);

		if (IsValidPtr(PossibleTextDataPtr))
		{
			FTextDataPtr = static_cast<uint8_t*>(PossibleTextDataPtr);
			Off::InSDK::Text::TextDatOffset = i;
			break;
		}
	}

	if (!FTextDataPtr)
	{
		LogError("InitTextOffsets: FTextDataPtr not found inside FText return value");
		return;
	}

	constexpr int32 MaxOffset = 0x50;
	constexpr int32 StartOffset = sizeof(void*); // FString::NumElements offset

	/* Search for a pointer pointing to a int32 Value (FString::NumElements) equal to StringLength */
	for (int32 i = StartOffset; i < MaxOffset; i += sizeof(int32))
	{
		TCHAR* PosibleStringPtr = *reinterpret_cast<TCHAR**>((FTextDataPtr + i) - sizeof(void*));
		const int32 PossibleLength = *reinterpret_cast<int32*>(FTextDataPtr + i);

		if (PossibleLength == StringLength && PosibleStringPtr && IsValidPtr(PosibleStringPtr) && memcmp(StringText, PosibleStringPtr, StringLengthBytes) == 0)
		{
			Off::InSDK::Text::InTextDataStringOffset = (i - sizeof(void*));
			break;
		}
	}

	LogInfo("Off::InSDK::Text::TextSize: 0x%X", Off::InSDK::Text::TextSize);
	LogInfo("Off::InSDK::Text::TextDatOffset: 0x%X", Off::InSDK::Text::TextDatOffset);
	LogInfo("Off::InSDK::Text::InTextDataStringOffset: 0x%X", Off::InSDK::Text::InTextDataStringOffset);
	LogSuccess("InitTextOffsets: done");
}

void Off::Init()
{
	LogInfo("Off::Init: discovering UObject / UStruct / UFunction / UProperty offsets...");

	auto OverwriteIfInvalidOffset = [](int32& Offset, int32 DefaultValue)
	{
		if (Offset == OffsetFinder::OffsetNotFound)
		{
			LogInfo("  defaulting offset to 0x%X (auto-detect missed)", DefaultValue);
			Offset = DefaultValue;
		}
	};

	// --- UObject ---
	Off::UObject::Flags = OffsetFinder::FindUObjectFlagsOffset();
	OverwriteIfInvalidOffset(Off::UObject::Flags, sizeof(void*)); // right after VTable
	LogInfo("Off::UObject::Flags: 0x%X", Off::UObject::Flags);

	Off::UObject::Index = OffsetFinder::FindUObjectIndexOffset();
	OverwriteIfInvalidOffset(Off::UObject::Index, (Off::UObject::Flags + sizeof(int32))); // right after Flags
	LogInfo("Off::UObject::Index: 0x%X", Off::UObject::Index);

	Off::UObject::Class = OffsetFinder::FindUObjectClassOffset();
	OverwriteIfInvalidOffset(Off::UObject::Class, (Off::UObject::Index + sizeof(int32))); // right after Index
	LogInfo("Off::UObject::Class: 0x%X", Off::UObject::Class);

	Off::UObject::Outer = OffsetFinder::FindUObjectOuterOffset();
	LogInfo("Off::UObject::Outer: 0x%X", Off::UObject::Outer);

	Off::UObject::Name = OffsetFinder::FindUObjectNameOffset();
	OverwriteIfInvalidOffset(Off::UObject::Name, (Off::UObject::Class + sizeof(void*))); // right after Class
	LogInfo("Off::UObject::Name: 0x%X", Off::UObject::Name);

	OverwriteIfInvalidOffset(Off::UObject::Outer, (Off::UObject::Name + sizeof(int32) + sizeof(int32)));  // right after Name

	OffsetFinder::InitFNameSettings();

	::NameArray::PostInit();

	// --- UStruct / UField / UClass header ---
	// CastFlags must come first (FindChildOffset uses it).
	Off::UClass::CastFlags = OffsetFinder::FindCastFlagsOffset();
	LogInfo("Off::UClass::CastFlags: 0x%X", Off::UClass::CastFlags);

	Off::UStruct::Children = OffsetFinder::FindChildOffset();
	LogInfo("Off::UStruct::Children: 0x%X", Off::UStruct::Children);

	Off::UField::Next = OffsetFinder::FindUFieldNextOffset();
	LogInfo("Off::UField::Next: 0x%X", Off::UField::Next);

	Off::UStruct::SuperStruct = OffsetFinder::FindSuperOffset();
	LogInfo("Off::UStruct::SuperStruct: 0x%X", Off::UStruct::SuperStruct);

	Off::UStruct::Size = OffsetFinder::FindStructSizeOffset();
	LogInfo("Off::UStruct::Size: 0x%X", Off::UStruct::Size);

	Off::UStruct::MinAlignment = OffsetFinder::FindMinAlignmentOffset();
	LogInfo("Off::UStruct::MinAlignment: 0x%X", Off::UStruct::MinAlignment);

	Off::UClass::CastFlags = OffsetFinder::FindCastFlagsOffset();
	LogInfo("Off::UClass::CastFlags: 0x%X (recomputed)", Off::UClass::CastFlags);

	// CastFlags are now usable for downstream checks.

	if (Settings::Internal::bUseFProperty)
	{
		LogInfo("Game uses FProperty system (UE 4.25+)");

		Off::UStruct::ChildProperties = OffsetFinder::FindChildPropertiesOffset();
		LogInfo("Off::UStruct::ChildProperties: 0x%X", Off::UStruct::ChildProperties);

		OffsetFinder::FixupHardcodedOffsets(); // must run after FindChildPropertiesOffset

		Off::FField::Next = OffsetFinder::FindFFieldNextOffset();
		LogInfo("Off::FField::Next: 0x%X", Off::FField::Next);

		Off::FField::Class = OffsetFinder::FindFFieldClassOffset();
		LogInfo("Off::FField::Class: 0x%X", Off::FField::Class);

		// If you're crashing here, try NewFindFFieldNameOffset() instead.
		Off::FField::Name = OffsetFinder::FindFFieldNameOffset();

		if (Off::FField::Name == OffsetFinder::OffsetNotFound)
		{
			LogInfo("FindFFieldNameOffset missed - falling back to NewFindFFieldNameOffset()");
			Off::FField::Name = OffsetFinder::NewFindFFieldNameOffset();
		}

		LogInfo("Off::FField::Name: 0x%X", Off::FField::Name);

		/* FNameSize may be wrong at this point; FField::Flags isn't critical and gets
		 * fixed later in OffsetFinder::PostInitFNameSettings(). */
		Off::FField::Flags = Off::FField::Name + Off::InSDK::Name::FNameSize;
		LogInfo("Off::FField::Flags: 0x%X (provisional)", Off::FField::Flags);

		Off::FField::EditorOnlyMetadata = OffsetFinder::FindFFieldEditorOnlyMetaDataOffset();
		if (Off::FField::EditorOnlyMetadata != OffsetFinder::OffsetNotFound)
			LogInfo("Off::FField::EditorOnlyMetadata: 0x%X", Off::FField::EditorOnlyMetadata);
		else
			LogInfo("Off::FField::EditorOnlyMetadata: not present (shipping build)");

		Off::FFieldClass::CastFlags = OffsetFinder::FindFieldClassCastFlagsOffset();
		LogInfo("Off::FFieldClass::CastFlags: 0x%X", Off::FFieldClass::CastFlags);
	}
	else
	{
		LogInfo("Game uses legacy UProperty system (UE <= 4.24)");
	}

	Off::UStruct::StructBaseChain = OffsetFinder::FindStructBaseChainOffset();
	if (Off::UStruct::StructBaseChain != OffsetFinder::OffsetNotFound)
		LogInfo("Off::UStruct::StructBaseChain: 0x%X", Off::UStruct::StructBaseChain);
	else
		LogInfo("Off::UStruct::StructBaseChain: not present (using slower IsA path)");

	Off::UClass::ClassDefaultObject = OffsetFinder::FindDefaultObjectOffset();
	LogInfo("Off::UClass::ClassDefaultObject: 0x%X", Off::UClass::ClassDefaultObject);

	Off::UClass::ImplementedInterfaces = OffsetFinder::FindImplementedInterfacesOffset();
	LogInfo("Off::UClass::ImplementedInterfaces: 0x%X", Off::UClass::ImplementedInterfaces);

	Off::UEnum::Names = OffsetFinder::FindEnumNamesOffset();
	LogInfo("Off::UEnum::Names: 0x%X", Off::UEnum::Names);

	Off::UFunction::FunctionFlags = OffsetFinder::FindFunctionFlagsOffset();
	LogInfo("Off::UFunction::FunctionFlags: 0x%X", Off::UFunction::FunctionFlags);

	Off::UFunction::ExecFunction = OffsetFinder::FindFunctionNativeFuncOffset();
	LogInfo("Off::UFunction::ExecFunction: 0x%X", Off::UFunction::ExecFunction);

	// --- Property ---
	Off::Property::ElementSize = OffsetFinder::FindElementSizeOffset();
	LogInfo("Off::Property::ElementSize: 0x%X", Off::Property::ElementSize);

	Off::Property::ArrayDim = OffsetFinder::FindArrayDimOffset();
	LogInfo("Off::Property::ArrayDim: 0x%X", Off::Property::ArrayDim);

	Off::Property::Offset_Internal = OffsetFinder::FindOffsetInternalOffset();
	LogInfo("Off::Property::Offset_Internal: 0x%X", Off::Property::Offset_Internal);

	Off::Property::PropertyFlags = OffsetFinder::FindPropertyFlagsOffset();
	LogInfo("Off::Property::PropertyFlags: 0x%X", Off::Property::PropertyFlags);

	Off::BoolProperty::Base = OffsetFinder::FindBoolPropertyBaseOffset();
	LogInfo("Off::BoolProperty::Base: 0x%X", Off::BoolProperty::Base);

	Off::EnumProperty::Base = OffsetFinder::FindEnumPropertyBaseOffset();
	LogInfo("Off::EnumProperty::Base: 0x%X", Off::EnumProperty::Base);

	if (Off::EnumProperty::Base == OffsetFinder::OffsetNotFound)
	{
		Off::InSDK::Properties::PropertySize = Off::BoolProperty::Base;
		Off::EnumProperty::Base = Off::BoolProperty::Base;
	}
	else
	{
		Off::InSDK::Properties::PropertySize = Off::EnumProperty::Base;
	}
	LogInfo("Off::InSDK::Properties::PropertySize: 0x%X", Off::InSDK::Properties::PropertySize);

	Off::ObjectProperty::PropertyClass = OffsetFinder::FindObjectPropertyClassOffset();
	OverwriteIfInvalidOffset(Off::ObjectProperty::PropertyClass, Off::InSDK::Properties::PropertySize);
	LogInfo("Off::ObjectProperty::PropertyClass: 0x%X", Off::ObjectProperty::PropertyClass);

	Off::ByteProperty::Enum = OffsetFinder::FindBytePropertyEnumOffset();
	OverwriteIfInvalidOffset(Off::ByteProperty::Enum, Off::InSDK::Properties::PropertySize);
	LogInfo("Off::ByteProperty::Enum: 0x%X", Off::ByteProperty::Enum);

	Off::StructProperty::Struct = OffsetFinder::FindStructPropertyStructOffset();
	OverwriteIfInvalidOffset(Off::StructProperty::Struct, Off::InSDK::Properties::PropertySize);
	LogInfo("Off::StructProperty::Struct: 0x%X", Off::StructProperty::Struct);

	Off::DelegateProperty::SignatureFunction = OffsetFinder::FindDelegatePropertySignatureFunctionOffset();
	OverwriteIfInvalidOffset(Off::DelegateProperty::SignatureFunction, Off::InSDK::Properties::PropertySize);
	LogInfo("Off::DelegateProperty::SignatureFunction: 0x%X", Off::DelegateProperty::SignatureFunction);

	Off::ArrayProperty::Inner = OffsetFinder::FindInnerTypeOffset(Off::InSDK::Properties::PropertySize);
	LogInfo("Off::ArrayProperty::Inner: 0x%X", Off::ArrayProperty::Inner);

	Off::SetProperty::ElementProp = OffsetFinder::FindSetPropertyBaseOffset(Off::InSDK::Properties::PropertySize);
	LogInfo("Off::SetProperty::ElementProp: 0x%X", Off::SetProperty::ElementProp);

	Off::MapProperty::Base = OffsetFinder::FindMapPropertyBaseOffset(Off::InSDK::Properties::PropertySize);
	LogInfo("Off::MapProperty::Base: 0x%X", Off::MapProperty::Base);

	Off::InSDK::ULevel::Actors = OffsetFinder::FindLevelActorsOffset();
	LogInfo("Off::InSDK::ULevel::Actors: 0x%X", Off::InSDK::ULevel::Actors);

	Off::InSDK::UDataTable::RowMap = OffsetFinder::FindDatatableRowMapOffset();
	LogInfo("Off::InSDK::UDataTable::RowMap: 0x%X", Off::InSDK::UDataTable::RowMap);

	OffsetFinder::PostInitFNameSettings();

	Off::FieldPathProperty::FieldClass = Off::InSDK::Properties::PropertySize;
	Off::OptionalProperty::ValueProperty = Off::InSDK::Properties::PropertySize;

	Off::ClassProperty::MetaClass = Off::ObjectProperty::PropertyClass + sizeof(void*); // 0x8 inherited from ObjectProperty

	LogSuccess("Off::Init: done");
}

void PropertySizes::Init()
{
	InitTDelegateSize();
	InitFFieldPathSize();
	InitTMulticastInlineDelegateSize();
}

void PropertySizes::InitTDelegateSize()
{
	/* If the AudioComponent class or the OnQueueSubtitles member weren't found, fallback to looping GObjects and looking for a Delegate. */
	auto OnPropertyNotFound = [&]() -> void
	{
		for (UEObject Obj : ObjectArray())
		{
			if (!Obj.IsA(EClassCastFlags::Struct))
				continue;

			for (UEProperty Prop : Obj.Cast<UEClass>().GetProperties())
			{
				if (Prop.IsA(EClassCastFlags::DelegateProperty))
				{
					PropertySizes::DelegateProperty = Prop.GetSize();
					return;
				}
			}
		}
	};

	const UEClass AudioComponentClass = ObjectArray::FindClassFast("AudioComponent");

	if (!AudioComponentClass)
		return OnPropertyNotFound();

	const UEProperty OnQueueSubtitlesProp = AudioComponentClass.FindMember("OnQueueSubtitles", EClassCastFlags::DelegateProperty);

	if (!OnQueueSubtitlesProp)
		return OnPropertyNotFound();

	PropertySizes::DelegateProperty = OnQueueSubtitlesProp.GetSize();
}

void PropertySizes::InitFFieldPathSize()
{
	if (!Settings::Internal::bUseFProperty)
		return;

	/* If the SetFieldPathPropertyByName function or the Value parameter weren't found, fallback to looping GObjects and looking for a Delegate. */
	auto OnPropertyNotFound = [&]() -> void
	{
		for (UEObject Obj : ObjectArray())
		{
			if (!Obj.IsA(EClassCastFlags::Struct))
				continue;

			for (UEProperty Prop : Obj.Cast<UEClass>().GetProperties())
			{
				if (Prop.IsA(EClassCastFlags::FieldPathProperty))
				{
					PropertySizes::FieldPathProperty = Prop.GetSize();
					return;
				}
			}
		}
	};

	const UEFunction SetFieldPathPropertyByNameFunc = ObjectArray::FindObjectFast<UEFunction>("SetFieldPathPropertyByName", EClassCastFlags::Function);

	if (!SetFieldPathPropertyByNameFunc)
		return OnPropertyNotFound();

	const UEProperty ValueParamProp = SetFieldPathPropertyByNameFunc.FindMember("Value", EClassCastFlags::FieldPathProperty);

	if (!ValueParamProp)
		return OnPropertyNotFound();

	PropertySizes::FieldPathProperty = ValueParamProp.GetSize();
}

void PropertySizes::InitTMulticastInlineDelegateSize()
{
	/* If the AudioComponent class or the OnQueueSubtitles member weren't found, fallback to looping GObjects and looking for a Delegate. */
	auto OnPropertyNotFound = [&]() -> void
		{
			for (UEObject Obj : ObjectArray())
			{
				if (!Obj.IsA(EClassCastFlags::Struct))
					continue;

				for (UEProperty Prop : Obj.Cast<UEClass>().GetProperties())
				{
					if (Prop.IsA(EClassCastFlags::MulticastInlineDelegateProperty))
					{
						PropertySizes::DelegateProperty = Prop.GetSize();
						return;
					}
				}
			}
		};

	const UEClass EmitterClass = ObjectArray::FindClassFast("Emitter");

	if (!EmitterClass)
		return OnPropertyNotFound();

	const UEProperty OnParticleSpawn = EmitterClass.FindMember("OnParticleSpawn", EClassCastFlags::MulticastDelegateProperty);

	if (!OnParticleSpawn)
		return OnPropertyNotFound();

	PropertySizes::MulticastInlineDelegateProperty = OnParticleSpawn.GetSize();
}