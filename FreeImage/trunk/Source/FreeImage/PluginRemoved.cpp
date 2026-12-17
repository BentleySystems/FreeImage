// ==========================================================
// Placeholders for removed image codecs
//
// The decoders and encoders for these formats were deleted from the build
// to reduce the attack surface: KOALA, IFF/LBM, MNG, PCD, CUT, FAXG3, SGI,
// PICT, the PNM family (PBM/PGM/PPM, ASCII and raw), PFM, PCX, DDS, ICO,
// camera RAW (LibRaw) and JPEG XR (jxrlib).
//
// A format's identifier is its plugin registration index and must keep
// matching the FREE_IMAGE_FORMAT enum, so every removed format keeps its
// slot. Each placeholder only reports its name. It has no load, save,
// validate or capability procedures, and FreeImage_Initialise keeps it
// disabled (FreeImage_SetPluginEnabled refuses to enable it).
// ==========================================================

#include "FreeImage.h"
#include "Utilities.h"

#define FI_REMOVED_PLUGIN(INIT, NAME) \
	static const char * DLL_CALLCONV Format_##INIT() { return NAME; } \
	void DLL_CALLCONV INIT(Plugin *plugin, int format_id) { \
		(void)format_id; \
		plugin->format_proc = Format_##INIT; \
	}

FI_REMOVED_PLUGIN(InitKOALA, "KOALA")
FI_REMOVED_PLUGIN(InitIFF,   "IFF")
FI_REMOVED_PLUGIN(InitMNG,   "MNG")
FI_REMOVED_PLUGIN(InitPCD,   "PCD")
FI_REMOVED_PLUGIN(InitCUT,   "CUT")
FI_REMOVED_PLUGIN(InitG3,    "G3")
FI_REMOVED_PLUGIN(InitSGI,   "SGI")
FI_REMOVED_PLUGIN(InitPICT,  "PICT")
FI_REMOVED_PLUGIN(InitPCX,   "PCX")
FI_REMOVED_PLUGIN(InitDDS,   "DDS")
FI_REMOVED_PLUGIN(InitICO,   "ICO")
FI_REMOVED_PLUGIN(InitPFM,   "PFM")
FI_REMOVED_PLUGIN(InitPNM,   "PNM")   // PBM, PBMRAW, PGM, PGMRAW, PPM, PPMRAW (names given at registration)
FI_REMOVED_PLUGIN(InitRAW,   "RAW")
FI_REMOVED_PLUGIN(InitJXR,   "JXR")
