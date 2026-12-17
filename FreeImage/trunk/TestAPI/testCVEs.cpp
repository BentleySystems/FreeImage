#ifdef WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include "TestSuite.h"

#include <string>
#include <string.h>
#include <math.h>
#include <stdio.h>
#include <vector>
#ifndef WIN32
#include <unistd.h>
#endif

enum CVEExpectation {
	RejectImage,
	DecodeOrReject,
	DecodeRequired,
	DisabledCodec,
	// The fixture must decode to a bitmap with pixels on both entry points;
	// rejection fails. For corrupt inputs whose fixed loader is known to keep
	// the decodable part (no control pixels to compare, unlike DecodeRequired).
	DecodeAny
};

struct CVECase;

// Synthetic cases build their input in the worker instead of reading a
// committed fixture. The function receives the case (including `variant`) and
// performs its own file + memory loads and assertions.
typedef bool (*SyntheticCheck)(const CVECase &test);

#define SYNTHETIC_FIXTURE "(synthetic)"

struct CVECase {
	const char *id;
	const char *fixture;
	FREE_IMAGE_FORMAT format;
	int flags;
	CVEExpectation expectation;
	// When true, both the file and the from-memory autodetection must name this
	// case's decoder; a generic FIF_UNKNOWN is not acceptable. Used by the
	// reconstructed XPM cases to prove the magic is recognised even though the
	// decoder is disabled.
	bool requireExactFormat;
	// Non-NULL for in-worker generated inputs (fixture == SYNTHETIC_FIXTURE).
	SyntheticCheck synthetic;
	int variant;
};

// Synthetic families (defined after the guard-message capture helpers).
static bool runTIFFPhotoshopThumbnailCase(const CVECase &test);
static bool runExifDirectoryCase(const CVECase &test);
static bool runHDRDimensionCase(const CVECase &test);
static bool runGIFPlaybackCase(const CVECase &test);
static bool runWBMPHeaderCase(const CVECase &test);
static bool runTIFFLogLuvCase(const CVECase &test);
static bool runMetadataEmptyModelCase(const CVECase &test);
static bool runJNGChunkCase(const CVECase &test);
static bool runExifTagTypeCase(const CVECase &test);
static bool runIPTCRecordVersionCase(const CVECase &test);
static bool runConvertRGBFCase(const CVECase &test);
static bool runUINT16PhotometricCase(const CVECase &test);
static bool runWBMPSaveDimensionCase(const CVECase &test);
static bool runFillBackgroundCase(const CVECase &test);
static bool runDitherCase(const CVECase &test);
static bool runRescaleRectCase(const CVECase &test);
static bool runFattal02SizeCase(const CVECase &test);
static bool runEnlargeCanvasCase(const CVECase &test);
static bool runJPEGTransformErrorCase(const CVECase &test);
static bool runTIFFLayoutCase(const CVECase &test);
static bool runEXRWindowCase(const CVECase &test);
static bool runTARGAThumbnailCase(const CVECase &test);
static bool runTIFFGreyAlphaCase(const CVECase &test);
static bool runTARGAColorMapCase(const CVECase &test);
static bool runGIFLZWCase(const CVECase &test);
static bool runHDRShortReadCase(const CVECase &test);
static bool runJPEGMarkerCase(const CVECase &test);
static bool runJNGNestedCase(const CVECase &test);
// Format round-trip / decode validation, implemented in testFormats.cpp.
static bool runFormatCase(const CVECase &test) {
	return runFormatTest(test.format, test.variant, test.id);
}

// Legacy codecs that FreeImage_Initialise switches off (Plugin.cpp,
// DisableLegacyCodecs): the codec must not be reachable by content detection,
// by an explicit format id, or by re-enabling the plugin.
static bool runLegacyCodecDisabledCase(const CVECase &test) {
	const FREE_IMAGE_FORMAT fif = test.format;
	bool passed = true;

	if (FreeImage_IsPluginEnabled(fif)) {
		printf("[FAIL] %s: plugin is still enabled\n", test.id);
		passed = false;
	}
	// Re-enabling must not bring the decoder back.
	FreeImage_SetPluginEnabled(fif, TRUE);
	if (FreeImage_FIFSupportsReading(fif) || FreeImage_FIFSupportsWriting(fif)
		|| FreeImage_FIFSupportsICCProfiles(fif) || FreeImage_FIFSupportsNoPixels(fif)) {
		printf("[FAIL] %s: decoder or encoder is reachable after re-enabling\n", test.id);
		passed = false;
	}
	for (int depth = 1; depth <= 128; ++depth) {
		if (FreeImage_FIFSupportsExportBPP(fif, depth)) {
			printf("[FAIL] %s: still reports export bit depth %d\n", test.id, depth);
			passed = false;
			break;
		}
	}
	for (int type = FIT_BITMAP; type <= FIT_RGBAF; ++type) {
		if (FreeImage_FIFSupportsExportType(fif, (FREE_IMAGE_TYPE)type)) {
			printf("[FAIL] %s: still reports export type %d\n", test.id, type);
			passed = false;
			break;
		}
	}

	// An explicit load of arbitrary bytes returns nothing.
	BYTE bytes[256];
	memset(bytes, 0, sizeof(bytes));
	FIMEMORY *stream = FreeImage_OpenMemory(bytes, (DWORD)sizeof(bytes));
	FIBITMAP *bitmap = stream ? FreeImage_LoadFromMemory(fif, stream, 0) : NULL;
	if (bitmap) {
		printf("[FAIL] %s: explicit load returned a bitmap\n", test.id);
		FreeImage_Unload(bitmap);
		passed = false;
	}
	if (stream) FreeImage_CloseMemory(stream);
	return passed;
}
// Rotation validation, implemented in testRotate.cpp. The format only has to
// name an always-available decoder for the prerequisite check.
static bool runRotateCase(const CVECase &test) {
	return runRotateTest(test.variant, test.id);
}

// TIFF Photoshop-resource thumbnail variants (psdThumbnail::Read).
enum {
	PSDT_RAW_OK, PSDT_JPEG_OK, PSDT_ROWBYTES, PSDT_BPP, PSDT_HEIGHT_NEG, PSDT_WIDTH_ZERO,
	PSDT_TRUNCATED, PSDT_SHORT_RESOURCE, PSDT_OVERSIZE_RESOURCE, PSDT_FORMAT_UNKNOWN,
	PSDT_JPEG_GARBAGE, PSDT_DISPLAYINFO_THROW, PSDT_ODD_RAW_OK, PSDT_ODD_PAD_COMPLETES_ROW
};

// Shared EXIF directory-parser variants (jpeg_read_exif_dir and callers).
enum {
	EXIF_CONTROL, EXIF_IFD0_AT_END, EXIF_IFD0_STRADDLE, EXIF_SUBIFD_COUNT_AT_END,
	EXIF_SUBIFD_ENTRY_STRADDLE, EXIF_MAKERNOTE_OUTSIDE, EXIF_MAKERNOTE_SHORT_SIGNATURE,
	EXIF_CANON_SUBTAG_WIDTH, EXIF_IFD1_COUNT_AT_END, EXIF_APP1_SHORT_HEADER, EXIF_APP1_TINY
};

// HDR dimension-line (rgbe_ParseSize) variants.
enum {
	HDR_FLAT_OK, HDR_RLE_ROUNDTRIP_OK, HDR_PLUS_X_OK, HDR_WHITESPACE_OK, HDR_ONE_BY_ONE_OK,
	HDR_ZERO_HEIGHT, HDR_ZERO_WIDTH, HDR_NEGATIVE, HDR_ABOVE_INT_MAX, HDR_ERANGE,
	HDR_MISSING_VALUE, HDR_MISSING_TAG, HDR_NON_NUMERIC, HDR_TRUNCATED_PIXELS,
	HDR_LINE_LONGEST_OK, HDR_LINE_FILLS_BUFFER
};

// WBMP end-of-file variants (runWBMPHeaderCase).
enum {
	WBMPH_CONTROL, WBMPH_TRUNCATED_PIXELS, WBMPH_EXT_BITFIELD_EOF, WBMPH_EXT_PARAMS_EOF, WBMPH_FIXHEADER_EOF
};

// TIFF LogLuv sample layout variants (runTIFFLogLuvCase).
enum {
	LOGLUV_CONTROL, LOGLUV_ONE_SAMPLE
};

// Metadata model left without tags (runMetadataEmptyModelCase).
enum {
	MDEMPTY_REJECTED_TAG, MDEMPTY_LAST_TAG_REMOVED
};

// MNG/JNG chunk reader variants (runJNGChunkCase).
enum {
	JNGC_CONTROL, JNGC_SIGNATURE_ONLY, JNGC_TRUNCATED_LENGTH, JNGC_MISSING_CRC,
	JNGC_PNG_CHUNK_LENGTH_WRAPS, JNGC_PHYS_SHORT, JNGC_BKGD_SHORT, JNGC_TEXT_NO_SEPARATOR
};

// Exif tags stored with a type other than the one their ID implies
// (runExifTagTypeCase).
enum {
	EXIFT_CONTROL, EXIFT_ORIENTATION_BYTE, EXIFT_COLORSPACE_BYTE, EXIFT_FNUMBER_SHORT,
	EXIFT_FNUMBER_EMPTY, EXIFT_FNUMBER_LONG_MIN, EXIFT_SHUTTER_LARGE, EXIFT_LONG_EMPTY
};

// IPTC ApplicationRecordVersion records (runIPTCRecordVersionCase).
enum {
	IPTCV_CONTROL, IPTCV_ONE_BYTE, IPTCV_LONG_RECORD
};

// FreeImage_ConvertToRGBF sources (runConvertRGBFCase).
enum {
	RGBF_CONTROL_24, RGBF_16BIT_555, RGBF_16BIT_565
};

// PhotometricInterpretation on a FIT_UINT16 image (runUINT16PhotometricCase).
enum {
	PHOTO_CONTROL_SHORT, PHOTO_BYTE
};

// WBMP writer dimensions (runWBMPSaveDimensionCase).
enum {
	WBMPS_CONTROL, WBMPS_WIDTH_16384, WBMPS_HEIGHT_49160
};

// FreeImage_FillBackground on FIT_BITMAP images (runFillBackgroundCase).
enum {
	FILLBG_CONTROL_OPAQUE, FILLBG_BLEND, FILLBG_4BIT_EVEN, FILLBG_4BIT_ODD
};

// FreeImage_Dither algorithms (runDitherCase).
enum {
	DITHER_CONTROL, DITHER_INVALID
};

// FreeImage_RescaleRect pixel types (runRescaleRectCase).
enum {
	RRECT_CONTROL_24, RRECT_FLOAT, RRECT_RGBF, RRECT_UINT16, RRECT_RGBA16, RRECT_565, RRECT_EMPTY
};

// FreeImage_TmoFattal02 sizes (runFattal02SizeCase).
enum {
	FATTAL_CONTROL_64, FATTAL_16
};

// FreeImage_EnlargeCanvas margins (runEnlargeCanvasCase).
enum {
	CANVAS_CONTROL, CANVAS_NEGATIVE_WIDTH_24, CANVAS_NEGATIVE_HEIGHT_8
};

// FreeImage_JPEGTransformCombinedFromMemory sources (runJPEGTransformErrorCase).
enum {
	JPEGT_CONTROL, JPEGT_BAD_SPECTRAL_SELECTION
};

// TIFF sizes from the file against the loader's own buffers (runTIFFLayoutCase).
enum {
	TIFFL_RGBA_CONTROL, TIFFL_RGBA_RASTER_WRAPS,
	TIFFL_TILED_CONTROL, TIFFL_TILED_WIDE_PIXEL,
	TIFFL_CMYK_CONTROL, TIFFL_CMYK_CONTIG_NARROW, TIFFL_CMYK_SEPARATE_WIDE_SAMPLE
};

// EXR data windows (runEXRWindowCase).
enum {
	EXRW_RGB_FAR_WINDOW_CONTROL, EXRW_YCA_ROWS, EXRW_YCA_FAR_WINDOW
};

// TARGA 2.0 postage stamp (runTARGAThumbnailCase).
enum {
	TGAT_CONTROL, TGAT_OVERSIZE, TGAT_ONE_BYTE
};

// TIFF 8-bit grey + alpha (runTIFFGreyAlphaCase).
enum {
	TIFFGA_CONTROL, TIFFGA_EXTRA_SAMPLE, TIFFGA_SIGNED
};

// TARGA colour map with a first entry index (runTARGAColorMapCase).
enum {
	TGAC_CONTROL, TGAC_FIRST_ENTRY
};

// GIF LZW decoder (runGIFLZWCase).
enum {
	GIFL_CONTROL, GIFL_WIDE_CODE_SIZE, GIFL_STALE_ENTRY
};

// HDR pixel reads that stop short of the file's data (runHDRShortReadCase).
enum {
	HDRS_FLAT_SHORT_PIXEL, HDRS_RLE_SHORT_RUN
};

// JPEG APP0 markers (runJPEGMarkerCase).
enum {
	JPEGM_APP0_EMPTY, JPEGM_JFXX_CONTROL, JPEGM_JFXX_NESTED, JPEGM_EXIF_NESTED
};

// JNG with a JDAT stream that is not a JPEG image (runJNGNestedCase).
enum {
	JNGN_NESTED
};

// GIF playback compositor (PluginGIF.cpp, GIF_PLAYBACK) variants.
enum {
	GIFP_CONTROL, GIFP_FRAME_PAST_RIGHT, GIFP_FRAME_FAR_RIGHT, GIFP_FRAME_OFFSCREEN,
	GIFP_DISPOSE_PAST_RIGHT, GIFP_NO_GCE
};

static const CVECase cveCases[] = {
		// CVE-2015-0852 - PCX dimension underflow when the window fields are
		// reversed. Four reconstructed fixtures (all generated by
		// gen_cve_2015_0852.py, byte-deterministic):
		//   CVE-2015-0852.pcx   : combined reversed window (left=10,right=5,
		//                          top=10,bottom=5).
		//   CVE-2015-0852-h.pcx : horizontal half only (left=10,right=5,
		//                          top=10,bottom=11).
		//   CVE-2015-0852-v.pcx : vertical half only (left=10,right=11,
		//                          top=10,bottom=5).
		//   CVE-2015-0852-ok.pcx: valid 2x2 24-bit RLE control with a complete
		//                          raster body; must decode to exact pixels.
		// The PluginPCX guard (PluginPCX.cpp:389
		// `if((left >= right) || (top >= bottom)) throw FI_MSG_ERROR_PARSING;`)
		// must reject each reversed fixture via both load paths, while the ok
		// control must decode and reproduce its expected pixels. The h/v
		// single-axis fixtures let a regression that drops either guard operand
		// be caught on its own axis; the ok control uses a decode-required
		// assertion (not DecodeOrReject), so a regression that rejects every PCX
		// cannot satisfy it.
		{ "CVE-2015-0852",    "POCFiles/CVE-2015-0852.pcx",    FIF_PCX, 0, DisabledCodec, false },
		{ "CVE-2015-0852-h",  "POCFiles/CVE-2015-0852-h.pcx",  FIF_PCX, 0, DisabledCodec, false },
		{ "CVE-2015-0852-v",  "POCFiles/CVE-2015-0852-v.pcx",  FIF_PCX, 0, DisabledCodec, false },
		{ "CVE-2015-0852-ok", "POCFiles/CVE-2015-0852-ok.pcx", FIF_PCX, 0, DisabledCodec, false },
		// CVE-2016-5684 - XPM out-of-bounds read/write in the colour-definition
		// tab-substitution of PluginXPM.cpp Load() (Talos TALOS-2016-0189; the
		// advisory says "XMP" but the affected code is XPM). The historical
		// parser slices the first `cpp` bytes of a colour-definition string with
		// std::string(str, cpp) and points `keys = str + cpp`, then does an
		// out-of-bounds tab-to-space substitution over `keys`; a crafted `cpp`
		// (the 4th %d of the info line) moves `keys` past the string. This is
		// the reported defect. No vendor POC was published (Seebug "Unavailable
		// PoC") and the initial-import revision f453967 already guards cpp<=0 and
		// strlen(str)<cpp, so it is not, by itself, a verified-unpatched
		// reference; these are malformed-input rejection regressions, not a
		// demonstrated OOB. Four byte-deterministic fixtures (gen_cve_2016_5684.py)
		// are identical except the single chars-per-pixel integer:
		//   CVE-2016-5684.xpm        cpp=1, a well-formed control.
		//   CVE-2016-5684-cpp0.xpm   cpp=0 (refused by the cpp <= 0 guard).
		//   CVE-2016-5684-cppneg.xpm cpp=-1 (refused by the cpp <= 0 guard).
		//   CVE-2016-5684-cppbig.xpm cpp=13, larger than the complete
		//                          colour-definition string (12 bytes) -> refused
		//                          by the strlen(str) < cpp guard.
		// The fork disables XPM: the loader was removed (b72b548) and the plugin
		// is recognition-only (load_proc/save_proc NULL), so the "/* XPM */"
		// magic is still recognised by the Validate callback even though decoding
		// is gone. requireExactFormat=true makes autodetection name FIF_XPM on both
		// the file and the from-memory paths (a generic FIF_UNKNOWN would not
		// prove the magic was seen). DisabledCodec additionally requires every
		// capability query to report unsupported, plus file/memory rejection.
		// POCFiles/xpm_ref.py accepts the control in a limited syntax model;
		// it does not decode pixels or prove historical decoder behavior.
		// An accidental re-enablement that decoded the control would fail here.
		// The cpp variants run the
		// default and FIF_LOAD_NOPIXELS modes.
		{ "CVE-2016-5684",        "POCFiles/CVE-2016-5684.xpm",        FIF_XPM, 0, DisabledCodec, true },
		{ "CVE-2016-5684-cpp0",   "POCFiles/CVE-2016-5684-cpp0.xpm",   FIF_XPM, 0, DisabledCodec, true },
		{ "CVE-2016-5684-cppneg", "POCFiles/CVE-2016-5684-cppneg.xpm", FIF_XPM, 0, DisabledCodec, true },
		{ "CVE-2016-5684-cppbig", "POCFiles/CVE-2016-5684-cppbig.xpm", FIF_XPM, 0, DisabledCodec, true },
	{"CVE-2019-12211", "POCFiles/CVE-2019-12211.tiff", FIF_TIFF, 0, DecodeOrReject, false},
	{"CVE-2019-12213", "POCFiles/CVE-2019-12213.tiff", FIF_TIFF, 0, DecodeOrReject, false},
	{"CVE-2020-21426", "POCFiles/CVE-2020-21426.exr", FIF_EXR, 0, DecodeOrReject, false},
	{"CVE-2020-21427", "POCFiles/CVE-2020-21427.bmp", FIF_BMP, 0, DecodeOrReject, false},
	{"CVE-2020-21428", "POCFiles/CVE-2020-21428.dds", FIF_DDS, 0, DisabledCodec, false},
	{"CVE-2020-22524", "POCFiles/CVE-2020-22524.pfm", FIF_PFM, 0, DisabledCodec, false},
	{"CVE-2020-24292", "POCFiles/CVE-2020-24292.ico", FIF_ICO, 0, DisabledCodec, false},
	{"CVE-2020-24293", "POCFiles/CVE-2020-24293.psd", FIF_PSD, 0, DisabledCodec, false},
	{"CVE-2020-24294", "POCFiles/CVE-2020-24294.psd", FIF_PSD, 0, DisabledCodec, false},
	{"CVE-2020-24295", "POCFiles/CVE-2020-24295.psd", FIF_PSD, 0, DisabledCodec, false},
	{"CVE-2021-40263", "POCFiles/CVE-2021-40263.tiff", FIF_TIFF, 0, DecodeOrReject, false},
	{"CVE-2021-40264", "POCFiles/CVE-2021-40264.tiff", FIF_TIFF, 0, DecodeOrReject, false},
	{"CVE-2021-40265", "POCFiles/CVE-2021-40265.jpg", FIF_JPEG, 0, RejectImage, false},
	{"CVE-2021-40266", "POCFiles/CVE-2021-40266.tiff", FIF_TIFF, 0, RejectImage, false},
	{"CVE-2023-47992", "CVE-2023-47992.bmp", FIF_BMP, 0, DecodeOrReject, false},
	{"CVE-2023-47993", "CVE-2023-47993.jpg", FIF_JPEG, 0, DecodeOrReject, false},
	{"CVE-2023-47994", "CVE-2023-47994.bmp", FIF_BMP, 0, RejectImage, false},
	{"CVE-2023-47995", "CVE-2023-47995.bmp", FIF_JPEG, 0, RejectImage, false},
	{"CVE-2023-47996", "CVE-2023-47996.jpg", FIF_JPEG, 0, DecodeOrReject, false},
	{"CVE-2023-47997", "CVE-2023-47997.tiff", FIF_TIFF, 0, DecodeOrReject, false},
	{"CVE-2024-28562-case757", "POCFiles/CVE-2024-28562-case757", FIF_EXR, 0, DecodeOrReject, false},
	{"CVE-2024-28563-case10451", "POCFiles/CVE-2024-28563-case10451", FIF_EXR, 0, DecodeOrReject, false},
	{"CVE-2024-28564-case10574", "POCFiles/CVE-2024-28564-case10574", FIF_EXR, 0, DecodeOrReject, false},
	{"CVE-2024-28565-case11043", "POCFiles/CVE-2024-28565-case11043", FIF_PSD, 0, DisabledCodec, false},
	// CVE-2024-28566 - TIFF generic strip loader wrote/read past the bitmap or
	// the strip buffer: the separate-plane loop never advanced the source for
	// sub-byte samples and could put channelOffset past the destination pixel,
	// and the contiguous loop copied up to the padded pitch instead of 'width'
	// pixels (case10458 over-read the strip buffer by 2 bytes under ASan). Both
	// files carry sample layouts the loader cannot map onto the bitmap, which is
	// now rejected as unsupported. Valid separate-plane and contiguous controls:
	// FORMAT-TIFF-planar.
	{"CVE-2024-28566-case10422", "POCFiles/CVE-2024-28566-case10422", FIF_TIFF, 0, RejectImage, false},
	{"CVE-2024-28566-case10458", "POCFiles/CVE-2024-28566-case10458", FIF_TIFF, 0, RejectImage, false},
	// CVE-2024-28567 - ICC use-after-free: ReadMetadata switches to the EXIF IFD
	// and back, which frees the directory holding the ICC buffer fetched earlier.
	// The buffer is now re-fetched after ReadMetadata. The images themselves are
	// decodable.
	{"CVE-2024-28567-case10370", "POCFiles/CVE-2024-28567-case10370", FIF_TIFF, 0, DecodeAny, false},
	{"CVE-2024-28567-case10612", "POCFiles/CVE-2024-28567-case10612", FIF_TIFF, 0, DecodeAny, false},
	// CVE-2024-28568 / CVE-2024-9029 - RichTIFFIPTC over-read: LibTIFF 4 reports
	// the tag count in bytes but FreeImage multiplied it by 4 (and byte-swapped
	// again). The pixel data is intact, so both files decode. Valid IPTC controls
	// (round trip and Adobe LONG-typed tag): FORMAT-TIFF-iptc.
	{"CVE-2024-28568-case10480", "POCFiles/CVE-2024-28568-case10480", FIF_TIFF, 0, DecodeAny, false},
	{"CVE-2024-28569-case202", "POCFiles/CVE-2024-28569-case202", FIF_EXR, 0, DecodeOrReject, false},
	{"CVE-2024-28570-case10637", "POCFiles/CVE-2024-28570-case10637", FIF_JPEG, 0, DecodeOrReject, false},
	{"CVE-2024-28570-case10979", "POCFiles/CVE-2024-28570-case10979", FIF_JPEG, 0, DecodeOrReject, false},
	{"CVE-2024-28571-case10137", "POCFiles/CVE-2024-28571-case10137", FIF_PSD, 0, DisabledCodec, false},
	{"CVE-2024-28571-case10261", "POCFiles/CVE-2024-28571-case10261", FIF_JPEG, 0, DecodeOrReject, false},
	{"CVE-2024-28571-case1939", "POCFiles/CVE-2024-28571-case1939", FIF_JPEG, 0, DecodeOrReject, false},
	{"CVE-2024-28572-case10549", "POCFiles/CVE-2024-28572-case10549", FIF_JPEG, 0, DecodeOrReject, false},
	{"CVE-2024-28573-case10871", "POCFiles/CVE-2024-28573-case10871", FIF_JPEG, 0, DecodeOrReject, false},
	{"CVE-2024-28574-case102", "POCFiles/CVE-2024-28574-case102", FIF_J2K, 0, DecodeOrReject, false},
	{"CVE-2024-28575-case11111", "POCFiles/CVE-2024-28575-case11111", FIF_J2K, 0, DecodeOrReject, false},
	{"CVE-2024-28576-case10298", "POCFiles/CVE-2024-28576-case10298", FIF_J2K, 0, DecodeOrReject, false},
	{"CVE-2024-28577-case10007", "POCFiles/CVE-2024-28577-case10007", FIF_WEBP, 0, DecodeOrReject, false},
	// CVE-2024-28577 WebP EXIF decode-time rejection. The WebP Load path
	// (PluginWebP.cpp:408) feeds the WebP EXIF chunk to jpeg_read_exif_profile,
	// the shared EXIF parser whose guards throw const char* diagnostics
	// ("Invalid entriesCount0th", Exif.cpp:842, the CVE-2023-47993 guard;
	// "Invalid next IFD offset", Exif.cpp:853, the CVE-2021-33367 full-field
	// guard). PluginWebP.cpp's Load used to catch only int there, so a WebP with
	// such an EXIF chunk let that const char* throw escape
	// FreeImage_Load/FreeImage_LoadFromHandle and terminate the caller while the
	// MUX object, the decoded bitmap and the frame bitstream went uncleaned.
	// Load now catches const char*, forwards the diagnostic via
	// FreeImage_OutputMessageProc, unloads the bitmap, frees the frame bitstream
	// and returns NULL so the generic loader path performs normal MUX cleanup.
	// Both fixtures (POCFiles/gen_cve_2024_28577.py, byte-deterministic) share
	// one container: VP8X with the EXIF flag and an 8x8 canvas, a VP8 frame that
	// decodes to 8x8 (so Load allocates the bitmap and reaches the EXIF chunk),
	// and a 16-byte EXIF chunk carrying "Exif\0\0", a little-endian TIFF header
	// with 0th-IFD offset 8, and a two-byte entriesCount0th field (dwLength=10
	// covers only the count itself). Only that count differs:
	//   webp-exif-decode : entriesCount0th=1, so DIR_ENTRY_ADDR(ifd0th,1)-tiffp
	//                      = 22 > dwLength=10 and the parser throws "Invalid
	//                      entriesCount0th".
	//   webp-exif-nextifd: entriesCount0th=0, so the entriesCount start check
	//                      (10 > 10) passes but the 4-byte next-IFD field does
	//                      not fit (10+4 > 10) and the parser throws "Invalid
	//                      next IFD offset"; on an unfixed parser the ReadUint32
	//                      at Exif.cpp:856 would run four bytes past the profile
	//                      buffer the WebP loader handed it.
	// Both must be rejected on both load paths with the matching diagnostic in
	// each entry point's captured transcript (webpExifGuard), so a regression
	// that stops catching const char* surfaces as a worker crash here and an
	// early, unrelated rejection cannot satisfy the assertion. Each worker also
	// runs a valid-WebP decode control (checkWebPValidImages) including
	// header-only mode, so these rejections cannot pass by the codec rejecting
	// every WebP.
	{"CVE-2024-28577-webp-exif-decode", "POCFiles/CVE-2024-28577-webp-exif-decode.webp", FIF_WEBP, 0, RejectImage, false},
	{"CVE-2024-28577-webp-exif-nextifd", "POCFiles/CVE-2024-28577-webp-exif-nextifd.webp", FIF_WEBP, 0, RejectImage, false},
	// RAS, XBM and XPM are recognition-only in this fork (load_proc/save_proc
	// NULL). Their samples use DisabledCodec (every capability unsupported,
	// file/memory rejection) with exact format detection. case1001 is a TIFF
	// file on the live TIFF loader.
	{"CVE-2024-28578-case10002", "POCFiles/CVE-2024-28578-case10002", FIF_RAS, 0, DisabledCodec, true},
	{"CVE-2024-28578-case1001", "POCFiles/CVE-2024-28578-case1001", FIF_TIFF, 0, DecodeOrReject, false},
	{"CVE-2024-28578-case10035", "POCFiles/CVE-2024-28578-case10035", FIF_RAS, 0, DisabledCodec, true},
	{"CVE-2024-28578-case10081", "POCFiles/CVE-2024-28578-case10081", FIF_RAS, 0, DisabledCodec, true},
	{"CVE-2024-28579-case1795", "POCFiles/CVE-2024-28579-case1795", FIF_HDR, 0, DecodeOrReject, false},
	{"CVE-2024-28580-case10003", "POCFiles/CVE-2024-28580-case10003", FIF_RAS, 0, DisabledCodec, true},
	{"CVE-2024-28580-case10551", "POCFiles/CVE-2024-28580-case10551", FIF_RAS, 0, DisabledCodec, true},
	{"CVE-2024-28580-case10631", "POCFiles/CVE-2024-28580-case10631", FIF_RAS, 0, DisabledCodec, true},
	// CVE-2024-28581 - TARGA RLE loader: a packet running past the last row
	// wrote beyond the bitmap (the old guard assumed rows were 'line' bytes
	// apart, not 'pitch'), and a cache smaller than one pixel returned short
	// buffers (case10421: 4-byte read of a 1-byte cache). Writes are now bounded
	// per pixel by row and height, and the cache always holds a full pixel. The
	// loader keeps its documented behaviour of returning the rows decoded before
	// the corruption, so these files decode. Valid RLE controls at 8/16/24/32
	// bits: FORMAT-TGA-truecolor, FORMAT-TGA-palette, FORMAT-TGA-16bit-to-24.
	{"CVE-2024-28581-case10024", "POCFiles/CVE-2024-28581-case10024", FIF_TARGA, 0, DecodeAny, false},
	{"CVE-2024-28581-case10412", "POCFiles/CVE-2024-28581-case10412", FIF_TARGA, 0, DecodeAny, false},
	{"CVE-2024-28581-case10421", "POCFiles/CVE-2024-28581-case10421", FIF_TARGA, 0, DecodeAny, false},
	{"CVE-2024-28581-case10470", "POCFiles/CVE-2024-28581-case10470", FIF_TARGA, 0, DecodeAny, false},
	{"CVE-2024-28581-case10800", "POCFiles/CVE-2024-28581-case10800", FIF_TARGA, 0, DecodeAny, false},
	{"CVE-2024-28581-case10955", "POCFiles/CVE-2024-28581-case10955", FIF_TARGA, 0, DecodeAny, false},
	{"CVE-2024-28582-case10038", "POCFiles/CVE-2024-28582-case10038", FIF_HDR, 0, DecodeOrReject, false},
	{"CVE-2024-28582-case10130", "POCFiles/CVE-2024-28582-case10130", FIF_HDR, 0, DecodeOrReject, false},
	{"CVE-2024-28582-case2845", "POCFiles/CVE-2024-28582-case2845", FIF_HDR, 0, DecodeOrReject, false},
	{"CVE-2024-28583-case10465", "POCFiles/CVE-2024-28583-case10465", FIF_XBM, 0, DisabledCodec, true},
	{"CVE-2024-28584-case10240", "POCFiles/CVE-2024-28584-case10240", FIF_J2K, 0, DecodeOrReject, false},
	{"CVE-2024-31570-case10231", "POCFiles/CVE-2024-31570-case10231", FIF_XPM, 0, DisabledCodec, true},
	// CVE-2024-9029 - same RichTIFFIPTC over-read as CVE-2024-28568 above.
	{"CVE-2024-9029-crash-7582b9a9b1f37e4af199f2a98c4bb287e0a811ce", "POCFiles/CVE-2024-9029-crash-7582b9a9b1f37e4af199f2a98c4bb287e0a811ce", FIF_TIFF, 0, DecodeAny, false},
	{"CVE-2025-70968-id_000004_00", "POCFiles/CVE-2025-70968.tga", FIF_TARGA, 0, RejectImage, false},
	{"CVE-2025-65803", "POCFiles/CVE-2025-65803.psb", FIF_PSD, 0, DisabledCodec, false},
	// CVE-2019-12214 - OpenJPEG packed-packet-header (PPM, JPEG2000 marker 0xFF60)
	// out-of-bounds. All fixtures are reconstructed from this fork's own decoder-
	// accepted 128x128 24-bit FIF_J2K codestream (POCFiles/CVE-2019-12214-base.j2k,
	// read by TestAPI/POCFiles/gen_cve_2019_12214.py to derive variants) with a PPM marker
	// spliced in just before SOT, so the main-header loop reaches
	// opj_j2k_merge_ppm (Source/LibOpenJPEG/j2k.c:3989). The historical
	// j2k_read_ppm_v3 was replaced by opj_j2k_read_ppm/merge_ppm in OpenJPEG
	// refactor c887df12; merge_ppm carries the Nppm-field, accumulator, and
	// unfinished-series guards. The three malformed groups are pinned RejectImage
	// and, per entry point, assert the exact opj_j2k_merge_ppm guard text
	// (A1/A2/A3: "Not enough bytes to read Nppm", j2k.c:4023; C1/C2/C3/B1:
	// "Corrupted PPM markers", j2k.c:4049) so an early, unrelated rejection is
	// gated out. The two complete/split series (V1/V2) are pinned DecodeRequired:
	// they decode through file and memory with pixels and dimensions, so a
	// regression that rejects every FIF_J2K fails them; the *absence* of a guard
	// for V1/V2 is reported informationally (no listed guard diagnostic captured,
	// not proof that the merge ran). The no-PPM baseline is the reference decode.
	{ "CVE-2019-12214-base",      "POCFiles/CVE-2019-12214-base.j2k",       FIF_J2K, 0, DecodeRequired, false },
	{ "CVE-2019-12214-A1-nppm-trunc",    "POCFiles/CVE-2019-12214-A1-nppm-trunc.j2k",    FIF_J2K, 0, RejectImage, false },
	{ "CVE-2019-12214-A2-nppm-trunc",    "POCFiles/CVE-2019-12214-A2-nppm-trunc.j2k",    FIF_J2K, 0, RejectImage, false },
	{ "CVE-2019-12214-A3-nppm-trunc",    "POCFiles/CVE-2019-12214-A3-nppm-trunc.j2k",    FIF_J2K, 0, RejectImage, false },
	{ "CVE-2019-12214-C1-unfinished",    "POCFiles/CVE-2019-12214-C1-unfinished.j2k",    FIF_J2K, 0, RejectImage, false },
	{ "CVE-2019-12214-C2-unfinished",    "POCFiles/CVE-2019-12214-C2-unfinished.j2k",    FIF_J2K, 0, RejectImage, false },
	{ "CVE-2019-12214-C3-unfinished2",   "POCFiles/CVE-2019-12214-C3-unfinished2.j2k",   FIF_J2K, 0, RejectImage, false },
	{ "CVE-2019-12214-B1-oversized",     "POCFiles/CVE-2019-12214-B1-oversized.j2k",     FIF_J2K, 0, RejectImage, false },
	{ "CVE-2019-12214-V1-complete",      "POCFiles/CVE-2019-12214-V1-complete.j2k",      FIF_J2K, 0, DecodeRequired, false },
	{ "CVE-2019-12214-V2-split",         "POCFiles/CVE-2019-12214-V2-split.j2k",         FIF_J2K, 0, DecodeRequired, false },
	// CVE-2021-33367 - off-by-four in the shared EXIF parser's 1st-IFD (thumbnail)
	// next-IFD read. source/Metadata/Exif.cpp:839 (was :775) checks that the *start* of the
	// 4-byte next-IFD field lies within the profile, but line 856 (was 792) consumes all four
	// bytes via ReadUint32. When the 0th IFD is complete and only 0-3 of those 4
	// bytes remain at the end of the profile, the read runs 1-4 bytes past the copy
	// the loader passed in. The reported JXR path reached the same shared function via
	// jpegxr_read_exif_gps_profile; the JXR codec has since been removed from the build.
	// The identical off-by-four is exercised end-to-end through JPEG App1/Exif
	// (FreeImage_Load -> jpeg_read_exif_profile -> jpeg_read_exif_dir), which is the
	// attacker-controlled-length path. Five reconstructed fixtures
	// (POCFiles/gen_cve_2021_33367.py, byte-deterministic) share one decoded pixel
	// body and differ only in how many of the next-IFD bytes survive:
	//   control : all 4 next-IFD bytes present (a zero thumbnail offset) -> must
	//             still decode to 600x400, proving the guard is a narrow boundary fix,
	//             not a blanket rejection.
	//   trunc0-3: 0,1,2,3 next-IFD bytes remain -> the +4 guard must reject (throw
	//             "Invalid next IFD offset", caught by the JPEG loader into a clean
	//             null return). On the unfixed parser these still decode, with the
	//             read running 1-4 bytes past the profile end.
	{ "CVE-2021-33367-control", "POCFiles/CVE-2021-33367-control.jpg", FIF_JPEG, 0, DecodeRequired, false },
	{ "CVE-2021-33367-trunc0",  "POCFiles/CVE-2021-33367-trunc0.jpg",  FIF_JPEG, 0, RejectImage, false },
	{ "CVE-2021-33367-trunc1",  "POCFiles/CVE-2021-33367-trunc1.jpg",  FIF_JPEG, 0, RejectImage, false },
	{ "CVE-2021-33367-trunc2",  "POCFiles/CVE-2021-33367-trunc2.jpg",  FIF_JPEG, 0, RejectImage, false },
	{ "CVE-2021-33367-trunc3",  "POCFiles/CVE-2021-33367-trunc3.jpg",  FIF_JPEG, 0, RejectImage, false },
	// CVE-2020-24293 - retained psdThumbnail::Read, reached through the TIFF
	// Photoshop tag (TIFFTAG_PHOTOSHOP 34377 -> PluginTIFF.cpp ReadThumbnail ->
	// psdParser::ReadImageResources -> resource 1036/1033). PSD decoding is
	// removed, so the PSD-container cases above cannot reach this reader. Each
	// input is generated in the worker: a valid 2x2 8-bit uncompressed TIFF
	// whose Photoshop block carries one thumbnail resource. Every variant must
	// decode the 2x2 main image on both entry points (a malformed resource must
	// not cost the caller the main image); the two controls must also attach
	// the exact thumbnail, and every malformed variant must attach none.
	{ "CVE-2020-24293-tiff-thumb-raw-ok",            SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFPhotoshopThumbnailCase, PSDT_RAW_OK },
	{ "CVE-2020-24293-tiff-thumb-jpeg-ok",           SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFPhotoshopThumbnailCase, PSDT_JPEG_OK },
	{ "CVE-2020-24293-tiff-thumb-rowbytes",          SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFPhotoshopThumbnailCase, PSDT_ROWBYTES },
	{ "CVE-2020-24293-tiff-thumb-bpp",               SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFPhotoshopThumbnailCase, PSDT_BPP },
	{ "CVE-2020-24293-tiff-thumb-height-neg",        SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFPhotoshopThumbnailCase, PSDT_HEIGHT_NEG },
	{ "CVE-2020-24293-tiff-thumb-width-zero",        SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFPhotoshopThumbnailCase, PSDT_WIDTH_ZERO },
	{ "CVE-2020-24293-tiff-thumb-truncated",         SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFPhotoshopThumbnailCase, PSDT_TRUNCATED },
	{ "CVE-2020-24293-tiff-thumb-short-resource",    SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFPhotoshopThumbnailCase, PSDT_SHORT_RESOURCE },
	{ "CVE-2020-24293-tiff-thumb-oversize-resource", SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFPhotoshopThumbnailCase, PSDT_OVERSIZE_RESOURCE },
	{ "CVE-2020-24293-tiff-thumb-format-unknown",    SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFPhotoshopThumbnailCase, PSDT_FORMAT_UNKNOWN },
	{ "CVE-2020-24293-tiff-thumb-jpeg-garbage",      SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFPhotoshopThumbnailCase, PSDT_JPEG_GARBAGE },
	{ "CVE-2020-24293-tiff-thumb-displayinfo-throw", SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFPhotoshopThumbnailCase, PSDT_DISPLAYINFO_THROW },
	// Odd-length boundary: resource data is padded to an even length, but the
	// pad byte is not payload. odd-raw-ok is a valid odd-length (37-byte) raw
	// thumbnail preceded by an odd 1-byte resource, so it only attaches if the
	// stream advances over each pad byte. odd-pad-completes-row declares one
	// byte fewer than the rows need; only the pad byte could complete them.
	{ "CVE-2020-24293-tiff-thumb-odd-raw-ok",        SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFPhotoshopThumbnailCase, PSDT_ODD_RAW_OK },
	{ "CVE-2020-24293-tiff-thumb-odd-pad-completes-row", SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFPhotoshopThumbnailCase, PSDT_ODD_PAD_COMPLETES_ROW },
	// Shared EXIF directory parser (Source/Metadata/Exif.cpp jpeg_read_exif_dir
	// and its JPEG/WebP/PSD entry points), hardened beyond the 0th-IFD
	// next-IFD guard of CVE-2021-33367. Not a single published CVE: these pin
	// the bounds checks for each directory-walk read. Inputs are generated JPEGs
	// whose APP1/Exif carries the variant. All must decode the 16x8 main image on
	// both entry points; the control must also expose its Make/ISO tags and
	// 8x4 thumbnail, and each malformed variant asserts which metadata must be
	// absent (a tag read from out-of-profile bytes must not be stored).
	{ "HARDEN-EXIF-control",                  SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runExifDirectoryCase, EXIF_CONTROL },
	{ "HARDEN-EXIF-ifd0-at-end",              SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runExifDirectoryCase, EXIF_IFD0_AT_END },
	{ "HARDEN-EXIF-ifd0-straddle",            SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runExifDirectoryCase, EXIF_IFD0_STRADDLE },
	{ "HARDEN-EXIF-subifd-count-at-end",      SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runExifDirectoryCase, EXIF_SUBIFD_COUNT_AT_END },
	{ "HARDEN-EXIF-subifd-entry-straddle",    SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runExifDirectoryCase, EXIF_SUBIFD_ENTRY_STRADDLE },
	{ "HARDEN-EXIF-makernote-outside",        SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runExifDirectoryCase, EXIF_MAKERNOTE_OUTSIDE },
	{ "HARDEN-EXIF-makernote-short-signature", SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runExifDirectoryCase, EXIF_MAKERNOTE_SHORT_SIGNATURE },
	{ "HARDEN-EXIF-canon-subtag-width",       SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runExifDirectoryCase, EXIF_CANON_SUBTAG_WIDTH },
	{ "HARDEN-EXIF-ifd1-count-at-end",        SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runExifDirectoryCase, EXIF_IFD1_COUNT_AT_END },
	{ "HARDEN-EXIF-app1-short-header",        SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runExifDirectoryCase, EXIF_APP1_SHORT_HEADER },
	{ "HARDEN-EXIF-app1-tiny",                SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runExifDirectoryCase, EXIF_APP1_TINY },
	// HDR dimension line (PluginHDR.cpp rgbe_ParseSize, the strtol-based
	// replacement for sscanf("%d")). Valid-input controls pin that well-formed
	// size lines still decode to exact dimensions and pixels (flat and RLE
	// scanlines, both supported orientations, whitespace, the 1x1 minimum, and
	// header-only mode); malformed lines must be rejected by the parser itself,
	// asserted per entry point via its "invalid image size specifier" text.
	{ "HARDEN-HDR-flat-ok",           SYNTHETIC_FIXTURE, FIF_HDR, 0, DecodeRequired, true, runHDRDimensionCase, HDR_FLAT_OK },
	{ "HARDEN-HDR-rle-roundtrip-ok",  SYNTHETIC_FIXTURE, FIF_HDR, 0, DecodeRequired, true, runHDRDimensionCase, HDR_RLE_ROUNDTRIP_OK },
	{ "HARDEN-HDR-plus-x-ok",         SYNTHETIC_FIXTURE, FIF_HDR, 0, DecodeRequired, true, runHDRDimensionCase, HDR_PLUS_X_OK },
	{ "HARDEN-HDR-whitespace-ok",     SYNTHETIC_FIXTURE, FIF_HDR, 0, DecodeRequired, true, runHDRDimensionCase, HDR_WHITESPACE_OK },
	{ "HARDEN-HDR-1x1-ok",            SYNTHETIC_FIXTURE, FIF_HDR, 0, DecodeRequired, true, runHDRDimensionCase, HDR_ONE_BY_ONE_OK },
	{ "HARDEN-HDR-zero-height",       SYNTHETIC_FIXTURE, FIF_HDR, 0, RejectImage, true, runHDRDimensionCase, HDR_ZERO_HEIGHT },
	{ "HARDEN-HDR-zero-width",        SYNTHETIC_FIXTURE, FIF_HDR, 0, RejectImage, true, runHDRDimensionCase, HDR_ZERO_WIDTH },
	{ "HARDEN-HDR-negative",          SYNTHETIC_FIXTURE, FIF_HDR, 0, RejectImage, true, runHDRDimensionCase, HDR_NEGATIVE },
	{ "HARDEN-HDR-above-int-max",     SYNTHETIC_FIXTURE, FIF_HDR, 0, RejectImage, true, runHDRDimensionCase, HDR_ABOVE_INT_MAX },
	{ "HARDEN-HDR-erange",            SYNTHETIC_FIXTURE, FIF_HDR, 0, RejectImage, true, runHDRDimensionCase, HDR_ERANGE },
	{ "HARDEN-HDR-missing-value",     SYNTHETIC_FIXTURE, FIF_HDR, 0, RejectImage, true, runHDRDimensionCase, HDR_MISSING_VALUE },
	{ "HARDEN-HDR-missing-tag",       SYNTHETIC_FIXTURE, FIF_HDR, 0, RejectImage, true, runHDRDimensionCase, HDR_MISSING_TAG },
	{ "HARDEN-HDR-non-numeric",       SYNTHETIC_FIXTURE, FIF_HDR, 0, RejectImage, true, runHDRDimensionCase, HDR_NON_NUMERIC },
	{ "HARDEN-HDR-truncated-pixels",  SYNTHETIC_FIXTURE, FIF_HDR, 0, RejectImage, true, runHDRDimensionCase, HDR_TRUNCATED_PIXELS },
	// Header line reader (rgbe_GetLine): a header line must fit the reader's
	// buffer with its terminating NUL; a longer line is rejected.
	{ "HARDEN-HDR-line-longest-ok",   SYNTHETIC_FIXTURE, FIF_HDR, 0, DecodeRequired, true, runHDRDimensionCase, HDR_LINE_LONGEST_OK },
	{ "HARDEN-HDR-line-fills-buffer", SYNTHETIC_FIXTURE, FIF_HDR, 0, RejectImage, true, runHDRDimensionCase, HDR_LINE_FILLS_BUFFER },
	// GIF playback compositor (PluginGIF.cpp Load with GIF_PLAYBACK): frame
	// geometry validation. Generated GIFs; the last page must match exactly on
	// FreeImage_Load and on file- and memory-backed FreeImage_LockPage.
	{ "HARDEN-GIF-playback-control",          SYNTHETIC_FIXTURE, FIF_GIF, 0, DecodeRequired, true, runGIFPlaybackCase, GIFP_CONTROL },
	{ "HARDEN-GIF-playback-frame-past-right", SYNTHETIC_FIXTURE, FIF_GIF, 0, DecodeRequired, true, runGIFPlaybackCase, GIFP_FRAME_PAST_RIGHT },
	{ "HARDEN-GIF-playback-frame-far-right",  SYNTHETIC_FIXTURE, FIF_GIF, 0, DecodeRequired, true, runGIFPlaybackCase, GIFP_FRAME_FAR_RIGHT },
	{ "HARDEN-GIF-playback-frame-offscreen",  SYNTHETIC_FIXTURE, FIF_GIF, 0, DecodeRequired, true, runGIFPlaybackCase, GIFP_FRAME_OFFSCREEN },
	{ "HARDEN-GIF-playback-dispose-past-right", SYNTHETIC_FIXTURE, FIF_GIF, 0, DecodeRequired, true, runGIFPlaybackCase, GIFP_DISPOSE_PAST_RIGHT },
	{ "HARDEN-GIF-playback-no-gce",           SYNTHETIC_FIXTURE, FIF_GIF, 0, DecodeRequired, true, runGIFPlaybackCase, GIFP_NO_GCE },

	// WBMP header and pixel reads at end of file (PluginWBMP.cpp Load): a
	// truncated extension header is rejected.
	{ "HARDEN-WBMP-control",                  SYNTHETIC_FIXTURE, FIF_WBMP, 0, DecodeRequired, false, runWBMPHeaderCase, WBMPH_CONTROL },
	{ "HARDEN-WBMP-truncated-pixels",         SYNTHETIC_FIXTURE, FIF_WBMP, 0, DecodeRequired, false, runWBMPHeaderCase, WBMPH_TRUNCATED_PIXELS },
	{ "HARDEN-WBMP-ext-bitfield-eof",         SYNTHETIC_FIXTURE, FIF_WBMP, 0, RejectImage, false, runWBMPHeaderCase, WBMPH_EXT_BITFIELD_EOF },
	{ "HARDEN-WBMP-ext-params-eof",           SYNTHETIC_FIXTURE, FIF_WBMP, 0, RejectImage, false, runWBMPHeaderCase, WBMPH_EXT_PARAMS_EOF },
	{ "HARDEN-WBMP-fixheader-eof",            SYNTHETIC_FIXTURE, FIF_WBMP, 0, RejectImage, false, runWBMPHeaderCase, WBMPH_FIXHEADER_EOF },

	// TIFF LogLuv (PluginTIFF.cpp LoadAsLogLuv): the XYZ-to-RGB conversion
	// writes 3 floats per pixel, so the file's sample tags must describe
	// 3 x 32-bit float samples.
	{ "HARDEN-TIFF-logluv-control",           SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFLogLuvCase, LOGLUV_CONTROL },
	{ "HARDEN-TIFF-logluv-one-sample",        SYNTHETIC_FIXTURE, FIF_TIFF, 0, RejectImage, true, runTIFFLogLuvCase, LOGLUV_ONE_SAMPLE },

	// Metadata iteration (BitmapAccess.cpp): FreeImage_FindFirstMetadata on a
	// model with no tags returns NULL, and a tag rejected by
	// FreeImage_SetMetadata leaves no empty model behind.
	{ "HARDEN-METADATA-rejected-tag",         SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, false, runMetadataEmptyModelCase, MDEMPTY_REJECTED_TAG },
	{ "HARDEN-METADATA-last-tag-removed",     SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, false, runMetadataEmptyModelCase, MDEMPTY_LAST_TAG_REMOVED },

	// MNG/JNG chunk reader (MNGHelper.cpp): every chunk read is checked for
	// end of file, chunk lengths are checked against the rest of the file, and
	// pHYs, bKGD and tEXt are checked against their chunk length.
	{ "HARDEN-JNG-control",                   SYNTHETIC_FIXTURE, FIF_JNG, 0, DecodeRequired, true, runJNGChunkCase, JNGC_CONTROL },
	{ "HARDEN-JNG-signature-only",            SYNTHETIC_FIXTURE, FIF_JNG, 0, RejectImage, true, runJNGChunkCase, JNGC_SIGNATURE_ONLY },
	{ "HARDEN-JNG-truncated-length",          SYNTHETIC_FIXTURE, FIF_JNG, 0, RejectImage, true, runJNGChunkCase, JNGC_TRUNCATED_LENGTH },
	{ "HARDEN-JNG-missing-crc",               SYNTHETIC_FIXTURE, FIF_JNG, 0, RejectImage, true, runJNGChunkCase, JNGC_MISSING_CRC },
	{ "HARDEN-JNG-png-chunk-length-wraps",    SYNTHETIC_FIXTURE, FIF_JNG, 0, RejectImage, true, runJNGChunkCase, JNGC_PNG_CHUNK_LENGTH_WRAPS },
	{ "HARDEN-JNG-phys-short",                SYNTHETIC_FIXTURE, FIF_JNG, 0, DecodeRequired, true, runJNGChunkCase, JNGC_PHYS_SHORT },
	{ "HARDEN-JNG-bkgd-short",                SYNTHETIC_FIXTURE, FIF_JNG, 0, DecodeRequired, true, runJNGChunkCase, JNGC_BKGD_SHORT },
	{ "HARDEN-JNG-text-no-separator",         SYNTHETIC_FIXTURE, FIF_JNG, 0, DecodeRequired, true, runJNGChunkCase, JNGC_TEXT_NO_SEPARATOR },

	// Exif tag conversion (TagConversion.cpp, FIRational.cpp, Exif.cpp
	// RotateExif): the parser keeps the type and count the file gives, so
	// FreeImage_TagToString and the orientation check them before reading a
	// value as the type the tag ID implies, and FIRational treats LONG_MIN as
	// undefined.
	{ "HARDEN-EXIFTYPE-control",              SYNTHETIC_FIXTURE, FIF_JPEG, JPEG_EXIFROTATE, DecodeRequired, true, runExifTagTypeCase, EXIFT_CONTROL },
	{ "HARDEN-EXIFTYPE-orientation-byte",     SYNTHETIC_FIXTURE, FIF_JPEG, JPEG_EXIFROTATE, DecodeRequired, true, runExifTagTypeCase, EXIFT_ORIENTATION_BYTE },
	{ "HARDEN-EXIFTYPE-colorspace-byte",      SYNTHETIC_FIXTURE, FIF_JPEG, JPEG_EXIFROTATE, DecodeRequired, true, runExifTagTypeCase, EXIFT_COLORSPACE_BYTE },
	{ "HARDEN-EXIFTYPE-fnumber-short",        SYNTHETIC_FIXTURE, FIF_JPEG, JPEG_EXIFROTATE, DecodeRequired, true, runExifTagTypeCase, EXIFT_FNUMBER_SHORT },
	{ "HARDEN-EXIFTYPE-fnumber-empty",        SYNTHETIC_FIXTURE, FIF_JPEG, JPEG_EXIFROTATE, DecodeRequired, true, runExifTagTypeCase, EXIFT_FNUMBER_EMPTY },
	{ "HARDEN-EXIFTYPE-fnumber-long-min",     SYNTHETIC_FIXTURE, FIF_JPEG, JPEG_EXIFROTATE, DecodeRequired, true, runExifTagTypeCase, EXIFT_FNUMBER_LONG_MIN },
	{ "HARDEN-EXIFTYPE-shutter-large",        SYNTHETIC_FIXTURE, FIF_JPEG, JPEG_EXIFROTATE, DecodeRequired, true, runExifTagTypeCase, EXIFT_SHUTTER_LARGE },
	{ "HARDEN-EXIFTYPE-long-empty",           SYNTHETIC_FIXTURE, FIF_JPEG, JPEG_EXIFROTATE, DecodeRequired, true, runExifTagTypeCase, EXIFT_LONG_EMPTY },

	// IPTC ApplicationRecordVersion (IPTC.cpp read_iptc_profile): the value is
	// one SSHORT whatever the record length, and a 1-byte record holds only
	// its low byte.
	{ "HARDEN-IPTC-version-control",          SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runIPTCRecordVersionCase, IPTCV_CONTROL },
	{ "HARDEN-IPTC-version-one-byte",         SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runIPTCRecordVersionCase, IPTCV_ONE_BYTE },
	{ "HARDEN-IPTC-version-long-record",      SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runIPTCRecordVersionCase, IPTCV_LONG_RECORD },

	// FreeImage_ConvertToRGBF (ConversionRGBF.cpp) from 16-bit FIT_BITMAP
	// images, which are FIC_RGB too but have 2 bytes per pixel.
	{ "HARDEN-CONVERT-rgbf-control",          SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runConvertRGBFCase, RGBF_CONTROL_24 },
	{ "HARDEN-CONVERT-rgbf-16bit-555",        SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runConvertRGBFCase, RGBF_16BIT_555 },
	{ "HARDEN-CONVERT-rgbf-16bit-565",        SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runConvertRGBFCase, RGBF_16BIT_565 },

	// FreeImage_GetColorType (BitmapAccess.cpp) uses the Exif
	// PhotometricInterpretation of a FIT_UINT16 image only when it is a SHORT.
	{ "HARDEN-COLORTYPE-uint16-photometric-control", SYNTHETIC_FIXTURE, FIF_JPEG, JPEG_GREYSCALE, DecodeRequired, true, runUINT16PhotometricCase, PHOTO_CONTROL_SHORT },
	{ "HARDEN-COLORTYPE-uint16-photometric-byte",    SYNTHETIC_FIXTURE, FIF_JPEG, JPEG_GREYSCALE, DecodeRequired, true, runUINT16PhotometricCase, PHOTO_BYTE },

	// WBMP writer (PluginWBMP.cpp multiByteWrite): the width and height are
	// written in 7-bit groups, counted up to the first zero group, so a
	// dimension with a zero group below a non-zero one lost its upper groups
	// (16384 written as 0, 49160 as 8).
	{ "HARDEN-WBMP-save-control",             SYNTHETIC_FIXTURE, FIF_WBMP, 0, DecodeRequired, false, runWBMPSaveDimensionCase, WBMPS_CONTROL },
	{ "HARDEN-WBMP-save-width-16384",         SYNTHETIC_FIXTURE, FIF_WBMP, 0, DecodeRequired, false, runWBMPSaveDimensionCase, WBMPS_WIDTH_16384 },
	{ "HARDEN-WBMP-save-height-49160",        SYNTHETIC_FIXTURE, FIF_WBMP, 0, DecodeRequired, false, runWBMPSaveDimensionCase, WBMPS_HEIGHT_49160 },

	// Toolkit operations. These take
	// bitmaps and parameters from the caller rather than files, but a caller
	// passes them what it decoded.
	// FillBackground (Background.cpp) with a translucent colour, and on 4-bit
	// rows of odd width, whose last pixel must be filled too.
	{ "HARDEN-TOOLKIT-fillbackground-control",   SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runFillBackgroundCase, FILLBG_CONTROL_OPAQUE },
	{ "HARDEN-TOOLKIT-fillbackground-blend",     SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runFillBackgroundCase, FILLBG_BLEND },
	{ "HARDEN-TOOLKIT-fillbackground-4bit-even", SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runFillBackgroundCase, FILLBG_4BIT_EVEN },
	{ "HARDEN-TOOLKIT-fillbackground-4bit-odd",  SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runFillBackgroundCase, FILLBG_4BIT_ODD },
	// Dither (Halftoning.cpp) returns NULL for an unknown algorithm.
	{ "HARDEN-TOOLKIT-dither-control",           SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runDitherCase, DITHER_CONTROL },
	{ "HARDEN-TOOLKIT-dither-invalid",           SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runDitherCase, DITHER_INVALID },
	// RescaleRect (Resize.cpp) on 16-bit and float images with a rectangle
	// narrower than the image: the result must equal rescaling a copy of the
	// rectangle.
	{ "HARDEN-TOOLKIT-rescalerect-control",      SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runRescaleRectCase, RRECT_CONTROL_24 },
	{ "HARDEN-TOOLKIT-rescalerect-float",        SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runRescaleRectCase, RRECT_FLOAT },
	{ "HARDEN-TOOLKIT-rescalerect-rgbf",         SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runRescaleRectCase, RRECT_RGBF },
	{ "HARDEN-TOOLKIT-rescalerect-uint16",       SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runRescaleRectCase, RRECT_UINT16 },
	{ "HARDEN-TOOLKIT-rescalerect-rgba16",       SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runRescaleRectCase, RRECT_RGBA16 },
	{ "HARDEN-TOOLKIT-rescalerect-565",          SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runRescaleRectCase, RRECT_565 },
	// An empty rectangle (left == right) gave the weights table pixels with
	// no contributions, and trimming their trailing zero weights read the one
	// before the first.
	{ "HARDEN-TOOLKIT-rescalerect-empty",        SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runRescaleRectCase, RRECT_EMPTY },
	// TmoFattal02 (tmoFattal02.cpp) built a pyramid of zero levels for an
	// image under 32 pixels wide or high, and wrote its first level anyway.
	{ "HARDEN-TOOLKIT-fattal02-control",         SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runFattal02SizeCase, FATTAL_CONTROL_64 },
	{ "HARDEN-TOOLKIT-fattal02-small",           SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runFattal02SizeCase, FATTAL_16 },
	// EnlargeCanvas (Background.cpp) checked each negative margin against the
	// size alone, so two that together removed more than the image gave a
	// negative copy length.
	{ "HARDEN-TOOLKIT-enlargecanvas-control",    SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runEnlargeCanvasCase, CANVAS_CONTROL },
	{ "HARDEN-TOOLKIT-enlargecanvas-width",      SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runEnlargeCanvasCase, CANVAS_NEGATIVE_WIDTH_24 },
	{ "HARDEN-TOOLKIT-enlargecanvas-height",     SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, false, runEnlargeCanvasCase, CANVAS_NEGATIVE_HEIGHT_8 },
	// JPEGTransform.cpp's libjpeg error handler never returns to libjpeg: a
	// JPEG that libjpeg rejects makes the transform fail.
	{ "HARDEN-TOOLKIT-jpegtransform-control",    SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, false, runJPEGTransformErrorCase, JPEGT_CONTROL },
	{ "HARDEN-TOOLKIT-jpegtransform-error",      SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, false, runJPEGTransformErrorCase, JPEGT_BAD_SPECTRAL_SELECTION },

	// Sizes, offsets and rectangles from the file checked against the buffers
	// the plugins allocate.
	// TIFF (PluginTIFF.cpp): the RGBA raster size, and file pixel and row
	// layouts against the bitmap's in the tiled and CMYK loaders.
	{ "HARDEN-TIFF-rgba-control",             SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFLayoutCase, TIFFL_RGBA_CONTROL },
	{ "HARDEN-TIFF-rgba-raster-wraps",        SYNTHETIC_FIXTURE, FIF_TIFF, 0, RejectImage, true, runTIFFLayoutCase, TIFFL_RGBA_RASTER_WRAPS },
	{ "HARDEN-TIFF-tiled-control",            SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFLayoutCase, TIFFL_TILED_CONTROL },
	{ "HARDEN-TIFF-tiled-wide-pixel",         SYNTHETIC_FIXTURE, FIF_TIFF, 0, RejectImage, true, runTIFFLayoutCase, TIFFL_TILED_WIDE_PIXEL },
	{ "HARDEN-TIFF-cmyk-control",             SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFLayoutCase, TIFFL_CMYK_CONTROL },
	{ "HARDEN-TIFF-cmyk-contig-narrow",       SYNTHETIC_FIXTURE, FIF_TIFF, 0, RejectImage, true, runTIFFLayoutCase, TIFFL_CMYK_CONTIG_NARROW },
	{ "HARDEN-TIFF-cmyk-separate-wide-sample", SYNTHETIC_FIXTURE, FIF_TIFF, 0, RejectImage, true, runTIFFLayoutCase, TIFFL_CMYK_SEPARATE_WIDE_SAMPLE },
	// EXR (PluginEXR.cpp): luminance/chroma images with a data window far from
	// the origin, and the last row of each image.
	{ "HARDEN-EXR-window-rgb-control",        SYNTHETIC_FIXTURE, FIF_EXR, 0, DecodeRequired, true, runEXRWindowCase, EXRW_RGB_FAR_WINDOW_CONTROL },
	{ "HARDEN-EXR-yca-rows",                  SYNTHETIC_FIXTURE, FIF_EXR, 0, DecodeRequired, true, runEXRWindowCase, EXRW_YCA_ROWS },
	{ "HARDEN-EXR-yca-far-window",            SYNTHETIC_FIXTURE, FIF_EXR, 0, DecodeRequired, true, runEXRWindowCase, EXRW_YCA_FAR_WINDOW },
	// TARGA (PluginTARGA.cpp): the TGA 2.0 postage stamp's size against the
	// data the file holds for it.
	{ "HARDEN-TARGA-thumbnail-control",       SYNTHETIC_FIXTURE, FIF_TARGA, 0, DecodeRequired, true, runTARGAThumbnailCase, TGAT_CONTROL },
	{ "HARDEN-TARGA-thumbnail-oversize",      SYNTHETIC_FIXTURE, FIF_TARGA, 0, DecodeRequired, true, runTARGAThumbnailCase, TGAT_OVERSIZE },
	{ "HARDEN-TARGA-thumbnail-one-byte",      SYNTHETIC_FIXTURE, FIF_TARGA, 0, DecodeRequired, true, runTARGAThumbnailCase, TGAT_ONE_BYTE },
	// TIFF (PluginTIFF.cpp, LoadAs8BitTrns): 8-bit grey + alpha with other
	// sample counts and sample formats.
	{ "HARDEN-TIFF-grey-alpha-control",       SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFGreyAlphaCase, TIFFGA_CONTROL },
	{ "HARDEN-TIFF-grey-alpha-extra-sample",  SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFGreyAlphaCase, TIFFGA_EXTRA_SAMPLE },
	{ "HARDEN-TIFF-grey-alpha-signed",        SYNTHETIC_FIXTURE, FIF_TIFF, 0, DecodeRequired, true, runTIFFGreyAlphaCase, TIFFGA_SIGNED },
	// TARGA (PluginTARGA.cpp): colour-map entries were placed from index 0 of
	// the map up to its length, ignoring the first entry index.
	{ "HARDEN-TARGA-colormap-control",        SYNTHETIC_FIXTURE, FIF_TARGA, 0, DecodeRequired, true, runTARGAColorMapCase, TGAC_CONTROL },
	{ "HARDEN-TARGA-colormap-first-entry",    SYNTHETIC_FIXTURE, FIF_TARGA, 0, DecodeRequired, true, runTARGAColorMapCase, TGAC_FIRST_ENTRY },
	// GIF LZW decoder (PluginGIF.cpp StringTable): the minimum code size is
	// at most 11, and the first code after a clear code must be a root code.
	{ "HARDEN-GIF-lzw-control",               SYNTHETIC_FIXTURE, FIF_GIF, 0, DecodeRequired, true, runGIFLZWCase, GIFL_CONTROL },
	{ "HARDEN-GIF-lzw-wide-code-size",        SYNTHETIC_FIXTURE, FIF_GIF, 0, RejectImage, true, runGIFLZWCase, GIFL_WIDE_CODE_SIZE },
	{ "HARDEN-GIF-lzw-stale-entry",           SYNTHETIC_FIXTURE, FIF_GIF, 0, DecodeRequired, true, runGIFLZWCase, GIFL_STALE_ENTRY },
	// HDR (PluginHDR.cpp): a file ending inside a pixel or a run is a short
	// read.
	{ "HARDEN-HDR-flat-short-pixel",          SYNTHETIC_FIXTURE, FIF_HDR, 0, RejectImage, true, runHDRShortReadCase, HDRS_FLAT_SHORT_PIXEL },
	{ "HARDEN-HDR-rle-short-run",             SYNTHETIC_FIXTURE, FIF_HDR, 0, RejectImage, true, runHDRShortReadCase, HDRS_RLE_SHORT_RUN },
	// JPEG APP0 (PluginJPEG.cpp read_markers): the marker's length is checked
	// before its identifier, and embedded thumbnails are loaded one level deep.
	{ "HARDEN-JPEG-app0-empty",               SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runJPEGMarkerCase, JPEGM_APP0_EMPTY },
	{ "HARDEN-JPEG-jfxx-control",             SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runJPEGMarkerCase, JPEGM_JFXX_CONTROL },
	{ "HARDEN-JPEG-jfxx-nested",              SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runJPEGMarkerCase, JPEGM_JFXX_NESTED },
	{ "HARDEN-JPEG-exif-thumbnail-nested",    SYNTHETIC_FIXTURE, FIF_JPEG, 0, DecodeRequired, true, runJPEGMarkerCase, JPEGM_EXIF_NESTED },
	// JNG (MNGHelper.cpp): the JDAT stream must be a JPEG image.
	{ "HARDEN-JNG-jdat-nested",               SYNTHETIC_FIXTURE, FIF_JNG, 0, RejectImage, true, runJNGNestedCase, JNGN_NESTED },
	// Legacy codecs switched off at initialisation (Plugin.cpp, DisableLegacyCodecs).
	{ "HARDEN-LEGACY-KOALA", SYNTHETIC_FIXTURE, FIF_KOALA, 0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-IFF",   SYNTHETIC_FIXTURE, FIF_LBM,   0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-MNG",   SYNTHETIC_FIXTURE, FIF_MNG,   0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-PCD",   SYNTHETIC_FIXTURE, FIF_PCD,   0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-CUT",   SYNTHETIC_FIXTURE, FIF_CUT,   0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-G3",    SYNTHETIC_FIXTURE, FIF_FAXG3, 0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-SGI",   SYNTHETIC_FIXTURE, FIF_SGI,   0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-PICT",  SYNTHETIC_FIXTURE, FIF_PICT,  0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-PBM", SYNTHETIC_FIXTURE, FIF_PBM, 0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-PBMRAW", SYNTHETIC_FIXTURE, FIF_PBMRAW, 0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-PGM", SYNTHETIC_FIXTURE, FIF_PGM, 0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-PGMRAW", SYNTHETIC_FIXTURE, FIF_PGMRAW, 0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-PPM", SYNTHETIC_FIXTURE, FIF_PPM, 0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-PPMRAW", SYNTHETIC_FIXTURE, FIF_PPMRAW, 0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-PFM", SYNTHETIC_FIXTURE, FIF_PFM, 0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-PCX", SYNTHETIC_FIXTURE, FIF_PCX, 0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-DDS", SYNTHETIC_FIXTURE, FIF_DDS, 0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	{ "HARDEN-LEGACY-ICO", SYNTHETIC_FIXTURE, FIF_ICO, 0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	// Camera RAW (LibRaw) is removed from the build; FIF_RAW is a permanently disabled placeholder slot.
	{ "HARDEN-REMOVED-RAW", SYNTHETIC_FIXTURE, FIF_RAW, 0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	// JPEG XR (jxrlib) is removed from the build; FIF_JXR is a permanently disabled placeholder slot.
	{ "HARDEN-REMOVED-JXR", SYNTHETIC_FIXTURE, FIF_JXR, 0, DisabledCodec, false, runLegacyCodecDisabledCase, 0 },
	// Format round-trip / decode validation (testFormats.cpp). Not CVEs: these
	// pin that the codecs used by the product decode valid input and that every
	// writer round-trips through FreeImage_Load and FreeImage_LoadFromMemory
	// with exact (lossless) or bounded (lossy) pixel error, autodetection on
	// both entry points, identical file/memory writer output and header-only
	// layout. Inputs are generated in the worker.
	{ "FORMAT-EXR-rgbf-half",        SYNTHETIC_FIXTURE, FIF_EXR,   0, DecodeRequired, true, runFormatCase, FMT_EXR_RGBF_HALF },
	{ "FORMAT-EXR-rgbf-float",       SYNTHETIC_FIXTURE, FIF_EXR,   0, DecodeRequired, true, runFormatCase, FMT_EXR_RGBF_FLOAT },
	{ "FORMAT-EXR-rgbaf",            SYNTHETIC_FIXTURE, FIF_EXR,   0, DecodeRequired, true, runFormatCase, FMT_EXR_RGBAF },
	{ "FORMAT-EXR-float-y",          SYNTHETIC_FIXTURE, FIF_EXR,   0, DecodeRequired, true, runFormatCase, FMT_EXR_FLOAT_Y },
	{ "FORMAT-EXR-lossy",            SYNTHETIC_FIXTURE, FIF_EXR,   0, DecodeRequired, true, runFormatCase, FMT_EXR_LOSSY },
	{ "FORMAT-EXR-invalid",          SYNTHETIC_FIXTURE, FIF_EXR,   0, RejectImage,    true, runFormatCase, FMT_EXR_INVALID },
	{ "FORMAT-J2K-lossless-8bit",    SYNTHETIC_FIXTURE, FIF_J2K,   0, DecodeRequired, true, runFormatCase, FMT_J2K_LOSSLESS_8BIT },
	{ "FORMAT-J2K-lossless-16bit",   SYNTHETIC_FIXTURE, FIF_J2K,   0, DecodeRequired, true, runFormatCase, FMT_J2K_LOSSLESS_16BIT },
	{ "FORMAT-J2K-lossy",            SYNTHETIC_FIXTURE, FIF_J2K,   0, DecodeRequired, true, runFormatCase, FMT_J2K_LOSSY },
	{ "FORMAT-J2K-invalid",          SYNTHETIC_FIXTURE, FIF_J2K,   0, DecodeOrReject, true, runFormatCase, FMT_J2K_INVALID },
	{ "FORMAT-TGA-truecolor",        SYNTHETIC_FIXTURE, FIF_TARGA, 0, DecodeRequired, true, runFormatCase, FMT_TGA_TRUECOLOR },
	{ "FORMAT-TGA-palette",          SYNTHETIC_FIXTURE, FIF_TARGA, 0, DecodeRequired, true, runFormatCase, FMT_TGA_PALETTE },
	{ "FORMAT-TGA-16bit-to-24",      SYNTHETIC_FIXTURE, FIF_TARGA, 0, DecodeRequired, true, runFormatCase, FMT_TGA_16BIT_TO_24 },
	{ "FORMAT-BMP-palette",          SYNTHETIC_FIXTURE, FIF_BMP,   0, DecodeRequired, true, runFormatCase, FMT_BMP_PALETTE },
	{ "FORMAT-BMP-truecolor",        SYNTHETIC_FIXTURE, FIF_BMP,   0, DecodeRequired, true, runFormatCase, FMT_BMP_TRUECOLOR },
	{ "FORMAT-PNG-palette",          SYNTHETIC_FIXTURE, FIF_PNG,   0, DecodeRequired, true, runFormatCase, FMT_PNG_PALETTE },
	{ "FORMAT-PNG-truecolor",        SYNTHETIC_FIXTURE, FIF_PNG,   0, DecodeRequired, true, runFormatCase, FMT_PNG_TRUECOLOR },
	{ "FORMAT-PNG-16bit",            SYNTHETIC_FIXTURE, FIF_PNG,   0, DecodeRequired, true, runFormatCase, FMT_PNG_16BIT },
	{ "FORMAT-TIFF-multipage-file",   SYNTHETIC_FIXTURE, FIF_TIFF,  0, DecodeRequired, true, runFormatCase, FMT_TIFF_MULTIPAGE_FILE },
	{ "FORMAT-TIFF-multipage-memory", SYNTHETIC_FIXTURE, FIF_TIFF,  0, DecodeRequired, true, runFormatCase, FMT_TIFF_MULTIPAGE_MEMORY },
	{ "FORMAT-TIFF-multipage-edit",   SYNTHETIC_FIXTURE, FIF_TIFF,  0, DecodeRequired, true, runFormatCase, FMT_TIFF_MULTIPAGE_EDIT },
	{ "FORMAT-TIFF-lossless",         SYNTHETIC_FIXTURE, FIF_TIFF,  0, DecodeRequired, true, runFormatCase, FMT_TIFF_LOSSLESS },
	{ "FORMAT-TIFF-bilevel",          SYNTHETIC_FIXTURE, FIF_TIFF,  0, DecodeRequired, true, runFormatCase, FMT_TIFF_BILEVEL },
	{ "FORMAT-TIFF-lossy",            SYNTHETIC_FIXTURE, FIF_TIFF,  0, DecodeRequired, true, runFormatCase, FMT_TIFF_LOSSY },
	{ "FORMAT-TIFF-tiled",            SYNTHETIC_FIXTURE, FIF_TIFF,  0, DecodeRequired, true, runFormatCase, FMT_TIFF_TILED },
	{ "FORMAT-TIFF-planar",           SYNTHETIC_FIXTURE, FIF_TIFF,  0, DecodeRequired, true, runFormatCase, FMT_TIFF_PLANAR },
	{ "FORMAT-TIFF-iptc",             SYNTHETIC_FIXTURE, FIF_TIFF,  0, DecodeRequired, true, runFormatCase, FMT_TIFF_IPTC },
	// LibTIFF 4 tag-convention audit: fixed-count ASCII tags, IFD0 tags set
	// without a count, GeoTIFF uint16 counts, 32-bit directory numbers.
	{ "FORMAT-TIFF-exif-ascii",       SYNTHETIC_FIXTURE, FIF_TIFF,  0, DecodeRequired, true, runFormatCase, FMT_TIFF_EXIF_ASCII },
	{ "FORMAT-TIFF-exif-write",       SYNTHETIC_FIXTURE, FIF_TIFF,  0, DecodeRequired, true, runFormatCase, FMT_TIFF_EXIF_WRITE },
	{ "FORMAT-TIFF-geotiff-count",    SYNTHETIC_FIXTURE, FIF_TIFF,  0, DecodeRequired, true, runFormatCase, FMT_TIFF_GEOTIFF_COUNT },
	{ "FORMAT-TIFF-page-index",       SYNTHETIC_FIXTURE, FIF_TIFF,  0, DecodeRequired, true, runFormatCase, FMT_TIFF_PAGE_INDEX },
	{ "FORMAT-GIF",                   SYNTHETIC_FIXTURE, FIF_GIF,   0, DecodeRequired, true, runFormatCase, FMT_GIF_SINGLE },
	{ "FORMAT-GIF-multipage",         SYNTHETIC_FIXTURE, FIF_GIF,   0, DecodeRequired, true, runFormatCase, FMT_GIF_MULTIPAGE },
	{ "FORMAT-JP2",                   SYNTHETIC_FIXTURE, FIF_JP2,   0, DecodeRequired, true, runFormatCase, FMT_JP2 },
	{ "FORMAT-JNG",                   SYNTHETIC_FIXTURE, FIF_JNG,   0, DecodeRequired, true, runFormatCase, FMT_JNG },
	{ "FORMAT-WBMP",                  SYNTHETIC_FIXTURE, FIF_WBMP,  0, DecodeRequired, true, runFormatCase, FMT_WBMP },
	// Real-world sample: realworld-pentax-k20d.jpg (not distributed).
	{ "FORMAT-JPEG-realworld",        SYNTHETIC_FIXTURE, FIF_JPEG,  0, DecodeRequired, true, runFormatCase, FMT_JPEG_REALWORLD },
	// FreeImage_Rotate / FreeImage_RotateEx (testRotate.cpp). Not CVEs: the
	// three-shear code (ClassicRotate.cpp) had no test, and MSVC reported
	// C4789 overruns of its per-pixel stack buffers. Each supported type is
	// rotated by exact quarter turns (pixel-checked) and by arbitrary angles
	// with a background colour held in an exact-size heap block, so ASan sees
	// any over-read. Unsupported types must be refused; non-finite angles must
	// be refused and huge angles reduced instead of looping.
	{ "ROTATE-grey8",        SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, true, runRotateCase, ROT_GREY8 },
	{ "ROTATE-palette8",     SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, true, runRotateCase, ROT_PALETTE8 },
	{ "ROTATE-rgb24",        SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, true, runRotateCase, ROT_RGB24 },
	{ "ROTATE-rgba32",       SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, true, runRotateCase, ROT_RGBA32 },
	{ "ROTATE-uint16",       SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, true, runRotateCase, ROT_UINT16 },
	{ "ROTATE-rgb16",        SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, true, runRotateCase, ROT_RGB16 },
	{ "ROTATE-rgba16",       SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, true, runRotateCase, ROT_RGBA16 },
	{ "ROTATE-float",        SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, true, runRotateCase, ROT_FLOAT },
	{ "ROTATE-rgbf",         SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, true, runRotateCase, ROT_RGBF },
	{ "ROTATE-rgbaf",        SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, true, runRotateCase, ROT_RGBAF },
	{ "ROTATE-bilevel",      SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, true, runRotateCase, ROT_BILEVEL },
	{ "ROTATE-unsupported",  SYNTHETIC_FIXTURE, FIF_BMP, 0, RejectImage,    true, runRotateCase, ROT_UNSUPPORTED },
	{ "ROTATE-angle-limits", SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, true, runRotateCase, ROT_ANGLE_LIMITS },
	{ "ROTATE-ex",           SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, true, runRotateCase, ROT_EX },
	// FreeImage_RotateEx with shifts of whole mirror periods (up to 1e300
	// periods) must match the unshifted image; non-finite parameters must be
	// refused. Large shifts overflowed the 32-bit spline index arithmetic.
	{ "ROTATE-ex-coordinates", SYNTHETIC_FIXTURE, FIF_BMP, 0, DecodeRequired, true, runRotateCase, ROT_EX_COORDINATES }
};

static const CVECase *findCVECase(const char *id) {
	for (size_t index = 0; index < sizeof(cveCases) / sizeof(cveCases[0]); ++index) {
		if (strcmp(id, cveCases[index].id) == 0) return &cveCases[index];
	}
	return NULL;
}

static std::string fixturePath(const CVECase &test, const char *root) {
	return std::string(root) + "/" + test.fixture;
}

static bool checkCVEPrerequisites(const CVECase &test, const char *root) {
	if (test.synthetic) {
		// Generated in the worker: only the decoder has to be available
		// (a DisabledCodec case asserts its absence itself).
		if (test.expectation != DisabledCodec
			&& (!FreeImage_IsPluginEnabled(test.format) || !FreeImage_FIFSupportsReading(test.format))) {
			printf("[FAIL] %s: required decoder is disabled or unavailable\n", test.id);
			return false;
		}
		return true;
	}
	const std::string path = fixturePath(test, root);
	FILE *input = fopen(path.c_str(), "rb");
	if (!input) {
		printf("[FAIL] %s: fixture cannot be opened: %s\n", test.id, path.c_str());
		return false;
	}
	const bool hasData = fgetc(input) != EOF;
	const bool seekOK = fseek(input, 0, SEEK_END) == 0;
	const long length = seekOK ? ftell(input) : -1;
	fclose(input);
	if (!hasData || length <= 0 || length > 16 * 1024 * 1024) {
		printf("[FAIL] %s: fixture must be readable and contain 1 to 16777216 bytes\n", test.id);
		return false;
	}
	if (test.expectation == DisabledCodec) {
		FreeImage_SetPluginEnabled(test.format, TRUE);
		if (FreeImage_FIFSupportsReading(test.format) || FreeImage_FIFSupportsWriting(test.format)
			|| FreeImage_FIFSupportsICCProfiles(test.format) || FreeImage_FIFSupportsNoPixels(test.format)) {
			printf("[FAIL] %s: removed codec advertises supported capabilities\n", test.id);
			return false;
		}
		for (int depth = 1; depth <= 128; ++depth) {
			if (FreeImage_FIFSupportsExportBPP(test.format, depth)) return false;
		}
		for (int type = FIT_BITMAP; type <= FIT_RGBAF; ++type) {
			if (FreeImage_FIFSupportsExportType(test.format, (FREE_IMAGE_TYPE)type)) return false;
		}
		return true;
	}
	if (!FreeImage_IsPluginEnabled(test.format) || !FreeImage_FIFSupportsReading(test.format)) {
		printf("[FAIL] %s: required decoder is disabled or unavailable\n", test.id);
		return false;
	}
	return true;
}

static bool checkCVEBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint);

static bool checkPCXControlPixels(const char *id, FIBITMAP *bitmap, const char *entryPoint) {
	// CVE-2015-0852 ok control is a complete 2x2 24-bit image. A decode must
	// materialise every pixel; assert the exact values produced by the PCX
	// decoder for the file gen_cve_2015_0852.py wrote. A null bitmap is a
	// genuine failure here, so the control cannot be satisfied by a codec-wide
	// regression that rejects every PCX.
	//
	// The generator lays the image out top-to-bottom, but the decoder writes the
	// first scanline at the bottom (bits = height-1, then bits -= pitch), so the
	// FreeImage Y axis is the generator's Y axis flipped.
	static const struct {
		unsigned x, y; BYTE r, g, b;
	} expected[] = {
		{0, 0, 0x40, 0x50, 0xB0},
		{1, 0, 0x60, 0x70, 0xD0},
		{0, 1, 0xC0, 0x10, 0x80},
		{1, 1, 0x20, 0x30, 0xA0}
	};
	if (!bitmap || !FreeImage_HasPixels(bitmap)
		|| FreeImage_GetWidth(bitmap) != 2 || FreeImage_GetHeight(bitmap) != 2
		|| FreeImage_GetBPP(bitmap) != 24) {
		printf("[FAIL] %s: %s control did not decode to a 2x2 24-bit bitmap\n", id, entryPoint);
		FreeImage_Unload(bitmap);
		return false;
	}
	for (size_t index = 0; index < sizeof(expected) / sizeof(expected[0]); ++index) {
		RGBQUAD color;
		if (!FreeImage_GetPixelColor(bitmap, expected[index].x, expected[index].y, &color)) {
			printf("[FAIL] %s: cannot read pixel %u,%u\n", id, expected[index].x, expected[index].y);
			FreeImage_Unload(bitmap);
			return false;
		}
		if (color.rgbRed != expected[index].r || color.rgbGreen != expected[index].g
			|| color.rgbBlue != expected[index].b) {
			printf("[FAIL] %s: pixel %u,%u = %02x/%02x/%02x, expected %02x/%02x/%02x\n",
				id, expected[index].x, expected[index].y,
				color.rgbRed, color.rgbGreen, color.rgbBlue,
				expected[index].r, expected[index].g, expected[index].b);
			FreeImage_Unload(bitmap);
			return false;
		}
	}
	FreeImage_Unload(bitmap);
	printf("%s: %s decoded 2x2 control and matches expected pixels\n", id, entryPoint);
	return true;
}

// CVE-2019-12214 decode control. Used for the no-PPM baseline (where
// opj_j2k_merge_ppm is a no-op, ppm==0) and for the V1/V2 complete/split-series
// controls (where a PPM marker is present and a complete series passes the merge,
// so the PPM buffer is merged and then the tile decodes). All three are 128x128
// 24-bit images written by this fork's own lossy FIF_J2K codec (16:1 rate), so an
// pixel values are not asserted; the control pins that the codestream
// decodes to the source dimensions with pixels present. A codec-wide regression
// that rejected every J2K would fail it.
static bool checkJ2KControlPixels(const char *id, FIBITMAP *bitmap, const char *entryPoint) {
	if (!bitmap || !FreeImage_HasPixels(bitmap)
		|| FreeImage_GetWidth(bitmap) != 128 || FreeImage_GetHeight(bitmap) != 128
		|| (FreeImage_GetBPP(bitmap) != 24 && FreeImage_GetBPP(bitmap) != 32)) {
		const unsigned w = bitmap ? FreeImage_GetWidth(bitmap) : 0;
		const unsigned h = bitmap ? FreeImage_GetHeight(bitmap) : 0;
		const unsigned bpp = bitmap ? FreeImage_GetBPP(bitmap) : 0;
		printf("[FAIL] %s: %s control did not decode to a 128x128 24/32-bit bitmap (w=%u h=%u bpp=%u)\n",
			id, entryPoint, w, h, bpp);
		FreeImage_Unload(bitmap);
		return false;
	}
	FreeImage_Unload(bitmap);
	const char *what = strcmp(id, "CVE-2019-12214-base") == 0
		? "128x128 no-PPM control" : "128x128 PPM-series control";
	printf("%s: %s decoded the %s\n", id, entryPoint, what);
	return true;
}

// CVE-2021-33367 boundary control. The control fixture is a full JPEG whose
// APP1/Exif carries a 0th IFD with a *complete* 4-byte next-IFD field (a zero
// thumbnail offset). The proof that the off-by-four guard at
// source/Metadata/Exif.cpp:850 (was :786) is correct (not a blind "reject everything") rests
// on this control decoding to the codec's real dimensions. Pinning the exact
// 600x400 size means a regression that rejects every FIF_JPEG cannot satisfy it,
// since the pixel body is untouched and only the Exif next-IFD boundary differs.
static bool checkJPEGControlPixels(const char *id, FIBITMAP *bitmap, const char *entryPoint) {
	if (!bitmap || !FreeImage_HasPixels(bitmap)
		|| FreeImage_GetWidth(bitmap) != 600 || FreeImage_GetHeight(bitmap) != 400
		|| FreeImage_GetBPP(bitmap) != 24) {
		const unsigned w = bitmap ? FreeImage_GetWidth(bitmap) : 0;
		const unsigned h = bitmap ? FreeImage_GetHeight(bitmap) : 0;
		const unsigned bpp = bitmap ? FreeImage_GetBPP(bitmap) : 0;
		printf("[FAIL] %s: %s control did not decode to a 600x400 24-bit bitmap (w=%u h=%u bpp=%u)\n",
			id, entryPoint, w, h, bpp);
		FreeImage_Unload(bitmap);
		return false;
	}
	FreeImage_Unload(bitmap);
	printf("%s: %s decoded the 600x400 complete-next-IFD control\n", id, entryPoint);
	return true;
}

static bool checkCVEBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (test.expectation == DecodeRequired) {
		if (strcmp(test.id, "CVE-2019-12214-base") == 0
			|| strcmp(test.id, "CVE-2019-12214-V1-complete") == 0
			|| strcmp(test.id, "CVE-2019-12214-V2-split") == 0)
			return checkJ2KControlPixels(test.id, bitmap, entryPoint);
		if (strcmp(test.id, "CVE-2021-33367-control") == 0)
			return checkJPEGControlPixels(test.id, bitmap, entryPoint);
		return checkPCXControlPixels(test.id, bitmap, entryPoint);
	}
	if (test.expectation == DecodeAny) {
		if (!bitmap) {
			printf("[FAIL] %s: %s rejected the image, a decode is expected\n", test.id, entryPoint);
			return false;
		}
		const bool valid = FreeImage_HasPixels(bitmap) && FreeImage_GetWidth(bitmap) > 0 && FreeImage_GetHeight(bitmap) > 0;
		printf("%s: %s %s %ux%u %u-bit\n", test.id, entryPoint, valid ? "decoded" : "decoded without pixels",
			FreeImage_GetWidth(bitmap), FreeImage_GetHeight(bitmap), FreeImage_GetBPP(bitmap));
		FreeImage_Unload(bitmap);
		return valid;
	}
	if (!bitmap) {
		printf("%s: %s rejected the image\n", test.id, entryPoint);
		return true;
	}
	const bool valid = test.expectation == DecodeOrReject && FreeImage_HasPixels(bitmap)
		&& FreeImage_GetWidth(bitmap) > 0 && FreeImage_GetHeight(bitmap) > 0;
	FreeImage_Unload(bitmap);
	printf("%s: %s %s\n", test.id, entryPoint, valid ? "decoded and unloaded" : "unexpected decode result");
	return valid;
}

static bool checkJPEGAndTIFFValidImages(FREE_IMAGE_FORMAT format) {
	const struct {
		FREE_IMAGE_TYPE type;
		int depth;
	} images[] = {
		{FIT_BITMAP, 1}, {FIT_BITMAP, 4}, {FIT_BITMAP, 8}, {FIT_BITMAP, 24}, {FIT_BITMAP, 32},
		{FIT_UINT16, 16}, {FIT_RGB16, 48}, {FIT_FLOAT, 32}
	};
	const int jpegFlags[] = {JPEG_DEFAULT, JPEG_GREYSCALE, JPEG_CMYK, FIF_LOAD_NOPIXELS};
	const int tiffFlags[] = {TIFF_DEFAULT, FIF_LOAD_NOPIXELS};
	const int *flags = format == FIF_JPEG ? jpegFlags : tiffFlags;
	const size_t flagCount = format == FIF_JPEG ? sizeof(jpegFlags) / sizeof(jpegFlags[0]) : sizeof(tiffFlags) / sizeof(tiffFlags[0]);
	for (size_t index = 0; index < sizeof(images) / sizeof(images[0]); ++index) {
		if (format == FIF_JPEG && (images[index].type != FIT_BITMAP || images[index].depth < 8)) continue;
		FIBITMAP *source = FreeImage_AllocateT(images[index].type, 17, 9, images[index].depth);
		if (!source) return false;
		memset(FreeImage_GetBits(source), 0, FreeImage_GetPitch(source) * FreeImage_GetHeight(source));
		if (format == FIF_JPEG && images[index].depth == 32) {
			FreeImage_GetICCProfile(source)->flags |= FIICC_COLOR_IS_CMYK;
		}
		if (format == FIF_TIFF && images[index].type == FIT_BITMAP && images[index].depth > 1 && images[index].depth <= 8) {
			RGBQUAD *palette = FreeImage_GetPalette(source);
			for (unsigned color = 0; color < FreeImage_GetColorsUsed(source); ++color) {
				palette[color].rgbRed = (BYTE)color;
				palette[color].rgbGreen = 83;
				palette[color].rgbBlue = 149;
			}
		}
		FIMEMORY *encoded = FreeImage_OpenMemory();
		bool passed = encoded && FreeImage_SaveToMemory(format, source, encoded);
		for (size_t flagIndex = 0; passed && flagIndex < flagCount; ++flagIndex) {
			if (format == FIF_JPEG && images[index].depth == 32 && flags[flagIndex] == JPEG_GREYSCALE) continue;
			passed = FreeImage_SeekMemory(encoded, 0, SEEK_SET) != FALSE;
			FIBITMAP *decoded = passed ? FreeImage_LoadFromMemory(format, encoded, flags[flagIndex]) : NULL;
			unsigned expectedDepth = images[index].depth;
			if (format == FIF_JPEG) {
				if (flags[flagIndex] == JPEG_GREYSCALE) expectedDepth = 8;
				else if (expectedDepth == 32 && flags[flagIndex] != JPEG_CMYK) expectedDepth = 24;
			}
			passed = decoded && FreeImage_GetWidth(decoded) == 17 && FreeImage_GetHeight(decoded) == 9
				&& FreeImage_GetImageType(decoded) == images[index].type && FreeImage_GetBPP(decoded) == expectedDepth
				&& (FreeImage_HasPixels(decoded) != FALSE) == (flags[flagIndex] != FIF_LOAD_NOPIXELS);
			if (!passed) {
				printf("Control layout: flags=%d type=%d depth=%u width=%u height=%u pixels=%d expectedDepth=%u\n",
					flags[flagIndex], FreeImage_GetImageType(decoded), FreeImage_GetBPP(decoded),
					FreeImage_GetWidth(decoded), FreeImage_GetHeight(decoded), FreeImage_HasPixels(decoded), expectedDepth);
			}
			if (passed && format == FIF_TIFF && flags[flagIndex] != FIF_LOAD_NOPIXELS
				&& images[index].type == FIT_BITMAP && images[index].depth > 1 && images[index].depth <= 8) {
				const RGBQUAD *original = FreeImage_GetPalette(source);
				const RGBQUAD *restored = FreeImage_GetPalette(decoded);
				passed = original && restored && original[0].rgbRed == restored[0].rgbRed
					&& original[0].rgbGreen == restored[0].rgbGreen && original[0].rgbBlue == restored[0].rgbBlue;
				if (!passed) printf("TIFF palette control differs at depth=%d\n", images[index].depth);
			}
			FreeImage_Unload(decoded);
		}
		if (encoded) FreeImage_CloseMemory(encoded);
		FreeImage_Unload(source);
		if (!passed) {
			printf("[FAIL] %s valid-image control: type=%d depth=%d\n", FreeImage_GetFormatFromFIF(format), images[index].type, images[index].depth);
			return false;
		}
	}
	printf("%s valid-image and load-mode controls passed\n", FreeImage_GetFormatFromFIF(format));
	return true;
}

// CVE-2024-28577 valid-WebP control. Proves the WebP loader still decodes a
// well-formed image now that Load catches const char*: a 17x9 24-bit bitmap is
// encoded by this fork's own FIF_WEBP writer and must round-trip through
// FreeImage_LoadFromMemory in the default mode (pixels present) and in
// FIF_LOAD_NOPIXELS header-only mode (no pixels, real dimensions). A
// regression that rejects or crashes every WebP fails here, so the malformed
// EXIF fixtures cannot pass by the codec rejecting everything.
static bool checkWebPValidImages() {
	FIBITMAP *source = FreeImage_Allocate(17, 9, 24);
	if (!source) return false;
	for (unsigned y = 0; y < FreeImage_GetHeight(source); ++y) {
		BYTE *bits = FreeImage_GetScanLine(source, y);
		for (unsigned x = 0; x < FreeImage_GetWidth(source); ++x) {
			bits[FI_RGBA_BLUE] = (BYTE)(x * 7);
			bits[FI_RGBA_GREEN] = (BYTE)(y * 3);
			bits[FI_RGBA_RED] = (BYTE)(x + y);
			bits += 3;
		}
	}
	FIMEMORY *encoded = FreeImage_OpenMemory();
	bool passed = encoded && FreeImage_SaveToMemory(FIF_WEBP, source, encoded);
	const int flags[] = {WEBP_DEFAULT, FIF_LOAD_NOPIXELS};
	for (size_t flagIndex = 0; passed && flagIndex < sizeof(flags) / sizeof(flags[0]); ++flagIndex) {
		passed = FreeImage_SeekMemory(encoded, 0, SEEK_SET) != FALSE;
		FIBITMAP *decoded = passed ? FreeImage_LoadFromMemory(FIF_WEBP, encoded, flags[flagIndex]) : NULL;
		passed = decoded && FreeImage_GetWidth(decoded) == 17 && FreeImage_GetHeight(decoded) == 9
			&& FreeImage_GetBPP(decoded) == 24
			&& (FreeImage_HasPixels(decoded) != FALSE) == (flags[flagIndex] != FIF_LOAD_NOPIXELS);
		FreeImage_Unload(decoded);
	}
	if (encoded) FreeImage_CloseMemory(encoded);
	FreeImage_Unload(source);
	if (!passed) {
		printf("[FAIL] WebP valid-image control: default or header-only round trip\n");
		return false;
	}
	printf("WebP valid-image control passed in default and header-only modes\n");
	return true;
}

// CVE-2019-12214 PPM guard-message capture. The J2K plugin forwards OpenJPEG's
// EVT_ERROR text to FreeImage_OutputMessageProc via j2k_error_callback
// (Source/FreeImage/PluginJ2K.cpp:40, registered before opj_read_header at
// :161). Each load is wrapped in its own capture window: the transcript is reset
// immediately before the load and read immediately after it, so the file and
// memory entry points are checked independently, and a guard message seen on the
// file load cannot satisfy the memory load's assertion (and vice versa). The
// sink NUL-terminates after every append and each reset also clears the first
// byte, so an empty or shorter transcript can never expose stale bytes to strstr.
// Recording the text lets a PPM case assert the *specific* opj_j2k_merge_ppm
// guard fired by its exact hard-coded string (j2k.c:4023/4049), so a regression
// that rejects earlier for another reason cannot satisfy the assertion: the exact
// guard string would be absent from that entry point's transcript. The capture
// lives in the worker child only (runCVEWorker runs one case per process), so
// there is no cross-case contamination.
//
// The same per-entry-point capture backs the CVE-2024-28577 WebP EXIF diagnostic
// assertions (webpExifGuard): the WebP Load catch(const char*)
// (PluginWebP.cpp:417) forwards the shared EXIF parser's reject text through
// FreeImage_OutputMessageProc, so the exact guard string lands in the transcript
// of the load that triggered it, under the same reset-before-each-load
// discipline.
static char g_cveJ2KMessages[8192];
static int g_cveJ2KMessageLen;

// Reset before each load: zero the length and the first byte so an empty
// transcript is a valid empty C string (a shorter transcript can never expose
// stale bytes from the previous load to strstr).
static void resetJ2KMessageCapture(void) {
	g_cveJ2KMessageLen = 0;
	g_cveJ2KMessages[0] = 0;
}

static void cveJ2KMessageSink(FREE_IMAGE_FORMAT, const char *msg) {
	if (!msg) return;
	for (const char *p = msg; *p; ++p) {
		if (g_cveJ2KMessageLen >= (int)(sizeof(g_cveJ2KMessages)) - 1) {
			g_cveJ2KMessageLen = (int)(sizeof(g_cveJ2KMessages)) - 1;
			break;
		}
		g_cveJ2KMessages[g_cveJ2KMessageLen++] = *p;
	}
	g_cveJ2KMessages[g_cveJ2KMessageLen] = 0;
}

// Per-entry-point opj_j2k_merge_ppm guard diagnostic. g_cveJ2KMessages must hold
// only the transcript of the load this call immediately follows (reset just before
// that load). A1/A2/A3 must show "Not enough bytes to read Nppm" (j2k.c:4023);
// C1/C2/C3/B1 must show "Corrupted PPM markers" (j2k.c:4049); a mismatch on any
// single entry point gates the result, so a guard cannot be witnessed on one path
// to mask an early, unrelated rejection on the other. V1/V2 are complete/split-
// series controls whose proof is the positive DecodeRequired decode
// (checkJ2KControlPixels): absence means no listed guard diagnostic was captured,
// not that the merge ran, so for V1/V2 absence is reported informationally
// and does not gate. Non-PPM cases skip. Returns true when the entry point is
// acceptable.
static bool j2kPPMGuard(const CVECase &test, const char *entryPoint) {
	const bool nppmTrunc =
		strcmp(test.id, "CVE-2019-12214-A1-nppm-trunc") == 0
		|| strcmp(test.id, "CVE-2019-12214-A2-nppm-trunc") == 0
		|| strcmp(test.id, "CVE-2019-12214-A3-nppm-trunc") == 0;
	const bool corrupted =
		strcmp(test.id, "CVE-2019-12214-C1-unfinished") == 0
		|| strcmp(test.id, "CVE-2019-12214-C2-unfinished") == 0
		|| strcmp(test.id, "CVE-2019-12214-C3-unfinished2") == 0
		|| strcmp(test.id, "CVE-2019-12214-B1-oversized") == 0;
	const bool ppControl =
		strcmp(test.id, "CVE-2019-12214-V1-complete") == 0
		|| strcmp(test.id, "CVE-2019-12214-V2-split") == 0;
	if (nppmTrunc || corrupted) {
		const char *required = nppmTrunc ? "Not enough bytes to read Nppm"
			: "Corrupted PPM markers";
		const bool observed = strstr(g_cveJ2KMessages, required) != NULL;
		if (observed) {
			printf("%s: %s observed opj_j2k_merge_ppm guard \"%s\"\n", test.id, entryPoint, required);
		} else {
			printf("[FAIL] %s: %s did not observe opj_j2k_merge_ppm guard \"%s\"\n", test.id, entryPoint, required);
		}
		return observed;
	}
	if (ppControl) {
		// Complete/split-series controls: the proof is the positive DecodeRequired
		// decode (checkJ2KControlPixels), not the guard. Inspect the transcript and
		// report factually whether a PPM guard message was emitted; this does not
		// gate the case, since a complete series legitimately emits no guard and
		// absence does not, by itself, prove the merge ran.
		const bool guardPresent =
			strstr(g_cveJ2KMessages, "Not enough bytes to read Nppm") != NULL
			|| strstr(g_cveJ2KMessages, "Corrupted PPM markers") != NULL;
		printf("%s: %s transcript %s (complete/split series; the positive decode, not the guard, is the proof)\n",
			test.id, entryPoint, guardPresent ? "observed an opj_j2k_merge_ppm guard message"
				: "shows no opj_j2k_merge_ppm guard message");
		return true;
	}
	return true;
}

// CVE-2024-28577 WebP EXIF guard diagnostic, asserted per entry point.
// g_cveJ2KMessages must hold only the transcript of the load this call
// immediately follows (reset just before that load), so the file and memory
// entry points are checked independently and a diagnostic witnessed on one path
// cannot satisfy the other's assertion. Each WebP EXIF reject case must show
// the exact shared-EXIF-parser guard text its fixture is built to reach:
// webp-exif-decode must throw "Invalid entriesCount0th" (Exif.cpp:842) and
// webp-exif-nextifd must throw "Invalid next IFD offset" (Exif.cpp:853). The
// WebP Load catch (PluginWebP.cpp:417) forwards the caught const char* through
// FreeImage_OutputMessageProc, so the string appears in the transcript only
// when the throw was caught inside Load; an uncaught throw terminates the
// worker instead (a harness-visible crash). A mismatch on either entry point
// gates the result, so an early, unrelated rejection (a different message, or
// none) fails the case. Non-WebP-EXIF cases skip.
static bool webpExifGuard(const CVECase &test, const char *entryPoint) {
	const char *required = NULL;
	if (strcmp(test.id, "CVE-2024-28577-webp-exif-decode") == 0) {
		required = "Invalid entriesCount0th";
	} else if (strcmp(test.id, "CVE-2024-28577-webp-exif-nextifd") == 0) {
		required = "Invalid next IFD offset";
	} else {
		return true;
	}
	const bool observed = strstr(g_cveJ2KMessages, required) != NULL;
	if (observed) {
		printf("%s: %s observed EXIF parser guard \"%s\"\n", test.id, entryPoint, required);
	} else {
		printf("[FAIL] %s: %s did not observe EXIF parser guard \"%s\"\n", test.id, entryPoint, required);
	}
	return observed;
}

// ==========================================================================
// Synthetic (in-worker generated) cases
// ==========================================================================

typedef std::vector<BYTE> Bytes;

static void appendBytes(Bytes &out, const void *data, size_t size) {
	const BYTE *bytes = (const BYTE *)data;
	out.insert(out.end(), bytes, bytes + size);
}
static void appendLE16(Bytes &out, unsigned value) {
	out.push_back((BYTE)value); out.push_back((BYTE)(value >> 8));
}
static void appendLE32(Bytes &out, DWORD value) {
	appendLE16(out, value & 0xFFFF); appendLE16(out, value >> 16);
}
static void appendBE16(Bytes &out, unsigned value) {
	out.push_back((BYTE)(value >> 8)); out.push_back((BYTE)value);
}
static void appendBE32(Bytes &out, DWORD value) {
	appendBE16(out, value >> 16); appendBE16(out, value & 0xFFFF);
}

static bool writeTemporaryFile(const Bytes &data, std::string &path) {
#ifdef WIN32
	// Avoid GetTempFileName(uUnique = 0): it scans the temp directory and gets
	// very slow when stale files accumulate. Use pid + counter and create exclusively.
	char directory[MAX_PATH];
	char file[MAX_PATH];
	static volatile LONG counter = 0;
	const DWORD length = GetTempPathA(sizeof(directory), directory);
	if (!length || length >= sizeof(directory)) return false;
	bool created = false;
	for (int attempt = 0; attempt < 100 && !created; ++attempt) {
		snprintf(file, sizeof(file), "%ssyn%lu_%lu_%ld.tmp", directory, GetCurrentProcessId(),
			GetTickCount(), InterlockedIncrement(&counter));
		const HANDLE handle = CreateFileA(file, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
		if (handle != INVALID_HANDLE_VALUE) {
			CloseHandle(handle);
			created = true;
		} else if (GetLastError() != ERROR_FILE_EXISTS) {
			return false;
		}
	}
	if (!created) return false;
	path = file;
#else
	char file[] = "/tmp/freeimage-synthetic-XXXXXX";
	const int descriptor = mkstemp(file);
	if (descriptor < 0) return false;
	close(descriptor);
	path = file;
#endif
	FILE *output = fopen(path.c_str(), "wb");
	if (!output) return false;
	const bool written = data.empty() || fwrite(&data[0], 1, data.size(), output) == data.size();
	const bool closed = fclose(output) == 0;
	if (!written || !closed) {
		remove(path.c_str());
		return false;
	}
	return true;
}

// Bitmap assertion for a synthetic load. Must not unload the bitmap; the
// caller unloads it after the check on every path.
typedef bool (*SyntheticBitmapCheck)(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint);

// Run the generated bytes through the same pipeline as a fixture case:
// autodetection + explicit-decoder FreeImage_Load from a temporary file, then
// autodetection + explicit-decoder FreeImage_LoadFromMemory. The message
// transcript is reset immediately before each load, so a check that inspects
// g_cveJ2KMessages sees only the load it follows.
static bool runSyntheticLoads(const CVECase &test, const Bytes &data, int flags, SyntheticBitmapCheck check) {
	if (data.empty()) {
		printf("[FAIL] %s: generator produced no data\n", test.id);
		return false;
	}
	saveFuzzSeed(test.format, &data[0], data.size());
	bool passed = true;
	std::string path;
	if (!writeTemporaryFile(data, path)) {
		printf("[FAIL] %s: cannot write temporary input\n", test.id);
		return false;
	}
	const FREE_IMAGE_FORMAT detected = FreeImage_GetFileType(path.c_str());
	if (detected != test.format) {
		printf("[FAIL] %s: file autodetection returned %d, expected %d\n", test.id, detected, test.format);
		passed = false;
	}
	resetJ2KMessageCapture();
	FIBITMAP *fileBitmap = FreeImage_Load(test.format, path.c_str(), flags);
	passed = check(test, fileBitmap, "file") && passed;
	FreeImage_Unload(fileBitmap);
	remove(path.c_str());

	FIMEMORY *memory = FreeImage_OpenMemory(const_cast<BYTE *>(&data[0]), (DWORD)data.size());
	if (!memory) {
		printf("[FAIL] %s: cannot open memory stream\n", test.id);
		return false;
	}
	const FREE_IMAGE_FORMAT memoryFormat = FreeImage_GetFileTypeFromMemory(memory);
	if (memoryFormat != test.format || !FreeImage_SeekMemory(memory, 0, SEEK_SET)) {
		printf("[FAIL] %s: memory autodetection returned %d, expected %d\n", test.id, memoryFormat, test.format);
		passed = false;
	}
	resetJ2KMessageCapture();
	FIBITMAP *memoryBitmap = FreeImage_LoadFromMemory(test.format, memory, flags);
	passed = check(test, memoryBitmap, "memory") && passed;
	FreeImage_Unload(memoryBitmap);
	FreeImage_CloseMemory(memory);
	return passed;
}

static Bytes encodeWithFreeImage(FIBITMAP *source, FREE_IMAGE_FORMAT format, int flags) {
	Bytes encoded;
	FIMEMORY *memory = FreeImage_OpenMemory();
	if (memory && source && FreeImage_SaveToMemory(format, source, memory, flags)) {
		BYTE *bytes = NULL;
		DWORD length = 0;
		if (FreeImage_AcquireMemory(memory, &bytes, &length) && bytes && length) {
			encoded.assign(bytes, bytes + length);
		}
	}
	if (memory) FreeImage_CloseMemory(memory);
	return encoded;
}

static Bytes encodeTestJPEG(unsigned width, unsigned height) {
	FIBITMAP *source = FreeImage_Allocate(width, height, 24);
	if (!source) return Bytes();
	for (unsigned y = 0; y < height; ++y) {
		BYTE *bits = FreeImage_GetScanLine(source, y);
		for (unsigned x = 0; x < width; ++x, bits += 3) {
			bits[FI_RGBA_RED] = (BYTE)(x * 13);
			bits[FI_RGBA_GREEN] = (BYTE)(y * 29);
			bits[FI_RGBA_BLUE] = 0x80;
		}
	}
	Bytes encoded = encodeWithFreeImage(source, FIF_JPEG, JPEG_DEFAULT);
	FreeImage_Unload(source);
	return encoded;
}

// --------------------------------------------------------------------------
// TIFF Photoshop-resource thumbnail (CVE-2020-24293 retained path)
// --------------------------------------------------------------------------

static void appendTIFFEntry(Bytes &out, WORD tag, WORD type, DWORD count, DWORD value) {
	appendLE16(out, tag);
	appendLE16(out, type);
	appendLE32(out, count);
	if (type == 3 && count == 1) {
		appendLE16(out, value);
		appendLE16(out, 0);
	} else {
		appendLE32(out, value);
	}
}

// Minimal valid little-endian TIFF: 2x2, 8-bit min-is-black, uncompressed,
// one strip, plus TIFFTAG_PHOTOSHOP (34377, BYTE[n]) carrying `photoshop`.
static Bytes buildPhotoshopTIFF(const Bytes &photoshop) {
	const WORD entries = 10;
	const DWORD ifdOffset = 8;
	const DWORD pixelOffset = ifdOffset + 2 + entries * 12 + 4;
	const DWORD photoshopOffset = pixelOffset + 4;
	Bytes tiff;
	appendBytes(tiff, "II", 2);
	appendLE16(tiff, 42);
	appendLE32(tiff, ifdOffset);
	appendLE16(tiff, entries);
	appendTIFFEntry(tiff, 256, 3, 1, 2);             // ImageWidth
	appendTIFFEntry(tiff, 257, 3, 1, 2);             // ImageLength
	appendTIFFEntry(tiff, 258, 3, 1, 8);             // BitsPerSample
	appendTIFFEntry(tiff, 259, 3, 1, 1);             // Compression = none
	appendTIFFEntry(tiff, 262, 3, 1, 1);             // Photometric = min-is-black
	appendTIFFEntry(tiff, 273, 4, 1, pixelOffset);   // StripOffsets
	appendTIFFEntry(tiff, 277, 3, 1, 1);             // SamplesPerPixel
	appendTIFFEntry(tiff, 278, 3, 1, 2);             // RowsPerStrip
	appendTIFFEntry(tiff, 279, 4, 1, 4);             // StripByteCounts
	appendTIFFEntry(tiff, 34377, 1, (DWORD)photoshop.size(), photoshopOffset); // Photoshop
	appendLE32(tiff, 0);
	const BYTE pixels[4] = {0x10, 0x20, 0x30, 0x40};
	appendBytes(tiff, pixels, sizeof(pixels));
	appendBytes(tiff, &photoshop[0], photoshop.size());
	return tiff;
}

// One Photoshop image-resource block: '8BIM', ID, empty padded Pascal name,
// declared size, data, even padding.
static void appendPhotoshopResource(Bytes &out, WORD id, const Bytes &data, DWORD declaredSize) {
	appendBytes(out, "8BIM", 4);
	appendBE16(out, id);
	out.push_back(0);
	out.push_back(0);
	appendBE32(out, declaredSize);
	if (!data.empty()) appendBytes(out, &data[0], data.size());
	if (data.size() & 1) out.push_back(0);
}

// 28-byte thumbnail resource header (Adobe "Thumbnail resource header").
static Bytes thumbnailHeader(DWORD format, DWORD width, DWORD height, DWORD widthBytes,
	DWORD totalSize, DWORD compressedSize, WORD bpp, WORD planes) {
	Bytes header;
	appendBE32(header, format);
	appendBE32(header, width);
	appendBE32(header, height);
	appendBE32(header, widthBytes);
	appendBE32(header, totalSize);
	appendBE32(header, compressedSize);
	appendBE16(header, bpp);
	appendBE16(header, planes);
	return header;
}

// Raw 3x2 24-bit control pixels, top row first, RGB order, 12-byte padded rows.
static const BYTE kRawThumbRGB[2][3][3] = {
	{{10, 20, 30}, {40, 50, 60}, {70, 80, 90}},
	{{100, 110, 120}, {130, 140, 150}, {160, 170, 180}}
};

static Bytes rawThumbnailResourceData(DWORD format) {
	Bytes data = thumbnailHeader(format, 3, 2, 12, 24, 24, 24, 1);
	for (int row = 0; row < 2; ++row) {
		for (int x = 0; x < 3; ++x) appendBytes(data, kRawThumbRGB[row][x], 3);
		for (int pad = 0; pad < 3; ++pad) data.push_back(0);
	}
	return data;
}

static Bytes buildPhotoshopThumbnailVariant(int variant) {
	Bytes photoshop;
	Bytes data;
	switch (variant) {
		case PSDT_RAW_OK:
			data = rawThumbnailResourceData(0);
			appendPhotoshopResource(photoshop, 1036, data, (DWORD)data.size());
			break;
		case PSDT_JPEG_OK: {
			const Bytes jpeg = encodeTestJPEG(8, 8);
			if (jpeg.empty()) return Bytes();
			data = thumbnailHeader(1, 8, 8, 24, 192, (DWORD)jpeg.size(), 24, 1);
			appendBytes(data, &jpeg[0], jpeg.size());
			appendPhotoshopResource(photoshop, 1036, data, (DWORD)data.size());
			break;
		}
		case PSDT_ROWBYTES:
			// CVE-2020-24293 shape: each 4096-pixel row needs 12288 bytes but
			// the declared row buffer is 4 bytes.
			data = thumbnailHeader(0, 4096, 2, 4, 8, 8, 24, 1);
			data.insert(data.end(), 8, 0x41);
			appendPhotoshopResource(photoshop, 1036, data, (DWORD)data.size());
			break;
		case PSDT_BPP:
			// 200 bpp: FreeImage_Allocate falls back to 8 bpp, while a naive
			// copy writes width*bpp/8 bytes per row.
			data = thumbnailHeader(0, 64, 2, 1600, 3200, 3200, 200, 1);
			data.insert(data.end(), 3200, 0x41);
			appendPhotoshopResource(photoshop, 1036, data, (DWORD)data.size());
			break;
		case PSDT_HEIGHT_NEG:
			// height = -2: allocation uses abs(), a naive row loop runs ~2^32 times.
			data = thumbnailHeader(0, 2, 0xFFFFFFFEu, 8, 16, 16, 24, 1);
			data.insert(data.end(), 16, 0x41);
			appendPhotoshopResource(photoshop, 1036, data, (DWORD)data.size());
			break;
		case PSDT_WIDTH_ZERO:
			data = thumbnailHeader(0, 0, 2, 4, 8, 8, 24, 1);
			data.insert(data.end(), 8, 0x41);
			appendPhotoshopResource(photoshop, 1036, data, (DWORD)data.size());
			break;
		case PSDT_TRUNCATED:
			// Valid 3x2 header, but only 6 of the 24 pixel bytes are present.
			data = thumbnailHeader(0, 3, 2, 12, 24, 24, 24, 1);
			data.insert(data.end(), 6, 0x41);
			appendPhotoshopResource(photoshop, 1036, data, (DWORD)data.size());
			break;
		case PSDT_SHORT_RESOURCE:
			// 20-byte resource: shorter than the 28-byte thumbnail header.
			data = rawThumbnailResourceData(0);
			data.resize(20);
			appendPhotoshopResource(photoshop, 1036, data, (DWORD)data.size());
			break;
		case PSDT_OVERSIZE_RESOURCE:
			// A valid raw thumbnail whose declared resource size exceeds the block.
			data = rawThumbnailResourceData(0);
			appendPhotoshopResource(photoshop, 1036, data, 0x7FFFFFF0u);
			break;
		case PSDT_FORMAT_UNKNOWN:
			// Only 0 (kRawRGB) and 1 (kJpegRGB) are defined.
			data = rawThumbnailResourceData(7);
			appendPhotoshopResource(photoshop, 1036, data, (DWORD)data.size());
			break;
		case PSDT_JPEG_GARBAGE:
			data = thumbnailHeader(1, 8, 8, 24, 192, 16, 24, 1);
			appendBytes(data, "not a JPEG file!", 16);
			appendPhotoshopResource(photoshop, 1036, data, (DWORD)data.size());
			break;
		case PSDT_DISPLAYINFO_THROW: {
			// DisplayInfo (1007) with opacity 101 makes psdDisplayInfo::Read
			// throw before the (valid) thumbnail resource is reached.
			Bytes display;
			for (int field = 0; field < 5; ++field) appendBE16(display, 0);
			appendBE16(display, 101);
			display.push_back(0);
			display.push_back(0);
			appendPhotoshopResource(photoshop, 1007, display, (DWORD)display.size());
			data = rawThumbnailResourceData(0);
			appendPhotoshopResource(photoshop, 1036, data, (DWORD)data.size());
			break;
		}
		case PSDT_ODD_RAW_OK: {
			// 1-byte unknown resource (declared 1, padded to 2), then a 3x1
			// raw thumbnail with unpadded 9-byte rows: payload 28 + 9 = 37.
			Bytes odd(1, 0x5A);
			appendPhotoshopResource(photoshop, 4000, odd, 1);
			data = thumbnailHeader(0, 3, 1, 9, 9, 9, 24, 1);
			for (int x = 0; x < 3; ++x) appendBytes(data, kRawThumbRGB[0][x], 3);
			appendPhotoshopResource(photoshop, 1036, data, (DWORD)data.size());
			break;
		}
		case PSDT_ODD_PAD_COMPLETES_ROW:
			// 3x2 raw thumbnail needs 24 data bytes; only 23 are declared
			// (payload 51, odd). The zero pad byte makes the stream hold 24.
			data = rawThumbnailResourceData(0);
			data.resize(28 + 23);
			appendPhotoshopResource(photoshop, 1036, data, (DWORD)data.size());
			break;
		default:
			return Bytes();
	}
	return buildPhotoshopTIFF(photoshop);
}

static bool checkTIFFPhotoshopThumbnail(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (!bitmap || !FreeImage_HasPixels(bitmap) || FreeImage_GetWidth(bitmap) != 2
		|| FreeImage_GetHeight(bitmap) != 2 || FreeImage_GetBPP(bitmap) != 8) {
		printf("[FAIL] %s: %s did not decode the 2x2 8-bit main image\n", test.id, entryPoint);
		return false;
	}
	FIBITMAP *thumbnail = FreeImage_GetThumbnail(bitmap);
	if (test.variant == PSDT_RAW_OK) {
		if (!thumbnail || FreeImage_GetWidth(thumbnail) != 3 || FreeImage_GetHeight(thumbnail) != 2
			|| FreeImage_GetBPP(thumbnail) != 24) {
			printf("[FAIL] %s: %s did not attach the 3x2 24-bit raw thumbnail\n", test.id, entryPoint);
			return false;
		}
		// The first stored row is the top row (FreeImage y = height - 1).
		for (int row = 0; row < 2; ++row) {
			for (int x = 0; x < 3; ++x) {
				RGBQUAD color;
				if (!FreeImage_GetPixelColor(thumbnail, x, 1 - row, &color)
					|| color.rgbRed != kRawThumbRGB[row][x][0] || color.rgbGreen != kRawThumbRGB[row][x][1]
					|| color.rgbBlue != kRawThumbRGB[row][x][2]) {
					printf("[FAIL] %s: %s raw thumbnail pixel %d,%d differs\n", test.id, entryPoint, x, 1 - row);
					return false;
				}
			}
		}
		printf("%s: %s decoded main image and exact 3x2 raw thumbnail\n", test.id, entryPoint);
		return true;
	}
	if (test.variant == PSDT_ODD_RAW_OK) {
		if (!thumbnail || FreeImage_GetWidth(thumbnail) != 3 || FreeImage_GetHeight(thumbnail) != 1
			|| FreeImage_GetBPP(thumbnail) != 24) {
			printf("[FAIL] %s: %s did not attach the 3x1 odd-length raw thumbnail\n", test.id, entryPoint);
			return false;
		}
		for (int x = 0; x < 3; ++x) {
			RGBQUAD color;
			if (!FreeImage_GetPixelColor(thumbnail, x, 0, &color)
				|| color.rgbRed != kRawThumbRGB[0][x][0] || color.rgbGreen != kRawThumbRGB[0][x][1]
				|| color.rgbBlue != kRawThumbRGB[0][x][2]) {
				printf("[FAIL] %s: %s odd-length raw thumbnail pixel %d differs\n", test.id, entryPoint, x);
				return false;
			}
		}
		printf("%s: %s decoded main image and exact 3x1 odd-length raw thumbnail\n", test.id, entryPoint);
		return true;
	}
	if (test.variant == PSDT_JPEG_OK) {
		if (!thumbnail || FreeImage_GetWidth(thumbnail) != 8 || FreeImage_GetHeight(thumbnail) != 8
			|| FreeImage_GetBPP(thumbnail) != 24 || !FreeImage_HasPixels(thumbnail)) {
			printf("[FAIL] %s: %s did not attach the 8x8 JPEG thumbnail\n", test.id, entryPoint);
			return false;
		}
		printf("%s: %s decoded main image and 8x8 JPEG thumbnail\n", test.id, entryPoint);
		return true;
	}
	if (thumbnail) {
		printf("[FAIL] %s: %s attached a %ux%u thumbnail from a malformed resource\n", test.id, entryPoint,
			FreeImage_GetWidth(thumbnail), FreeImage_GetHeight(thumbnail));
		return false;
	}
	printf("%s: %s decoded main image and attached no thumbnail\n", test.id, entryPoint);
	return true;
}

static bool runTIFFPhotoshopThumbnailCase(const CVECase &test) {
	return runSyntheticLoads(test, buildPhotoshopThumbnailVariant(test.variant), test.flags, checkTIFFPhotoshopThumbnail);
}

// --------------------------------------------------------------------------
// Shared EXIF directory parser
// --------------------------------------------------------------------------

struct ExifEntry {
	WORD tag;
	WORD type;
	DWORD count;
	DWORD value;	// inline value (little-endian, left-justified) or offset
};

// Write a little-endian IFD at `offset`, growing `tiff` as needed.
static void putExifIFD(Bytes &tiff, size_t offset, const ExifEntry *entries, WORD count, DWORD next) {
	Bytes ifd;
	appendLE16(ifd, count);
	for (WORD index = 0; index < count; ++index) {
		appendLE16(ifd, entries[index].tag);
		appendLE16(ifd, entries[index].type);
		appendLE32(ifd, entries[index].count);
		appendLE32(ifd, entries[index].value);
	}
	appendLE32(ifd, next);
	if (tiff.size() < offset + ifd.size()) tiff.resize(offset + ifd.size(), 0);
	memcpy(&tiff[offset], &ifd[0], ifd.size());
}

static void putBytesAt(Bytes &tiff, size_t offset, const void *data, size_t size) {
	if (tiff.size() < offset + size) tiff.resize(offset + size, 0);
	memcpy(&tiff[offset], data, size);
}

static Bytes exifTIFFHeader(DWORD ifd0Offset) {
	Bytes tiff;
	appendBytes(tiff, "II*\0", 4);
	appendLE32(tiff, ifd0Offset);
	return tiff;
}

// Insert an APPn segment (`marker` 0xE0-0xEF) carrying `payload` after SOI (and
// after APP0 if the encoder wrote one) of a freshly encoded 16x8 JPEG.
static Bytes buildJPEGWithAPPn(BYTE marker, const Bytes &payload) {
	Bytes jpeg = encodeTestJPEG(16, 8);
	if (jpeg.size() < 4 || jpeg[0] != 0xFF || jpeg[1] != 0xD8 || payload.size() > 65533) return Bytes();
	size_t insertAt = 2;
	if (jpeg[2] == 0xFF && jpeg[3] == 0xE0 && jpeg.size() >= 6) {
		insertAt = 4 + (((size_t)jpeg[4] << 8) | jpeg[5]);
		if (insertAt > jpeg.size()) return Bytes();
	}
	Bytes segment;
	segment.push_back(0xFF);
	segment.push_back(marker);
	appendBE16(segment, (unsigned)payload.size() + 2);
	if (!payload.empty()) appendBytes(segment, &payload[0], payload.size());
	jpeg.insert(jpeg.begin() + insertAt, segment.begin(), segment.end());
	return jpeg;
}

static Bytes buildJPEGWithAPP1(const Bytes &payload) {
	return buildJPEGWithAPPn(0xE1, payload);
}

static Bytes buildExifJPEG(const Bytes &tiff) {
	Bytes payload;
	appendBytes(payload, "Exif\0\0", 6);
	appendBytes(payload, &tiff[0], tiff.size());
	return buildJPEGWithAPP1(payload);
}

static Bytes buildExifVariant(int variant) {
	Bytes tiff;
	switch (variant) {
		case EXIF_CONTROL: {
			// IFD0 @8 {Make, ExifOffset} -> IFD1 @56; Exif IFD @38 {ISO=200};
			// IFD1 {JPEGInterchangeFormat, Length}; Make @86; thumbnail @94.
			const Bytes thumbnail = encodeTestJPEG(8, 4);
			if (thumbnail.empty()) return Bytes();
			tiff = exifTIFFHeader(8);
			const ExifEntry ifd0[] = {{0x010F, 2, 8, 86}, {0x8769, 4, 1, 38}};
			putExifIFD(tiff, 8, ifd0, 2, 56);
			const ExifEntry exif[] = {{0x8827, 3, 1, 200}};
			putExifIFD(tiff, 38, exif, 1, 0);
			const ExifEntry ifd1[] = {{0x0201, 4, 1, 94}, {0x0202, 4, 1, (DWORD)thumbnail.size()}};
			putExifIFD(tiff, 56, ifd1, 2, 0);
			putBytesAt(tiff, 86, "FreeImg\0", 8);
			putBytesAt(tiff, 94, &thumbnail[0], thumbnail.size());
			break;
		}
		case EXIF_IFD0_AT_END:
			// 0th-IFD offset == profile length: the 2-byte count is outside.
			tiff = exifTIFFHeader(8);
			break;
		case EXIF_IFD0_STRADDLE:
			// 0th-IFD offset == profile length - 1: the count straddles the end.
			tiff = exifTIFFHeader(7);
			break;
		case EXIF_SUBIFD_COUNT_AT_END: {
			// Exif IFD offset == profile length - 1.
			tiff = exifTIFFHeader(8);
			const ExifEntry ifd0[] = {{0x010F, 2, 8, 38}, {0x8769, 4, 1, 46}};
			putExifIFD(tiff, 8, ifd0, 2, 0);
			putBytesAt(tiff, 38, "FreeImg\0", 8);
			tiff.push_back(0x01);
			break;
		}
		case EXIF_SUBIFD_ENTRY_STRADDLE: {
			// Exif IFD @46 with one LONG entry; the profile ends 2 bytes into
			// the entry's value field (offset + 12*n fits, offset + 2 + 12*n
			// does not).
			tiff = exifTIFFHeader(8);
			const ExifEntry ifd0[] = {{0x010F, 2, 8, 38}, {0x8769, 4, 1, 46}};
			putExifIFD(tiff, 8, ifd0, 2, 0);
			putBytesAt(tiff, 38, "FreeImg\0", 8);
			const ExifEntry exif[] = {{0xA002, 4, 1, 0x11223344}};
			putExifIFD(tiff, 46, exif, 1, 0);
			tiff.resize(46 + 12);
			break;
		}
		case EXIF_MAKERNOTE_OUTSIDE: {
			// Nikon type-3 maker note (sub-IFD at +18) stored in the last 8
			// bytes of the profile, so the sub-IFD lies 10 bytes past the end.
			tiff = exifTIFFHeader(8);
			const ExifEntry ifd0[] = {{0x010F, 2, 6, 38}, {0x927C, 7, 8, 44}};
			putExifIFD(tiff, 8, ifd0, 2, 0);
			putBytesAt(tiff, 38, "Nikon\0", 6);
			putBytesAt(tiff, 44, "Nikon\0\x02\0", 8);
			break;
		}
		case EXIF_MAKERNOTE_SHORT_SIGNATURE: {
			// 5-byte maker note "KYOCE" at the end of the profile: the 22-byte
			// Kyocera signature comparison must not read past it.
			tiff = exifTIFFHeader(8);
			const ExifEntry ifd0[] = {{0x010F, 2, 8, 38}, {0x927C, 7, 5, 46}};
			putExifIFD(tiff, 8, ifd0, 2, 0);
			putBytesAt(tiff, 38, "FreeImg\0", 8);
			putBytesAt(tiff, 46, "KYOCE", 5);
			break;
		}
		case EXIF_CANON_SUBTAG_WIDTH: {
			// Canon maker note IFD @44: tag 0x0001 typed BYTE[4] (4-byte value,
			// not WORDs) and a well-formed tag 0x0004 SHORT[3] @74.
			tiff = exifTIFFHeader(8);
			const ExifEntry ifd0[] = {{0x010F, 2, 6, 38}, {0x927C, 7, 36, 44}};
			putExifIFD(tiff, 8, ifd0, 2, 0);
			putBytesAt(tiff, 38, "Canon\0", 6);
			const ExifEntry canon[] = {{0x0001, 1, 4, 0x44434241}, {0x0004, 3, 3, 74}};
			putExifIFD(tiff, 44, canon, 2, 0);
			const BYTE shorts[6] = {7, 0, 8, 0, 9, 0};
			putBytesAt(tiff, 74, shorts, sizeof(shorts));
			break;
		}
		case EXIF_IFD1_COUNT_AT_END: {
			// 1st-IFD (thumbnail) offset == profile length - 1.
			tiff = exifTIFFHeader(8);
			const ExifEntry ifd0[] = {{0x010F, 2, 8, 26}};
			putExifIFD(tiff, 8, ifd0, 1, 34);
			putBytesAt(tiff, 26, "FreeImg\0", 8);
			tiff.push_back(0x01);
			break;
		}
		case EXIF_APP1_SHORT_HEADER: {
			// "Exif\0\0" + 4 of the 8 TIFF-header bytes.
			Bytes payload;
			appendBytes(payload, "Exif\0\0II*\0", 10);
			return buildJPEGWithAPP1(payload);
		}
		case EXIF_APP1_TINY: {
			Bytes payload;
			appendBytes(payload, "Ex", 2);
			return buildJPEGWithAPP1(payload);
		}
		default:
			return Bytes();
	}
	return buildExifJPEG(tiff);
}

static FITAG *findTag(FREE_IMAGE_MDMODEL model, FIBITMAP *bitmap, const char *key) {
	FITAG *tag = NULL;
	return FreeImage_GetMetadata(model, bitmap, key, &tag) ? tag : NULL;
}

static bool hasMakerNoteTagID(FIBITMAP *bitmap, WORD id) {
	FITAG *tag = NULL;
	FIMETADATA *handle = FreeImage_FindFirstMetadata(FIMD_EXIF_MAKERNOTE, bitmap, &tag);
	bool found = false;
	if (handle) {
		do {
			if (FreeImage_GetTagID(tag) == id) found = true;
		} while (!found && FreeImage_FindNextMetadata(handle, &tag));
		FreeImage_FindCloseMetadata(handle);
	}
	return found;
}

static bool hasMake(FIBITMAP *bitmap, const char *expected) {
	FITAG *make = findTag(FIMD_EXIF_MAIN, bitmap, "Make");
	return make && FreeImage_GetTagValue(make) && FreeImage_GetTagLength(make) >= strlen(expected)
		&& strncmp((const char *)FreeImage_GetTagValue(make), expected, strlen(expected)) == 0;
}

static bool checkExifDirectory(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (!bitmap || !FreeImage_HasPixels(bitmap) || FreeImage_GetWidth(bitmap) != 16
		|| FreeImage_GetHeight(bitmap) != 8 || FreeImage_GetBPP(bitmap) != 24) {
		printf("[FAIL] %s: %s did not decode the 16x8 24-bit main image\n", test.id, entryPoint);
		return false;
	}
	const char *failure = NULL;
	switch (test.variant) {
		case EXIF_CONTROL: {
			FITAG *iso = findTag(FIMD_EXIF_EXIF, bitmap, "ISOSpeedRatings");
			FIBITMAP *thumbnail = FreeImage_GetThumbnail(bitmap);
			if (!hasMake(bitmap, "FreeImg")) failure = "Make tag missing or wrong";
			else if (!iso || FreeImage_GetTagType(iso) != FIDT_SHORT || FreeImage_GetTagCount(iso) != 1
				|| *(const WORD *)FreeImage_GetTagValue(iso) != 200) failure = "Exif-IFD ISOSpeedRatings missing or wrong";
			else if (!thumbnail || FreeImage_GetWidth(thumbnail) != 8 || FreeImage_GetHeight(thumbnail) != 4)
				failure = "8x4 IFD1 thumbnail missing";
			break;
		}
		case EXIF_IFD0_AT_END:
		case EXIF_IFD0_STRADDLE:
		case EXIF_APP1_SHORT_HEADER:
		case EXIF_APP1_TINY:
			if (FreeImage_GetMetadataCount(FIMD_EXIF_MAIN, bitmap) != 0) failure = "0th-IFD tags stored from out-of-profile data";
			break;
		case EXIF_SUBIFD_COUNT_AT_END:
			if (!hasMake(bitmap, "FreeImg")) failure = "0th-IFD Make lost";
			else if (FreeImage_GetMetadataCount(FIMD_EXIF_EXIF, bitmap) != 0) failure = "Exif-IFD tags stored from out-of-profile data";
			break;
		case EXIF_SUBIFD_ENTRY_STRADDLE:
			if (!hasMake(bitmap, "FreeImg")) failure = "0th-IFD Make lost";
			else if (findTag(FIMD_EXIF_EXIF, bitmap, "PixelXDimension")) failure = "straddling Exif-IFD entry was stored";
			break;
		case EXIF_MAKERNOTE_OUTSIDE:
			if (!hasMake(bitmap, "Nikon")) failure = "0th-IFD Make lost";
			else if (FreeImage_GetMetadataCount(FIMD_EXIF_MAKERNOTE, bitmap) != 0) failure = "maker-note tags read from outside the profile";
			break;
		case EXIF_MAKERNOTE_SHORT_SIGNATURE:
			if (!hasMake(bitmap, "FreeImg")) failure = "0th-IFD Make lost";
			else if (FreeImage_GetMetadataCount(FIMD_EXIF_MAKERNOTE, bitmap) != 0) failure = "short maker note matched a longer signature";
			break;
		case EXIF_CANON_SUBTAG_WIDTH:
			if (!hasMake(bitmap, "Canon")) failure = "0th-IFD Make lost";
			else if (hasMakerNoteTagID(bitmap, 0xC101) || hasMakerNoteTagID(bitmap, 0xC102) || hasMakerNoteTagID(bitmap, 0xC103))
				failure = "Canon sub-tags expanded as WORDs from a BYTE[4] value";
			else if (!hasMakerNoteTagID(bitmap, 0x0001)) failure = "BYTE-typed Canon tag 0x0001 not kept as a plain tag";
			else if (!hasMakerNoteTagID(bitmap, 0xC401) || !hasMakerNoteTagID(bitmap, 0xC402))
				failure = "well-formed Canon SHORT[3] sub-tags 0xC401/0xC402 missing";
			break;
		case EXIF_IFD1_COUNT_AT_END:
			if (!hasMake(bitmap, "FreeImg")) failure = "0th-IFD Make lost";
			else if (FreeImage_GetThumbnail(bitmap)) failure = "thumbnail attached from out-of-profile IFD1";
			break;
		default:
			failure = "unknown variant";
			break;
	}
	if (failure) {
		printf("[FAIL] %s: %s %s\n", test.id, entryPoint, failure);
		return false;
	}
	printf("%s: %s decoded 16x8 main image with the expected EXIF metadata\n", test.id, entryPoint);
	return true;
}

static bool runExifDirectoryCase(const CVECase &test) {
	return runSyntheticLoads(test, buildExifVariant(test.variant), test.flags, checkExifDirectory);
}

// --------------------------------------------------------------------------
// HDR dimension parser
// --------------------------------------------------------------------------

// Exact RGBE pixel: exponent 136 gives a scale of 2^0, so each mantissa byte
// decodes to exactly that float value.
static void appendRGBE(Bytes &out, BYTE r, BYTE g, BYTE b) {
	out.push_back(r); out.push_back(g); out.push_back(b); out.push_back(136);
}

static BYTE hdrRed(unsigned x, unsigned y) { return (BYTE)(10 * y + x); }
static BYTE hdrGreen(unsigned x, unsigned y) { return (BYTE)(100 + x); }
static BYTE hdrBlue(unsigned x, unsigned y) { return (BYTE)(200 + y); }

// Header + size line + `pixels` flat (non-RLE) RGBE pixels in file order.
// `comment` is the header's comment line without its '\n'.
static Bytes buildHDR(const char *sizeLine, unsigned pixels, unsigned width,
					  const std::string &comment = "# FreeImage synthetic") {
	Bytes hdr;
	const std::string header = "#?RADIANCE\n" + comment + "\nFORMAT=32-bit_rle_rgbe\n\n";
	appendBytes(hdr, header.data(), header.size());
	appendBytes(hdr, sizeLine, strlen(sizeLine));
	for (unsigned index = 0; index < pixels; ++index) {
		const unsigned x = width ? index % width : 0;
		const unsigned y = width ? index / width : 0;
		appendRGBE(hdr, hdrRed(x, y), hdrGreen(x, y), hdrBlue(x, y));
	}
	return hdr;
}

// 17x9 RGBF image written by this fork's own HDR encoder (width >= 8 -> RLE
// scanlines). Channel values are integers with max in [128, 256) and the
// others < 256, so RGBE quantisation is exact.
static float hdrRoundTripValue(unsigned x, unsigned y, int channel) {
	switch (channel) {
		case 0: return (float)(128 + (x + 3 * y) % 100);
		case 1: return (float)(x * 5);
		default: return (float)(y * 7);
	}
}

static Bytes buildHDRRoundTrip() {
	FIBITMAP *source = FreeImage_AllocateT(FIT_RGBF, 17, 9);
	if (!source) return Bytes();
	for (unsigned y = 0; y < 9; ++y) {
		FIRGBF *line = (FIRGBF *)FreeImage_GetScanLine(source, y);
		for (unsigned x = 0; x < 17; ++x) {
			line[x].red = hdrRoundTripValue(x, y, 0);
			line[x].green = hdrRoundTripValue(x, y, 1);
			line[x].blue = hdrRoundTripValue(x, y, 2);
		}
	}
	Bytes encoded = encodeWithFreeImage(source, FIF_HDR, 0);
	FreeImage_Unload(source);
	return encoded;
}

static Bytes buildHDRVariant(int variant) {
	switch (variant) {
		case HDR_FLAT_OK:          return buildHDR("-Y 3 +X 5\n", 15, 5);
		case HDR_RLE_ROUNDTRIP_OK: return buildHDRRoundTrip();
		case HDR_PLUS_X_OK:        return buildHDR("+X 3 +Y 5\n", 15, 5);
		case HDR_WHITESPACE_OK:    return buildHDR("  -Y   3 \t+X  5  \n", 15, 5);
		case HDR_ONE_BY_ONE_OK:    return buildHDR("-Y 1 +X 1\n", 1, 1);
		case HDR_ZERO_HEIGHT:      return buildHDR("-Y 0 +X 5\n", 15, 5);
		case HDR_ZERO_WIDTH:       return buildHDR("-Y 3 +X 0\n", 15, 5);
		case HDR_NEGATIVE:         return buildHDR("-Y -3 +X 5\n", 15, 5);
		case HDR_ABOVE_INT_MAX:    return buildHDR("-Y 2147483648 +X 1\n", 4, 1);
		case HDR_ERANGE:           return buildHDR("-Y 99999999999999999999 +X 1\n", 4, 1);
		case HDR_MISSING_VALUE:    return buildHDR("-Y 3 +X\n", 15, 5);
		case HDR_MISSING_TAG:      return buildHDR("3 5\n", 15, 5);
		case HDR_NON_NUMERIC:      return buildHDR("-Y abc +X 5\n", 15, 5);
		case HDR_TRUNCATED_PIXELS: return buildHDR("-Y 3 +X 5\n", 10, 5);
		// The reader's buffer is 256 bytes (HDR_MAXLINE). 254 characters plus
		// '\n' leave room for the NUL; 255 plus '\n' fill it, and the line must
		// be rejected.
		case HDR_LINE_LONGEST_OK:   return buildHDR("-Y 3 +X 5\n", 15, 5, "# " + std::string(252, 'x'));
		case HDR_LINE_FILLS_BUFFER: return buildHDR("-Y 3 +X 5\n", 15, 5, "# " + std::string(253, 'x'));
		default:                   return Bytes();
	}
}

static bool checkHDRFlatPixels(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint, unsigned width, unsigned height) {
	for (unsigned y = 0; y < height; ++y) {
		// File scanline y is stored at FreeImage row height - 1 - y.
		const FIRGBF *line = (const FIRGBF *)FreeImage_GetScanLine(bitmap, height - 1 - y);
		for (unsigned x = 0; x < width; ++x) {
			if (line[x].red != hdrRed(x, y) || line[x].green != hdrGreen(x, y) || line[x].blue != hdrBlue(x, y)) {
				printf("[FAIL] %s: %s pixel %u,%u = %g/%g/%g\n", test.id, entryPoint, x, y,
					line[x].red, line[x].green, line[x].blue);
				return false;
			}
		}
	}
	return true;
}

static bool checkHDRDimensions(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (test.expectation == RejectImage) {
		if (bitmap) {
			printf("[FAIL] %s: %s decoded a malformed HDR (%ux%u)\n", test.id, entryPoint,
				FreeImage_GetWidth(bitmap), FreeImage_GetHeight(bitmap));
			return false;
		}
		const char *required = (test.variant == HDR_TRUNCATED_PIXELS || test.variant == HDR_LINE_FILLS_BUFFER)
			? "RGBE read error" : "missing or invalid image size specifier";
		if (!strstr(g_cveJ2KMessages, required)) {
			printf("[FAIL] %s: %s rejected without the \"%s\" diagnostic\n", test.id, entryPoint, required);
			return false;
		}
		printf("%s: %s rejected with \"%s\"\n", test.id, entryPoint, required);
		return true;
	}
	unsigned width = 5, height = 3;
	if (test.variant == HDR_RLE_ROUNDTRIP_OK) { width = 17; height = 9; }
	if (test.variant == HDR_ONE_BY_ONE_OK) { width = 1; height = 1; }
	if (!bitmap || !FreeImage_HasPixels(bitmap) || FreeImage_GetImageType(bitmap) != FIT_RGBF
		|| FreeImage_GetWidth(bitmap) != width || FreeImage_GetHeight(bitmap) != height) {
		printf("[FAIL] %s: %s did not decode a %ux%u RGBF image\n", test.id, entryPoint, width, height);
		return false;
	}
	if (test.variant == HDR_RLE_ROUNDTRIP_OK) {
		for (unsigned y = 0; y < height; ++y) {
			const FIRGBF *line = (const FIRGBF *)FreeImage_GetScanLine(bitmap, y);
			for (unsigned x = 0; x < width; ++x) {
				if (line[x].red != hdrRoundTripValue(x, y, 0) || line[x].green != hdrRoundTripValue(x, y, 1)
					|| line[x].blue != hdrRoundTripValue(x, y, 2)) {
					printf("[FAIL] %s: %s round-trip pixel %u,%u differs\n", test.id, entryPoint, x, y);
					return false;
				}
			}
		}
	} else if (!checkHDRFlatPixels(test, bitmap, entryPoint, width, height)) {
		return false;
	}
	printf("%s: %s decoded %ux%u with exact pixels\n", test.id, entryPoint, width, height);
	return true;
}

static bool checkHDRHeaderOnly(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	unsigned width = 5, height = 3;
	if (test.variant == HDR_RLE_ROUNDTRIP_OK) { width = 17; height = 9; }
	if (test.variant == HDR_ONE_BY_ONE_OK) { width = 1; height = 1; }
	if (!bitmap || FreeImage_HasPixels(bitmap) || FreeImage_GetWidth(bitmap) != width
		|| FreeImage_GetHeight(bitmap) != height) {
		printf("[FAIL] %s: %s header-only load did not report %ux%u without pixels\n", test.id, entryPoint, width, height);
		return false;
	}
	printf("%s: %s header-only load reported %ux%u\n", test.id, entryPoint, width, height);
	return true;
}

static bool runHDRDimensionCase(const CVECase &test) {
	const Bytes data = buildHDRVariant(test.variant);
	bool passed = runSyntheticLoads(test, data, test.flags, checkHDRDimensions);
	if (test.expectation == DecodeRequired) {
		passed = runSyntheticLoads(test, data, FIF_LOAD_NOPIXELS, checkHDRHeaderOnly) && passed;
	}
	return passed;
}

// ==========================================================================
// GIF playback compositor (PluginGIF.cpp Load with GIF_PLAYBACK)
// ==========================================================================
// Playback composites each frame into a 32-bit canvas the size of the logical
// screen, at the position given by the frame's Image Descriptor. These cases
// pin that frames which do not fit the logical screen are clipped to it, and
// that frames without a Graphic Control Extension play back as the GIF
// specification describes. Inputs are
// generated GIFs; the last frame is played back through FreeImage_Load (single
// frame inputs) and FreeImage_LockPage on file- and memory-backed multipage
// bitmaps, and the canvas is compared pixel for pixel. Every page is locked so
// earlier frames are exercised too.

struct GIFFrameSpec {
	unsigned left, top, width, height;
	bool hasGCE;
	int disposal;
	int transparent;	// palette index, or -1 for none
	Bytes pixels;		// palette indices, top-down; may be shorter than width*height
};

struct GIFPlaybackVariant {
	Bytes data;
	unsigned width, height;
	unsigned frames;
	std::vector<int> expected;	// last page, top-down: palette index or -1 (background)
};

static RGBQUAD gifPaletteColor(unsigned index) {
	RGBQUAD color;
	color.rgbRed = (BYTE)(index * 3 + 1);
	color.rgbGreen = (BYTE)(index * 5 + 2);
	color.rgbBlue = (BYTE)(index * 7 + 3);
	color.rgbReserved = 0;
	return color;
}

struct GIFBitWriter {
	Bytes bytes;
	DWORD accumulator;
	int bits;
	GIFBitWriter() : accumulator(0), bits(0) {}
	void put(unsigned code) {
		accumulator |= (DWORD)code << bits;
		bits += 9;
		while (bits >= 8) {
			bytes.push_back((BYTE)accumulator);
			accumulator >>= 8;
			bits -= 8;
		}
	}
	void flush() {
		if (bits > 0) bytes.push_back((BYTE)accumulator);
		accumulator = 0;
		bits = 0;
	}
};

// LZW image data with minimum code size 8 and only literal codes. A clear code
// every 100 literals keeps the decoder's table below 512 entries, so every code
// stays 9 bits wide.
static void appendGIFImageData(Bytes &out, const Bytes &pixels) {
	const unsigned clearCode = 256, endCode = 257;
	GIFBitWriter writer;
	for (size_t index = 0; index < pixels.size(); ++index) {
		if (index % 100 == 0) writer.put(clearCode);
		writer.put(pixels[index]);
	}
	writer.put(endCode);
	writer.flush();
	out.push_back(8);
	for (size_t offset = 0; offset < writer.bytes.size(); offset += 255) {
		const size_t length = writer.bytes.size() - offset < 255 ? writer.bytes.size() - offset : 255;
		out.push_back((BYTE)length);
		appendBytes(out, &writer.bytes[offset], length);
	}
	out.push_back(0);
}

static Bytes buildPlaybackGIF(unsigned width, unsigned height, const std::vector<GIFFrameSpec> &frames) {
	Bytes out;
	appendBytes(out, "GIF89a", 6);
	appendLE16(out, width);
	appendLE16(out, height);
	out.push_back(0xF7);	// 256-entry global colour table
	out.push_back(0);		// background colour index
	out.push_back(0);		// aspect ratio
	for (unsigned index = 0; index < 256; ++index) {
		const RGBQUAD color = gifPaletteColor(index);
		out.push_back(color.rgbRed);
		out.push_back(color.rgbGreen);
		out.push_back(color.rgbBlue);
	}
	for (size_t index = 0; index < frames.size(); ++index) {
		const GIFFrameSpec &frame = frames[index];
		if (frame.hasGCE) {
			const BYTE gce[] = { 0x21, 0xF9, 0x04,
				(BYTE)((frame.disposal << 2) | (frame.transparent >= 0 ? 1 : 0)),
				10, 0, (BYTE)(frame.transparent >= 0 ? frame.transparent : 0), 0 };
			appendBytes(out, gce, sizeof(gce));
		}
		out.push_back(0x2C);
		appendLE16(out, frame.left);
		appendLE16(out, frame.top);
		appendLE16(out, frame.width);
		appendLE16(out, frame.height);
		out.push_back(0);	// no local colour table, not interlaced
		appendGIFImageData(out, frame.pixels);
	}
	out.push_back(0x3B);
	return out;
}

static GIFFrameSpec gifFrame(unsigned left, unsigned top, unsigned width, unsigned height,
							 bool hasGCE, int disposal, int transparent) {
	GIFFrameSpec frame;
	frame.left = left;
	frame.top = top;
	frame.width = width;
	frame.height = height;
	frame.hasGCE = hasGCE;
	frame.disposal = disposal;
	frame.transparent = transparent;
	return frame;
}

static GIFPlaybackVariant buildGIFPlaybackVariant(int variant) {
	GIFPlaybackVariant result;
	std::vector<GIFFrameSpec> frames;
	result.width = 2;
	result.height = 2;
	switch (variant) {
	case GIFP_CONTROL: {
		// In-bounds 2x2 frame at (1,1) on a 4x3 screen; index 9 is transparent.
		result.width = 4;
		result.height = 3;
		GIFFrameSpec frame = gifFrame(1, 1, 2, 2, true, 1, 9);
		const BYTE pixels[] = { 1, 2, 3, 9 };
		frame.pixels.assign(pixels, pixels + sizeof(pixels));
		frames.push_back(frame);
		const int expected[] = { -1, -1, -1, -1,  -1, 1, 2, -1,  -1, 3, -1, -1 };
		result.expected.assign(expected, expected + 12);
		break;
	}
	case GIFP_FRAME_PAST_RIGHT: {
		// 4x3 frame at (1,0) on a 2x2 screen.
		GIFFrameSpec frame = gifFrame(1, 0, 4, 3, true, 1, -1);
		for (BYTE value = 1; value <= 12; ++value) frame.pixels.push_back(value);
		frames.push_back(frame);
		const int expected[] = { -1, 1,  -1, 5 };
		result.expected.assign(expected, expected + 4);
		break;
	}
	case GIFP_FRAME_FAR_RIGHT: {
		// 3000-pixel-wide frame at (1,0) on a 2x2 screen.
		GIFFrameSpec frame = gifFrame(1, 0, 3000, 2, true, 1, -1);
		frame.pixels.assign(6000, 7);
		frames.push_back(frame);
		const int expected[] = { -1, 7,  -1, 7 };
		result.expected.assign(expected, expected + 4);
		break;
	}
	case GIFP_FRAME_OFFSCREEN: {
		// Frame starts at the right edge: nothing of it is on screen.
		GIFFrameSpec frame = gifFrame(2, 0, 2, 2, true, 1, -1);
		frame.pixels.assign(4, 4);
		frames.push_back(frame);
		const int expected[] = { -1, -1,  -1, -1 };
		result.expected.assign(expected, expected + 4);
		break;
	}
	case GIFP_DISPOSE_PAST_RIGHT: {
		// Frame 0 restores a 3000x2 rectangle at (1,0) to the background
		// (disposal 2). Playing page 1 runs that restore without decoding
		// frame 0; its image data is deliberately short.
		GIFFrameSpec first = gifFrame(1, 0, 3000, 2, true, 2, -1);
		first.pixels.assign(4, 8);
		frames.push_back(first);
		GIFFrameSpec second = gifFrame(0, 0, 1, 1, true, 1, -1);
		second.pixels.assign(1, 5);
		frames.push_back(second);
		const int expected[] = { 5, -1,  -1, -1 };
		result.expected.assign(expected, expected + 4);
		break;
	}
	case GIFP_NO_GCE: {
		// Frames without a Graphic Control Extension: disposal is unspecified
		// and there is no transparency, so frame 0 stays under frame 1. The
		// loader used to read the "GIF89a" header as the GCE, which decoded as
		// transparent + restore-to-background and dropped frame 0.
		GIFFrameSpec first = gifFrame(0, 0, 2, 2, false, 0, -1);
		first.pixels.assign(4, 6);
		frames.push_back(first);
		GIFFrameSpec second = gifFrame(0, 0, 1, 1, false, 0, -1);
		second.pixels.assign(1, 5);
		frames.push_back(second);
		const int expected[] = { 5, 6,  6, 6 };
		result.expected.assign(expected, expected + 4);
		break;
	}
	}
	result.frames = (unsigned)frames.size();
	result.data = buildPlaybackGIF(result.width, result.height, frames);
	return result;
}

// A played-back page is a width x height 32-bit canvas. With `expected`, every
// pixel must match: background (palette entry 0, alpha 0) or the palette
// colour with alpha 255.
static bool checkGIFPlaybackCanvas(const char *id, FIBITMAP *bitmap, const char *entryPoint,
								   const GIFPlaybackVariant &variant, const std::vector<int> *expected) {
	if (!bitmap) {
		printf("[FAIL] %s: %s returned no bitmap\n", id, entryPoint);
		return false;
	}
	if (FreeImage_GetBPP(bitmap) != 32 || FreeImage_GetWidth(bitmap) != variant.width
		|| FreeImage_GetHeight(bitmap) != variant.height || !FreeImage_HasPixels(bitmap)) {
		printf("[FAIL] %s: %s returned %ux%u %ubpp, expected %ux%u 32bpp\n", id, entryPoint,
			FreeImage_GetWidth(bitmap), FreeImage_GetHeight(bitmap), FreeImage_GetBPP(bitmap),
			variant.width, variant.height);
		return false;
	}
	if (!expected) return true;
	bool passed = true;
	for (unsigned y = 0; y < variant.height; ++y) {
		const RGBQUAD *row = (const RGBQUAD *)FreeImage_GetScanLine(bitmap, variant.height - 1 - y);
		for (unsigned x = 0; x < variant.width; ++x) {
			const int index = (*expected)[y * variant.width + x];
			RGBQUAD want = gifPaletteColor(index < 0 ? 0 : (unsigned)index);
			want.rgbReserved = index < 0 ? 0 : 255;
			const RGBQUAD &got = row[x];
			if (got.rgbRed != want.rgbRed || got.rgbGreen != want.rgbGreen
				|| got.rgbBlue != want.rgbBlue || got.rgbReserved != want.rgbReserved) {
				printf("[FAIL] %s: %s pixel (%u,%u) is %u,%u,%u,%u, expected %u,%u,%u,%u\n", id, entryPoint, x, y,
					got.rgbRed, got.rgbGreen, got.rgbBlue, got.rgbReserved,
					want.rgbRed, want.rgbGreen, want.rgbBlue, want.rgbReserved);
				passed = false;
			}
		}
	}
	return passed;
}

static bool checkGIFPlaybackSingle(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	const GIFPlaybackVariant variant = buildGIFPlaybackVariant(test.variant);
	return checkGIFPlaybackCanvas(test.id, bitmap, entryPoint, variant, &variant.expected);
}

static bool checkGIFPlaybackPages(const CVECase &test, FIMULTIBITMAP *multi, const char *entryPoint,
								  const GIFPlaybackVariant &variant) {
	if (!multi) {
		printf("[FAIL] %s: %s multipage open failed\n", test.id, entryPoint);
		return false;
	}
	const int count = FreeImage_GetPageCount(multi);
	if (count != (int)variant.frames) {
		printf("[FAIL] %s: %s page count %d, expected %u\n", test.id, entryPoint, count, variant.frames);
		return false;
	}
	bool passed = true;
	for (int page = 0; page < count; ++page) {
		FIBITMAP *bitmap = FreeImage_LockPage(multi, page);
		const bool last = page == count - 1;
		passed = checkGIFPlaybackCanvas(test.id, bitmap, entryPoint, variant, last ? &variant.expected : NULL) && passed;
		if (bitmap) FreeImage_UnlockPage(multi, bitmap, FALSE);
	}
	return passed;
}

static bool runGIFPlaybackCase(const CVECase &test) {
	const GIFPlaybackVariant variant = buildGIFPlaybackVariant(test.variant);
	saveFuzzSeed(FIF_GIF, &variant.data[0], variant.data.size());
	bool passed = true;
	if (variant.frames == 1) {
		passed = runSyntheticLoads(test, variant.data, GIF_PLAYBACK, checkGIFPlaybackSingle);
	}

	std::string path;
	if (!writeTemporaryFile(variant.data, path)) {
		printf("[FAIL] %s: cannot write temporary input\n", test.id);
		return false;
	}
	FIMULTIBITMAP *fileMulti = FreeImage_OpenMultiBitmap(FIF_GIF, path.c_str(), FALSE, TRUE, FALSE, GIF_PLAYBACK);
	passed = checkGIFPlaybackPages(test, fileMulti, "multipage file", variant) && passed;
	if (fileMulti) FreeImage_CloseMultiBitmap(fileMulti, 0);
	remove(path.c_str());

	FIMEMORY *memory = FreeImage_OpenMemory(const_cast<BYTE *>(&variant.data[0]), (DWORD)variant.data.size());
	if (!memory) {
		printf("[FAIL] %s: cannot open memory stream\n", test.id);
		return false;
	}
	FIMULTIBITMAP *memoryMulti = FreeImage_LoadMultiBitmapFromMemory(FIF_GIF, memory, GIF_PLAYBACK);
	passed = checkGIFPlaybackPages(test, memoryMulti, "multipage memory", variant) && passed;
	if (memoryMulti) FreeImage_CloseMultiBitmap(memoryMulti, 0);
	FreeImage_CloseMemory(memory);
	return passed;
}

// ==========================================================================
// WBMP header and pixel reads at end of file (PluginWBMP.cpp Load)
// ==========================================================================
// The extension headers continue while the last octet read has its
// continuation bit set. A header read that fails at end of file rejects the
// file. Truncated pixel data still decodes, with the missing pixels left 0.
// WBMP has no signature, so these load with the format named explicitly
// (the worker's timeout catches a hang).

static Bytes buildWBMPVariant(int variant) {
	// 16x2 image: type 0, no extension headers, width 16, height 2.
	static const BYTE kHeader[] = { 0x00, 0x00, 0x10, 0x02 };
	static const BYTE kPixels[] = { 0xA5, 0x0F, 0x3C, 0xF0 };
	Bytes data;
	switch (variant) {
		case WBMPH_CONTROL:
			appendBytes(data, kHeader, sizeof(kHeader));
			appendBytes(data, kPixels, sizeof(kPixels));
			break;
		case WBMPH_TRUNCATED_PIXELS:
			appendBytes(data, kHeader, sizeof(kHeader));
			appendBytes(data, kPixels, 1);
			break;
		case WBMPH_EXT_BITFIELD_EOF: {
			// FixHeaderField announces extension headers; the type 00 octet
			// says more follow, then the file ends.
			static const BYTE bytes[] = { 0x00, 0x80, 0x80 };
			appendBytes(data, bytes, sizeof(bytes));
			break;
		}
		case WBMPH_EXT_PARAMS_EOF: {
			// Type 11 parameter/value octet (6 + 8 bytes) with continuation
			// set, whose pair runs past the end of the file.
			static const BYTE bytes[] = { 0x00, 0xFD, 0xDA, 0xE8, 0x88, 0x72, 0x04 };
			appendBytes(data, bytes, sizeof(bytes));
			break;
		}
		case WBMPH_FIXHEADER_EOF:
			data.push_back(0x00);
			break;
	}
	return data;
}

static bool checkWBMPBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (test.expectation == RejectImage) {
		if (bitmap) {
			printf("[FAIL] %s: %s decoded a truncated WBMP header\n", test.id, entryPoint);
			return false;
		}
		if (!strstr(g_cveJ2KMessages, "Parsing error")) {
			printf("[FAIL] %s: %s rejected without the \"Parsing error\" diagnostic\n", test.id, entryPoint);
			return false;
		}
		printf("%s: %s rejected with \"Parsing error\"\n", test.id, entryPoint);
		return true;
	}
	if (!bitmap || FreeImage_GetWidth(bitmap) != 16 || FreeImage_GetHeight(bitmap) != 2
		|| FreeImage_GetBPP(bitmap) != 1) {
		printf("[FAIL] %s: %s did not decode a 16x2 1-bit image\n", test.id, entryPoint);
		return false;
	}
	// File rows are top-down; FreeImage row 1 is the top row.
	const bool truncated = test.variant == WBMPH_TRUNCATED_PIXELS;
	const BYTE expected[2][2] = { { 0xA5, (BYTE)(truncated ? 0x00 : 0x0F) },
								  { (BYTE)(truncated ? 0x00 : 0x3C), (BYTE)(truncated ? 0x00 : 0xF0) } };
	for (int row = 0; row < 2; ++row) {
		const BYTE *line = FreeImage_GetScanLine(bitmap, 1 - row);
		if (line[0] != expected[row][0] || line[1] != expected[row][1]) {
			printf("[FAIL] %s: %s row %d is %02x %02x, expected %02x %02x\n", test.id, entryPoint, row,
				line[0], line[1], expected[row][0], expected[row][1]);
			return false;
		}
	}
	printf("%s: %s decoded 16x2 with exact pixels\n", test.id, entryPoint);
	return true;
}

static bool runWBMPHeaderCase(const CVECase &test) {
	const Bytes data = buildWBMPVariant(test.variant);
	saveFuzzSeed(FIF_WBMP, &data[0], data.size());
	bool passed = true;

	std::string path;
	if (!writeTemporaryFile(data, path)) {
		printf("[FAIL] %s: cannot write temporary input\n", test.id);
		return false;
	}
	resetJ2KMessageCapture();
	FIBITMAP *fileBitmap = FreeImage_Load(FIF_WBMP, path.c_str(), 0);
	passed = checkWBMPBitmap(test, fileBitmap, "file") && passed;
	FreeImage_Unload(fileBitmap);
	remove(path.c_str());

	FIMEMORY *memory = FreeImage_OpenMemory(const_cast<BYTE *>(&data[0]), (DWORD)data.size());
	if (!memory) {
		printf("[FAIL] %s: cannot open memory stream\n", test.id);
		return false;
	}
	resetJ2KMessageCapture();
	FIBITMAP *memoryBitmap = FreeImage_LoadFromMemory(FIF_WBMP, memory, 0);
	passed = checkWBMPBitmap(test, memoryBitmap, "memory") && passed;
	FreeImage_Unload(memoryBitmap);
	FreeImage_CloseMemory(memory);
	return passed;
}

// ==========================================================================
// TIFF LogLuv sample layout (PluginTIFF.cpp, LoadAsLogLuv)
// ==========================================================================
// The SGILOG decoder returns 3 floats (XYZ) per pixel, and
// tiff_ConvertLineXYZToRGB writes one FIRGBF per pixel, while the DIB type
// comes from the file's own sample tags. The loader accepts only 3 x 32-bit
// float samples; SamplesPerPixel 1 is rejected.

// Set the value of a SHORT tag in the first IFD of a little-endian TIFF.
static bool patchTIFFShortTag(Bytes &tiff, WORD tag, WORD value) {
	if (tiff.size() < 8 || tiff[0] != 'I' || tiff[1] != 'I') return false;
	const size_t ifd = tiff[4] | (tiff[5] << 8) | (tiff[6] << 16) | ((size_t)tiff[7] << 24);
	if (ifd + 2 > tiff.size()) return false;
	const unsigned count = tiff[ifd] | (tiff[ifd + 1] << 8);
	for (unsigned i = 0; i < count; ++i) {
		const size_t entry = ifd + 2 + 12 * i;
		if (entry + 12 > tiff.size()) return false;
		const WORD entryTag = (WORD)(tiff[entry] | (tiff[entry + 1] << 8));
		const WORD type = (WORD)(tiff[entry + 2] | (tiff[entry + 3] << 8));
		if (entryTag == tag && type == 3) {
			tiff[entry + 8] = (BYTE)value;
			tiff[entry + 9] = (BYTE)(value >> 8);
			return true;
		}
	}
	return false;
}

static Bytes buildTIFFLogLuvVariant(int variant) {
	FIBITMAP *source = FreeImage_AllocateT(FIT_RGBF, 4, 2);
	if (!source) return Bytes();
	for (unsigned y = 0; y < 2; ++y) {
		FIRGBF *pixel = (FIRGBF *)FreeImage_GetScanLine(source, y);
		for (unsigned x = 0; x < 4; ++x, ++pixel) {
			pixel->red = 0.25f * (x + 1);
			pixel->green = 0.5f * (y + 1);
			pixel->blue = 0.125f;
		}
	}
	Bytes tiff = encodeWithFreeImage(source, FIF_TIFF, TIFF_LOGLUV);
	FreeImage_Unload(source);
	if (variant == LOGLUV_ONE_SAMPLE && !patchTIFFShortTag(tiff, 277, 1)) {
		return Bytes(); // SamplesPerPixel
	}
	return tiff;
}

static bool checkTIFFLogLuvBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (test.expectation == RejectImage) {
		if (bitmap) {
			printf("[FAIL] %s: %s decoded a LogLuv TIFF with one sample per pixel (type %d)\n",
				test.id, entryPoint, (int)FreeImage_GetImageType(bitmap));
			return false;
		}
		if (!strstr(g_cveJ2KMessages, "Unsupported LogLuv sample layout")) {
			printf("[FAIL] %s: %s rejected without the \"Unsupported LogLuv sample layout\" diagnostic\n", test.id, entryPoint);
			return false;
		}
		printf("%s: %s rejected with \"Unsupported LogLuv sample layout\"\n", test.id, entryPoint);
		return true;
	}
	if (!bitmap || FreeImage_GetImageType(bitmap) != FIT_RGBF
		|| FreeImage_GetWidth(bitmap) != 4 || FreeImage_GetHeight(bitmap) != 2) {
		printf("[FAIL] %s: %s did not decode a 4x2 RGBF image\n", test.id, entryPoint);
		return false;
	}
	printf("%s: %s decoded 4x2 RGBF\n", test.id, entryPoint);
	return true;
}

static bool runTIFFLogLuvCase(const CVECase &test) {
	return runSyntheticLoads(test, buildTIFFLogLuvVariant(test.variant), 0, checkTIFFLogLuvBitmap);
}

// ==========================================================================
// Metadata model without tags (BitmapAccess.cpp)
// ==========================================================================
// A metadata model can be left without tags: by removing its last tag, or
// by FreeImage_SetMetadata rejecting a tag (count x width != length, as a
// malformed file tag gives). FreeImage_FindFirstMetadata must then find no
// tag, and a rejected tag must not create the model.

static bool runMetadataEmptyModelCase(const CVECase &test) {
	FIBITMAP *dib = FreeImage_Allocate(1, 1, 24);
	FITAG *tag = FreeImage_CreateTag();
	if (!dib || !tag) {
		printf("[FAIL] %s: cannot allocate a bitmap and a tag\n", test.id);
		FreeImage_DeleteTag(tag);
		FreeImage_Unload(dib);
		return false;
	}
	bool passed = true;
	const DWORD value[2] = { 1, 2 };
	FreeImage_SetTagKey(tag, "Probe");
	FreeImage_SetTagType(tag, FIDT_LONG);

	if (test.variant == MDEMPTY_REJECTED_TAG) {
		// Count 2 of LONG needs 8 bytes; give it 4.
		FreeImage_SetTagCount(tag, 2);
		FreeImage_SetTagLength(tag, 4);
		FreeImage_SetTagValue(tag, value);
		resetJ2KMessageCapture();
		if (FreeImage_SetMetadata(FIMD_EXIF_MAIN, dib, "Probe", tag)) {
			printf("[FAIL] %s: SetMetadata accepted a tag whose count does not match its length\n", test.id);
			passed = false;
		}
	} else {
		FreeImage_SetTagCount(tag, 2);
		FreeImage_SetTagLength(tag, 8);
		FreeImage_SetTagValue(tag, value);
		if (!FreeImage_SetMetadata(FIMD_EXIF_MAIN, dib, "Probe", tag)
			|| !FreeImage_SetMetadata(FIMD_EXIF_MAIN, dib, "Probe", NULL)) {
			printf("[FAIL] %s: cannot add and remove a tag\n", test.id);
			passed = false;
		}
	}

	if (FreeImage_GetMetadataCount(FIMD_EXIF_MAIN, dib) != 0) {
		printf("[FAIL] %s: the model reports %u tags, expected 0\n", test.id,
			(unsigned)FreeImage_GetMetadataCount(FIMD_EXIF_MAIN, dib));
		passed = false;
	}
	FITAG *found = NULL;
	FIMETADATA *search = FreeImage_FindFirstMetadata(FIMD_EXIF_MAIN, dib, &found);
	if (search) {
		printf("[FAIL] %s: FindFirstMetadata returned a search handle for a model with no tags\n", test.id);
		FreeImage_FindCloseMetadata(search);
		passed = false;
	}
	// The model must still accept a valid tag afterwards.
	FreeImage_SetTagCount(tag, 2);
	FreeImage_SetTagLength(tag, 8);
	FreeImage_SetTagValue(tag, value);
	if (!FreeImage_SetMetadata(FIMD_EXIF_MAIN, dib, "Probe", tag)) {
		printf("[FAIL] %s: SetMetadata rejected a valid tag\n", test.id);
		passed = false;
	} else {
		search = FreeImage_FindFirstMetadata(FIMD_EXIF_MAIN, dib, &found);
		if (!search || !found || strcmp(FreeImage_GetTagKey(found), "Probe") != 0) {
			printf("[FAIL] %s: FindFirstMetadata did not return the valid tag\n", test.id);
			passed = false;
		}
		FreeImage_FindCloseMetadata(search);
	}
	if (passed) printf("%s: no search handle for the empty model; valid tag found afterwards\n", test.id);
	FreeImage_DeleteTag(tag);
	FreeImage_Unload(dib);
	return passed;
}

// ==========================================================================
// MNG/JNG chunk reader (MNGHelper.cpp, mng_ReadChunks)
// ==========================================================================
// - Each read of a chunk's length, name, data and CRC is checked: end of
//   file in a chunk is an error.
// - mng_CountPNGChunks and mng_FindChunk check a chunk's length against the
//   rest of the stream in unsigned arithmetic (0xFFFFFFF4 is -12 as a long).
// - pHYs (8 bytes) and bKGD (6 bytes) are checked against the chunk length;
//   tEXt without a NUL separator is read as a value under an empty key.

// A PNG-style chunk: length, name, data, CRC of name + data.
static Bytes makePNGChunk(const char *name, const void *data, DWORD length) {
	Bytes chunk;
	appendBE32(chunk, length);
	appendBytes(chunk, name, 4);
	if (length) appendBytes(chunk, data, length);
	DWORD crc = FreeImage_ZLibCRC32(0, (BYTE *)name, 4);
	if (length) crc = FreeImage_ZLibCRC32(crc, (BYTE *)data, length);
	appendBE32(chunk, crc);
	return chunk;
}

static Bytes encodeTestJNG() {
	FIBITMAP *source = FreeImage_Allocate(8, 4, 24);
	if (!source) return Bytes();
	for (unsigned y = 0; y < 4; ++y) {
		BYTE *bits = FreeImage_GetScanLine(source, y);
		for (unsigned x = 0; x < 8; ++x, bits += 3) {
			bits[FI_RGBA_RED] = (BYTE)(x * 30);
			bits[FI_RGBA_GREEN] = (BYTE)(y * 60);
			bits[FI_RGBA_BLUE] = 0x40;
		}
	}
	Bytes encoded = encodeWithFreeImage(source, FIF_JNG, 0);
	FreeImage_Unload(source);
	return encoded;
}

static Bytes buildJNGChunkVariant(int variant) {
	static const BYTE kSignature[8] = { 0x8B, 'J', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A };
	Bytes jng = encodeTestJNG();
	// The encoder writes the signature, then JHDR (8 + 16 + 4 bytes), and
	// ends with IEND (12 bytes).
	if (jng.size() < 8 + 28 + 12 || memcmp(&jng[0], kSignature, 8) != 0) return Bytes();
	Bytes data;
	switch (variant) {
		case JNGC_CONTROL:
			return jng;
		case JNGC_SIGNATURE_ONLY:
			data.assign(jng.begin(), jng.begin() + 8);
			return data;
		case JNGC_TRUNCATED_LENGTH:
			data.assign(jng.begin(), jng.begin() + 10);
			return data;
		case JNGC_MISSING_CRC:
			// JHDR without its CRC
			data.assign(jng.begin(), jng.begin() + 8 + 8 + 16);
			return data;
		case JNGC_PNG_CHUNK_LENGTH_WRAPS: {
			// An embedded PNG stream starts at IHDR; its next chunk claims
			// 0xFFFFFFF4 bytes, which is -12 as a long.
			static const BYTE ihdr[13] = { 0, 0, 0, 8, 0, 0, 0, 4, 8, 0, 0, 0, 0 };
			appendBytes(data, kSignature, 8);
			const Bytes chunk = makePNGChunk("IHDR", ihdr, sizeof(ihdr));
			appendBytes(data, &chunk[0], chunk.size());
			appendBE32(data, 0xFFFFFFF4u);
			appendBytes(data, "IDAT", 4);
			appendBE32(data, 0);
			appendBE32(data, 0);
			return data;
		}
		case JNGC_PHYS_SHORT:
		case JNGC_BKGD_SHORT:
		case JNGC_TEXT_NO_SEPARATOR: {
			// Insert the short chunk just before IEND, so it is parsed before
			// the image is assembled.
			Bytes chunk;
			if (variant == JNGC_PHYS_SHORT) chunk = makePNGChunk("pHYs", "\x01", 1);
			else if (variant == JNGC_BKGD_SHORT) chunk = makePNGChunk("bKGD", "\x00\x01", 2);
			else chunk = makePNGChunk("tEXt", "abcdefgh", 8);
			data.assign(jng.begin(), jng.end() - 12);
			appendBytes(data, &chunk[0], chunk.size());
			data.insert(data.end(), jng.end() - 12, jng.end());
			return data;
		}
	}
	return Bytes();
}

static bool checkJNGChunkBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (test.expectation == RejectImage) {
		const char *required = test.variant == JNGC_PNG_CHUNK_LENGTH_WRAPS ? "unexpected end of PNG file"
			: "unexpected end of file";
		if (bitmap) {
			printf("[FAIL] %s: %s decoded a truncated JNG\n", test.id, entryPoint);
			return false;
		}
		if (!strstr(g_cveJ2KMessages, required)) {
			printf("[FAIL] %s: %s rejected without the \"%s\" diagnostic\n", test.id, entryPoint, required);
			return false;
		}
		printf("%s: %s rejected with \"%s\"\n", test.id, entryPoint, required);
		return true;
	}
	if (!bitmap || FreeImage_GetWidth(bitmap) != 8 || FreeImage_GetHeight(bitmap) != 4) {
		printf("[FAIL] %s: %s did not decode the 8x4 JNG\n", test.id, entryPoint);
		return false;
	}
	if (test.variant == JNGC_TEXT_NO_SEPARATOR) {
		// No separator: the whole text is the value, under an empty key.
		FITAG *tag = NULL;
		if (!FreeImage_GetMetadata(FIMD_COMMENTS, bitmap, "", &tag) || !tag
			|| FreeImage_GetTagLength(tag) != 9
			|| memcmp(FreeImage_GetTagValue(tag), "abcdefgh", 9) != 0) {
			printf("[FAIL] %s: %s did not keep the tEXt value \"abcdefgh\"\n", test.id, entryPoint);
			return false;
		}
	}
	if ((test.variant == JNGC_PHYS_SHORT && strstr(g_cveJ2KMessages, "pHYs") == NULL)
		|| (test.variant == JNGC_BKGD_SHORT && strstr(g_cveJ2KMessages, "bKGD") == NULL)) {
		printf("[FAIL] %s: %s did not report the short chunk\n", test.id, entryPoint);
		return false;
	}
	printf("%s: %s decoded 8x4\n", test.id, entryPoint);
	return true;
}

static bool runJNGChunkCase(const CVECase &test) {
	return runSyntheticLoads(test, buildJNGChunkVariant(test.variant), 0, checkJNGChunkBitmap);
}

// ==========================================================================
// Exif tag types (TagConversion.cpp, FIRational.cpp, Exif.cpp RotateExif)
// ==========================================================================
// The Exif parser keeps the type and count each IFD entry gives. The
// conversions in FreeImage_TagToString and the JPEG_EXIFROTATE orientation
// expect the type the tag ID implies: Orientation and ColorSpace as a
// SHORT, FNumber and ShutterSpeedValue as rationals, numeric tags with at
// least one value. Each variant changes one entry of the control; the tag
// must convert as a plain value of its stored type, and LONG_MIN in a
// rational is undefined.

// IFD0 @8 {Orientation, [ImageWidth], ExifOffset -> 60}; Exif IFD @60
// {FNumber -> 110, ColorSpace, ShutterSpeedValue -> 118}; rationals @110, @118.
static Bytes buildExifTagTypeVariant(int variant) {
	ExifEntry orientation = { 0x0112, 3, 1, 6 };	// SHORT 6: rotate -90
	ExifEntry fnumber = { 0x829D, 5, 1, 110 };		// RATIONAL 28/10
	ExifEntry colorSpace = { 0xA001, 3, 1, 1 };		// SHORT 1: sRGB
	ExifEntry shutter = { 0x9201, 10, 1, 118 };		// SRATIONAL 8/1
	DWORD fnumberValue[2] = { 28, 10 };
	DWORD shutterValue[2] = { 8, 1 };
	bool imageWidth = false;
	switch (variant) {
		case EXIFT_ORIENTATION_BYTE:	orientation.type = 1; break;
		case EXIFT_COLORSPACE_BYTE:		colorSpace.type = 1; break;
		case EXIFT_FNUMBER_SHORT:		fnumber.type = 3; fnumber.value = 28; break;
		case EXIFT_FNUMBER_EMPTY:		fnumber.count = 0; fnumber.value = 0; break;
		case EXIFT_FNUMBER_LONG_MIN:	fnumberValue[0] = 0x80000000u; fnumberValue[1] = 0xFFFFFFFFu; break;
		case EXIFT_SHUTTER_LARGE:		shutterValue[0] = 40; break;
		case EXIFT_LONG_EMPTY:			imageWidth = true; break;
	}
	Bytes tiff = exifTIFFHeader(8);
	const ExifEntry width = { 0x0100, 4, 0, 0 };	// LONG, no values
	const ExifEntry exifOffset = { 0x8769, 4, 1, 60 };
	ExifEntry ifd0[3];
	WORD ifd0Count = 0;
	if (imageWidth) ifd0[ifd0Count++] = width;
	ifd0[ifd0Count++] = orientation;
	ifd0[ifd0Count++] = exifOffset;
	putExifIFD(tiff, 8, ifd0, ifd0Count, 0);
	const ExifEntry exif[] = { fnumber, shutter, colorSpace };
	putExifIFD(tiff, 60, exif, 3, 0);
	Bytes rationals;
	appendLE32(rationals, fnumberValue[0]);
	appendLE32(rationals, fnumberValue[1]);
	appendLE32(rationals, shutterValue[0]);
	appendLE32(rationals, shutterValue[1]);
	putBytesAt(tiff, 110, &rationals[0], rationals.size());
	return buildExifJPEG(tiff);
}

static bool checkTagString(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint,
	FREE_IMAGE_MDMODEL model, const char *key, const char *expected) {
	FITAG *tag = NULL;
	if (!FreeImage_GetMetadata(model, bitmap, key, &tag) || !tag) {
		printf("[FAIL] %s: %s has no %s tag\n", test.id, entryPoint, key);
		return false;
	}
	const char *text = FreeImage_TagToString(model, tag);
	if (!text || strcmp(text, expected) != 0) {
		printf("[FAIL] %s: %s converted %s to \"%s\", expected \"%s\"\n", test.id, entryPoint, key,
			text ? text : "(null)", expected);
		return false;
	}
	return true;
}

static bool checkExifTagTypeBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	// A SHORT orientation of 6 turns the 16x8 image into 8x16; any other
	// orientation type must leave it alone.
	const bool rotated = test.variant != EXIFT_ORIENTATION_BYTE;
	const unsigned width = rotated ? 8 : 16, height = rotated ? 16 : 8;
	if (!bitmap || FreeImage_GetWidth(bitmap) != width || FreeImage_GetHeight(bitmap) != height) {
		printf("[FAIL] %s: %s did not decode a %ux%u image\n", test.id, entryPoint, width, height);
		return false;
	}
	bool passed = true;
	switch (test.variant) {
		case EXIFT_CONTROL:
			passed = checkTagString(test, bitmap, entryPoint, FIMD_EXIF_MAIN, "Orientation", "right side, top") && passed;
			passed = checkTagString(test, bitmap, entryPoint, FIMD_EXIF_EXIF, "FNumber", "F2.8") && passed;
			passed = checkTagString(test, bitmap, entryPoint, FIMD_EXIF_EXIF, "ColorSpace", "sRGB") && passed;
			passed = checkTagString(test, bitmap, entryPoint, FIMD_EXIF_EXIF, "ShutterSpeedValue", "1/256 sec") && passed;
			break;
		case EXIFT_ORIENTATION_BYTE:
			passed = checkTagString(test, bitmap, entryPoint, FIMD_EXIF_MAIN, "Orientation", "6");
			break;
		case EXIFT_COLORSPACE_BYTE:
			passed = checkTagString(test, bitmap, entryPoint, FIMD_EXIF_EXIF, "ColorSpace", "1");
			break;
		case EXIFT_FNUMBER_SHORT:
			passed = checkTagString(test, bitmap, entryPoint, FIMD_EXIF_EXIF, "FNumber", "28");
			break;
		case EXIFT_FNUMBER_EMPTY:
			passed = checkTagString(test, bitmap, entryPoint, FIMD_EXIF_EXIF, "FNumber", "");
			break;
		case EXIFT_FNUMBER_LONG_MIN:
			// undefined (0/0), shown as F0.0
			passed = checkTagString(test, bitmap, entryPoint, FIMD_EXIF_EXIF, "FNumber", "F0.0");
			break;
		case EXIFT_SHUTTER_LARGE:
			// 2^40 does not fit; shown as the APEX value
			passed = checkTagString(test, bitmap, entryPoint, FIMD_EXIF_EXIF, "ShutterSpeedValue", "40");
			break;
		case EXIFT_LONG_EMPTY:
			passed = checkTagString(test, bitmap, entryPoint, FIMD_EXIF_MAIN, "ImageWidth", "");
			break;
	}
	if (passed) printf("%s: %s decoded %ux%u and converted the tags\n", test.id, entryPoint, width, height);
	return passed;
}

static bool runExifTagTypeCase(const CVECase &test) {
	return runSyntheticLoads(test, buildExifTagTypeVariant(test.variant), test.flags, checkExifTagTypeBitmap);
}

// ==========================================================================
// IPTC ApplicationRecordVersion (IPTC.cpp read_iptc_profile)
// ==========================================================================
// The record version is stored as one SSHORT, whatever the record's byte
// count: a 1-byte record holds only the low byte, and a record of any other
// length after a caption must not take the caption's value. The records go
// in an APP13 segment; the reader finds them without a Photoshop wrapper.

static Bytes buildIPTCRecordVersionVariant(int variant) {
	static const BYTE control[] = { 0x1C, 0x02, 0x00, 0x00, 0x02, 0x00, 0x04, 0x1C, 0x02, 0x78, 0x00, 0x03, 'a', 'b', 'c' };
	static const BYTE oneByte[] = { 0x1C, 0x02, 0x78, 0x00, 0x01, 'A', 0x1C, 0x02, 0x00, 0x00, 0x01, 0x05 };
	static const BYTE longRecord[] = { 0x1C, 0x02, 0x78, 0x00, 0x01, 'A', 0x1C, 0x02, 0x00, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04 };
	Bytes payload;
	switch (variant) {
		case IPTCV_CONTROL:		appendBytes(payload, control, sizeof(control)); break;
		case IPTCV_ONE_BYTE:	appendBytes(payload, oneByte, sizeof(oneByte)); break;
		case IPTCV_LONG_RECORD:	appendBytes(payload, longRecord, sizeof(longRecord)); break;
	}
	return buildJPEGWithAPPn(0xED, payload);
}

static bool checkIPTCRecordVersionBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (!bitmap || FreeImage_GetWidth(bitmap) != 16 || FreeImage_GetHeight(bitmap) != 8) {
		printf("[FAIL] %s: %s did not decode the 16x8 JPEG\n", test.id, entryPoint);
		return false;
	}
	const short expected = test.variant == IPTCV_CONTROL ? 4 : test.variant == IPTCV_ONE_BYTE ? 5 : 0x0102;
	FITAG *tag = NULL;
	if (!FreeImage_GetMetadata(FIMD_IPTC, bitmap, "ApplicationRecordVersion", &tag) || !tag
		|| FreeImage_GetTagType(tag) != FIDT_SSHORT || FreeImage_GetTagCount(tag) != 1
		|| FreeImage_GetTagLength(tag) != 2 || !FreeImage_GetTagValue(tag)
		|| *(const short *)FreeImage_GetTagValue(tag) != expected) {
		printf("[FAIL] %s: %s did not store ApplicationRecordVersion as the SSHORT %d\n", test.id, entryPoint, expected);
		return false;
	}
	char text[16];
	snprintf(text, sizeof(text), "%d", expected);
	if (!checkTagString(test, bitmap, entryPoint, FIMD_IPTC, "ApplicationRecordVersion", text)) return false;
	const char *caption = test.variant == IPTCV_CONTROL ? "abc" : "A";
	if (!FreeImage_GetMetadata(FIMD_IPTC, bitmap, "Caption-Abstract", &tag) || !tag
		|| strcmp((const char *)FreeImage_GetTagValue(tag), caption) != 0) {
		printf("[FAIL] %s: %s did not keep the caption \"%s\"\n", test.id, entryPoint, caption);
		return false;
	}
	printf("%s: %s read ApplicationRecordVersion %d and caption \"%s\"\n", test.id, entryPoint, expected, caption);
	return true;
}

static bool runIPTCRecordVersionCase(const CVECase &test) {
	return runSyntheticLoads(test, buildIPTCRecordVersionVariant(test.variant), test.flags, checkIPTCRecordVersionBitmap);
}

// ==========================================================================
// FreeImage_ConvertToRGBF from a 16-bit bitmap (ConversionRGBF.cpp)
// ==========================================================================
// FreeImage_GetColorType says FIC_RGB for 16-bit 555 and 565 bitmaps too,
// which have 2 bytes per pixel. The result must equal the conversion of the
// 24-bit equivalent.

static bool runConvertRGBFCase(const CVECase &test) {
	const unsigned width = 5, height = 3;
	FIBITMAP *source = NULL;
	if (test.variant == RGBF_CONTROL_24) {
		source = FreeImage_Allocate(width, height, 24);
	} else if (test.variant == RGBF_16BIT_555) {
		source = FreeImage_Allocate(width, height, 16, FI16_555_RED_MASK, FI16_555_GREEN_MASK, FI16_555_BLUE_MASK);
	} else {
		source = FreeImage_Allocate(width, height, 16, FI16_565_RED_MASK, FI16_565_GREEN_MASK, FI16_565_BLUE_MASK);
	}
	if (!source) {
		printf("[FAIL] %s: cannot allocate the source bitmap\n", test.id);
		return false;
	}
	for (unsigned y = 0; y < height; ++y) {
		BYTE *bits = FreeImage_GetScanLine(source, y);
		for (unsigned x = 0; x < width; ++x) {
			if (test.variant == RGBF_CONTROL_24) {
				bits[3 * x + FI_RGBA_RED] = (BYTE)(40 * x + 10);
				bits[3 * x + FI_RGBA_GREEN] = (BYTE)(80 * y + 5);
				bits[3 * x + FI_RGBA_BLUE] = (BYTE)(17 * (x + y));
			} else {
				((WORD *)bits)[x] = (WORD)(0x1234 * (x + 1) + 0x0F0F * y);
			}
		}
	}
	bool passed = true;
	FIBITMAP *reference = FreeImage_ConvertTo24Bits(source);
	FIBITMAP *converted = FreeImage_ConvertToRGBF(source);
	if (!reference || !converted || FreeImage_GetImageType(converted) != FIT_RGBF
		|| FreeImage_GetWidth(converted) != width || FreeImage_GetHeight(converted) != height) {
		printf("[FAIL] %s: ConvertToRGBF did not return a %ux%u RGBF image\n", test.id, width, height);
		passed = false;
	} else {
		for (unsigned y = 0; y < height && passed; ++y) {
			const BYTE *expected = FreeImage_GetScanLine(reference, y);
			const FIRGBF *actual = (const FIRGBF *)FreeImage_GetScanLine(converted, y);
			for (unsigned x = 0; x < width; ++x, expected += 3) {
				if (actual[x].red != (float)expected[FI_RGBA_RED] / 255.0F
					|| actual[x].green != (float)expected[FI_RGBA_GREEN] / 255.0F
					|| actual[x].blue != (float)expected[FI_RGBA_BLUE] / 255.0F) {
					printf("[FAIL] %s: pixel (%u,%u) is (%g,%g,%g), expected the 24-bit values (%u,%u,%u) / 255\n",
						test.id, x, y, actual[x].red, actual[x].green, actual[x].blue,
						expected[FI_RGBA_RED], expected[FI_RGBA_GREEN], expected[FI_RGBA_BLUE]);
					passed = false;
					break;
				}
			}
		}
	}
	if (passed) printf("%s: %u-bit source converted to RGBF like its 24-bit equivalent\n", test.id, FreeImage_GetBPP(source));
	FreeImage_Unload(converted);
	FreeImage_Unload(reference);
	FreeImage_Unload(source);
	return passed;
}

// ==========================================================================
// FreeImage_GetColorType of a FIT_UINT16 image (BitmapAccess.cpp)
// ==========================================================================
// A FIT_UINT16 image is FIC_MINISWHITE when its Exif main model has a
// PhotometricInterpretation of 0, read as a SHORT. Conversions keep the
// metadata, so a JPEG whose IFD0 stores the tag as one BYTE can be loaded
// as greyscale and converted to FIT_UINT16. A tag of another type must be
// ignored (FIC_MINISBLACK).

static bool checkUINT16PhotometricBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (!bitmap || FreeImage_GetBPP(bitmap) != 8) {
		printf("[FAIL] %s: %s did not decode an 8-bit greyscale image\n", test.id, entryPoint);
		return false;
	}
	FIBITMAP *converted = FreeImage_ConvertToType(bitmap, FIT_UINT16, TRUE);
	FITAG *tag = NULL;
	bool passed = true;
	if (!converted || FreeImage_GetImageType(converted) != FIT_UINT16
		|| !FreeImage_GetMetadata(FIMD_EXIF_MAIN, converted, "PhotometricInterpretation", &tag)) {
		printf("[FAIL] %s: %s: the FIT_UINT16 copy lost its PhotometricInterpretation tag\n", test.id, entryPoint);
		passed = false;
	} else {
		const FREE_IMAGE_COLOR_TYPE expected = test.variant == PHOTO_CONTROL_SHORT ? FIC_MINISWHITE : FIC_MINISBLACK;
		const FREE_IMAGE_COLOR_TYPE actual = FreeImage_GetColorType(converted);
		if (actual != expected) {
			printf("[FAIL] %s: %s: colour type %d, expected %d\n", test.id, entryPoint, (int)actual, (int)expected);
			passed = false;
		} else {
			printf("%s: %s: FIT_UINT16 colour type %d\n", test.id, entryPoint, (int)actual);
		}
	}
	FreeImage_Unload(converted);
	return passed;
}

// ==========================================================================
// WBMP writer dimensions (PluginWBMP.cpp multiByteWrite)
// ==========================================================================
// WBMP stores the width and height as multi-byte integers: 7-bit groups,
// most significant first, with bit 7 set on every octet but the last. The
// writer counted the groups while the next one was non-zero, so it stopped
// at the first zero group and dropped the ones above: 16384 (groups 1, 0, 0)
// became 0 and 49160 (groups 3, 0, 8) became 8. The saved image must load
// back with the same size and pixels.

static bool runWBMPSaveDimensionCase(const CVECase &test) {
	const unsigned width = test.variant == WBMPS_WIDTH_16384 ? 16384 : test.variant == WBMPS_HEIGHT_49160 ? 3 : 300;
	const unsigned height = test.variant == WBMPS_WIDTH_16384 ? 2 : test.variant == WBMPS_HEIGHT_49160 ? 49160 : 5;
	FIBITMAP *source = FreeImage_Allocate(width, height, 1);
	if (!source) {
		printf("[FAIL] %s: cannot allocate a %ux%u 1-bit bitmap\n", test.id, width, height);
		return false;
	}
	RGBQUAD *palette = FreeImage_GetPalette(source);
	palette[0].rgbRed = palette[0].rgbGreen = palette[0].rgbBlue = 0;
	palette[1].rgbRed = palette[1].rgbGreen = palette[1].rgbBlue = 255;
	for (unsigned y = 0; y < height; ++y) {
		BYTE *bits = FreeImage_GetScanLine(source, y);
		for (unsigned x = 0; x < width; ++x) {
			if (((x * 7 + y * 3) % 5) == 0) bits[x >> 3] |= (BYTE)(0x80 >> (x & 7));
		}
	}
	bool passed = true;
	const Bytes encoded = encodeWithFreeImage(source, FIF_WBMP, 0);
	FIBITMAP *loaded = NULL;
	if (encoded.empty()) {
		printf("[FAIL] %s: the WBMP writer failed\n", test.id);
		passed = false;
	} else {
		FIMEMORY *memory = FreeImage_OpenMemory(const_cast<BYTE *>(&encoded[0]), (DWORD)encoded.size());
		loaded = memory ? FreeImage_LoadFromMemory(FIF_WBMP, memory, 0) : NULL;
		FreeImage_CloseMemory(memory);
		if (!loaded || FreeImage_GetWidth(loaded) != width || FreeImage_GetHeight(loaded) != height) {
			printf("[FAIL] %s: saved %ux%u, loaded back %s%ux%u\n", test.id, width, height,
				loaded ? "" : "nothing, ", loaded ? FreeImage_GetWidth(loaded) : 0, loaded ? FreeImage_GetHeight(loaded) : 0);
			passed = false;
		} else {
			const unsigned line = FreeImage_GetLine(source);
			for (unsigned y = 0; y < height && passed; ++y) {
				if (memcmp(FreeImage_GetScanLine(source, y), FreeImage_GetScanLine(loaded, y), line) != 0) {
					printf("[FAIL] %s: row %u differs after the round trip\n", test.id, y);
					passed = false;
				}
			}
		}
	}
	if (passed) printf("%s: %ux%u saved and loaded back unchanged\n", test.id, width, height);
	FreeImage_Unload(loaded);
	FreeImage_Unload(source);
	return passed;
}

static bool runUINT16PhotometricCase(const CVECase &test) {
	// IFD0 @8 {PhotometricInterpretation = 0}, as a SHORT or a BYTE
	Bytes tiff = exifTIFFHeader(8);
	const ExifEntry photometric = { 0x0106, (WORD)(test.variant == PHOTO_BYTE ? 1 : 3), 1, 0 };
	putExifIFD(tiff, 8, &photometric, 1, 0);
	return runSyntheticLoads(test, buildExifJPEG(tiff), test.flags, checkUINT16PhotometricBitmap);
}

// ==========================================================================
// FreeImage_FillBackground on FIT_BITMAP images (Background.cpp)
// ==========================================================================
// A translucent fill colour (FI_COLOR_IS_RGBA_COLOR, alpha < 255) is blended
// with the bottom-left pixel. 4-bit rows are filled a byte at a time, and a
// row with an odd number of pixels ends in the high nibble of a byte. Every
// pixel must end up with the fill colour (or index).

static bool runFillBackgroundCase(const CVECase &test) {
	const bool fourBit = test.variant == FILLBG_4BIT_EVEN || test.variant == FILLBG_4BIT_ODD;
	const unsigned width = test.variant == FILLBG_4BIT_ODD ? 5 : test.variant == FILLBG_4BIT_EVEN ? 6 : 7;
	const unsigned height = 3;
	FIBITMAP *dib = FreeImage_Allocate(width, height, fourBit ? 4 : 24);
	if (!dib) {
		printf("[FAIL] %s: cannot allocate the bitmap\n", test.id);
		return false;
	}
	bool passed = true;
	if (fourBit) {
		RGBQUAD *palette = FreeImage_GetPalette(dib);
		for (int i = 0; i < 16; ++i) palette[i].rgbRed = palette[i].rgbGreen = palette[i].rgbBlue = (BYTE)(i * 17);
		RGBQUAD index = { 0, 0, 0, 9 };
		if (!FreeImage_FillBackground(dib, &index, FI_COLOR_ALPHA_IS_INDEX)) {
			printf("[FAIL] %s: FillBackground failed\n", test.id);
			passed = false;
		}
		for (unsigned y = 0; y < height && passed; ++y) {
			const BYTE *bits = FreeImage_GetScanLine(dib, y);
			for (unsigned x = 0; x < width; ++x) {
				const unsigned value = (x & 1) ? (bits[x >> 1] & 0x0F) : (bits[x >> 1] >> 4);
				if (value != 9) {
					printf("[FAIL] %s: pixel (%u,%u) of a %u-pixel row has index %u, expected 9\n", test.id, x, y, width, value);
					passed = false;
					break;
				}
			}
		}
		if (passed) printf("%s: every pixel of a %u-pixel 4-bit row filled\n", test.id, width);
	} else {
		RGBQUAD base = { 200, 100, 50, 255 };
		RGBQUAD fill = { 0, 255, 100, 255 };
		RGBQUAD expected = fill;
		if (test.variant == FILLBG_BLEND) {
			FreeImage_FillBackground(dib, &base, 0);
			fill.rgbReserved = 128;
			const unsigned alpha = fill.rgbReserved, notAlpha = 255 - alpha;
			expected.rgbBlue = (BYTE)((fill.rgbBlue * alpha + notAlpha * base.rgbBlue) >> 8);
			expected.rgbGreen = (BYTE)((fill.rgbGreen * alpha + notAlpha * base.rgbGreen) >> 8);
			expected.rgbRed = (BYTE)((fill.rgbRed * alpha + notAlpha * base.rgbRed) >> 8);
		}
		if (!FreeImage_FillBackground(dib, &fill, FI_COLOR_IS_RGBA_COLOR)) {
			printf("[FAIL] %s: FillBackground failed\n", test.id);
			passed = false;
		}
		for (unsigned y = 0; y < height && passed; ++y) {
			const BYTE *bits = FreeImage_GetScanLine(dib, y);
			for (unsigned x = 0; x < width; ++x, bits += 3) {
				if (bits[FI_RGBA_BLUE] != expected.rgbBlue || bits[FI_RGBA_GREEN] != expected.rgbGreen || bits[FI_RGBA_RED] != expected.rgbRed) {
					printf("[FAIL] %s: pixel (%u,%u) is (%u,%u,%u), expected (%u,%u,%u)\n", test.id, x, y,
						bits[FI_RGBA_RED], bits[FI_RGBA_GREEN], bits[FI_RGBA_BLUE], expected.rgbRed, expected.rgbGreen, expected.rgbBlue);
					passed = false;
					break;
				}
			}
		}
		if (passed) printf("%s: every pixel is (%u,%u,%u)\n", test.id, expected.rgbRed, expected.rgbGreen, expected.rgbBlue);
	}
	FreeImage_Unload(dib);
	return passed;
}

// ==========================================================================
// FreeImage_Dither with an unknown algorithm (Halftoning.cpp)
// ==========================================================================
// No dithering function runs for an algorithm outside FREE_IMAGE_DITHER: the
// result must be NULL.

static bool runDitherCase(const CVECase &test) {
	const unsigned width = 16, height = 16;
	FIBITMAP *dib = FreeImage_Allocate(width, height, 8);
	if (!dib) {
		printf("[FAIL] %s: cannot allocate the bitmap\n", test.id);
		return false;
	}
	RGBQUAD *palette = FreeImage_GetPalette(dib);
	for (int i = 0; i < 256; ++i) palette[i].rgbRed = palette[i].rgbGreen = palette[i].rgbBlue = (BYTE)i;
	for (unsigned y = 0; y < height; ++y) {
		BYTE *bits = FreeImage_GetScanLine(dib, y);
		for (unsigned x = 0; x < width; ++x) bits[x] = (BYTE)(x * 16 + y);
	}
	const FREE_IMAGE_DITHER algorithm = test.variant == DITHER_CONTROL ? FID_FS : (FREE_IMAGE_DITHER)7;
	FIBITMAP *dithered = FreeImage_Dither(dib, algorithm);
	bool passed;
	if (test.variant == DITHER_CONTROL) {
		passed = dithered && FreeImage_GetBPP(dithered) == 1 && FreeImage_GetWidth(dithered) == width;
		if (!passed) printf("[FAIL] %s: Floyd-Steinberg did not return a %u-pixel-wide 1-bit image\n", test.id, width);
		else printf("%s: Floyd-Steinberg returned a 1-bit image\n", test.id);
	} else {
		passed = dithered == NULL;
		if (!passed) printf("[FAIL] %s: an unknown algorithm returned an image\n", test.id);
		else printf("%s: an unknown algorithm returned NULL\n", test.id);
	}
	FreeImage_Unload(dithered);
	FreeImage_Unload(dib);
	return passed;
}

// ==========================================================================
// FreeImage_RescaleRect on 16-bit and float images (Resize.cpp)
// ==========================================================================
// The horizontal and vertical filters take the WORDs or floats per pixel
// from the image type, not from the line length over the rectangle's width,
// and the horizontal filter starts 16-bit (565 included) and float rows
// src_offset_x pixels in. Rescaling a rectangle must give exactly what
// copying the rectangle and rescaling the copy gives.

static void fillRescaleRectSource(FIBITMAP *dib) {
	const FREE_IMAGE_TYPE type = FreeImage_GetImageType(dib);
	const unsigned width = FreeImage_GetWidth(dib), height = FreeImage_GetHeight(dib);
	const unsigned bpp = FreeImage_GetBPP(dib);
	const bool bytes = type == FIT_BITMAP && bpp == 24;
	const unsigned samples = bytes ? 3 : bpp / (type == FIT_FLOAT || type == FIT_RGBF ? 32 : 16);
	for (unsigned y = 0; y < height; ++y) {
		BYTE *bits = FreeImage_GetScanLine(dib, y);
		for (unsigned i = 0; i < width * samples; ++i) {
			const unsigned value = (i * 7 + y * 13) % 251;
			if (bytes) bits[i] = (BYTE)value;
			else if (type == FIT_FLOAT || type == FIT_RGBF) ((float *)bits)[i] = (float)value / 50.0F;
			else ((WORD *)bits)[i] = (WORD)(value * 211);
		}
	}
}

static bool runRescaleRectCase(const CVECase &test) {
	static const FREE_IMAGE_TYPE kTypes[] = { FIT_BITMAP, FIT_FLOAT, FIT_RGBF, FIT_UINT16, FIT_RGBA16, FIT_BITMAP, FIT_RGBF };
	const FREE_IMAGE_TYPE type = kTypes[test.variant];
	FIBITMAP *source = test.variant == RRECT_565
		? FreeImage_Allocate(16, 12, 16, FI16_565_RED_MASK, FI16_565_GREEN_MASK, FI16_565_BLUE_MASK)
		: FreeImage_AllocateT(type, 16, 12, type == FIT_BITMAP ? 24 : 0);
	if (!source) {
		printf("[FAIL] %s: cannot allocate a 16x12 image of type %d\n", test.id, (int)type);
		return false;
	}
	fillRescaleRectSource(source);
	if (test.variant == RRECT_EMPTY) {
		// 0x8 and 4x0 rectangles: nothing to scale
		FIBITMAP *narrow = FreeImage_RescaleRect(source, 4, 4, 4, 2, 4, 10, FILTER_BILINEAR, 0);
		FIBITMAP *flat = FreeImage_RescaleRect(source, 4, 4, 4, 2, 8, 2, FILTER_BILINEAR, 0);
		const bool refused = narrow == NULL && flat == NULL;
		if (!refused) printf("[FAIL] %s: RescaleRect of an empty rectangle returned an image\n", test.id);
		else printf("%s: empty rectangles refused\n", test.id);
		FreeImage_Unload(narrow);
		FreeImage_Unload(flat);
		FreeImage_Unload(source);
		return refused;
	}
	// A 4x8 rectangle, scaled in both directions (yx and xy filter orders),
	// only horizontally and only vertically.
	const int left = 4, top = 2, right = 8, bottom = 10;
	static const int kSizes[][2] = { { 6, 5 }, { 3, 5 }, { 7, 8 }, { 4, 3 } };
	FIBITMAP *rect = FreeImage_Copy(source, left, top, right, bottom);
	bool passed = rect != NULL;
	if (!passed) printf("[FAIL] %s: cannot copy the rectangle\n", test.id);
	for (size_t s = 0; passed && s < sizeof(kSizes) / sizeof(kSizes[0]); ++s) {
		const int w = kSizes[s][0], h = kSizes[s][1];
		FIBITMAP *actual = FreeImage_RescaleRect(source, w, h, left, top, right, bottom, FILTER_BILINEAR, 0);
		FIBITMAP *expected = FreeImage_Rescale(rect, w, h, FILTER_BILINEAR);
		if (!actual || !expected || FreeImage_GetImageType(actual) != FreeImage_GetImageType(expected)
			|| FreeImage_GetWidth(actual) != (unsigned)w || FreeImage_GetHeight(actual) != (unsigned)h
			|| FreeImage_GetBPP(actual) != FreeImage_GetBPP(expected)) {
			printf("[FAIL] %s: RescaleRect to %dx%d did not return an image like Rescale of the copy\n", test.id, w, h);
			passed = false;
		} else {
			const unsigned line = FreeImage_GetLine(expected);
			for (int y = 0; y < h; ++y) {
				if (memcmp(FreeImage_GetScanLine(actual, y), FreeImage_GetScanLine(expected, y), line) != 0) {
					printf("[FAIL] %s: RescaleRect to %dx%d: row %d differs from Rescale of the copied rectangle\n", test.id, w, h, y);
					passed = false;
					break;
				}
			}
		}
		FreeImage_Unload(actual);
		FreeImage_Unload(expected);
	}
	if (passed) printf("%s: RescaleRect of a 4x8 rectangle matches Rescale of the copy at 4 sizes\n", test.id);
	FreeImage_Unload(rect);
	FreeImage_Unload(source);
	return passed;
}

// ==========================================================================
// FreeImage_TmoFattal02 on a small image (tmoFattal02.cpp)
// ==========================================================================
// The Gaussian pyramid has one level per halving down to 32 pixels, so an
// image under 32 pixels wide or high has none. Such an image must be
// refused (NULL); a 64x64 image is tone mapped.

static bool runFattal02SizeCase(const CVECase &test) {
	const unsigned size = test.variant == FATTAL_CONTROL_64 ? 64 : 16;
	FIBITMAP *dib = FreeImage_AllocateT(FIT_RGBF, size, size);
	if (!dib) {
		printf("[FAIL] %s: cannot allocate a %ux%u RGBF image\n", test.id, size, size);
		return false;
	}
	for (unsigned y = 0; y < size; ++y) {
		FIRGBF *bits = (FIRGBF *)FreeImage_GetScanLine(dib, y);
		for (unsigned x = 0; x < size; ++x) {
			bits[x].red = 0.1F + (float)x / size;
			bits[x].green = 0.1F + (float)y / size;
			bits[x].blue = 0.5F + (float)((x + y) % 7) / 7.0F;
		}
	}
	FIBITMAP *mapped = FreeImage_TmoFattal02(dib, 0.5, 0.85);
	bool passed;
	if (test.variant == FATTAL_CONTROL_64) {
		passed = mapped && FreeImage_GetBPP(mapped) == 24 && FreeImage_GetWidth(mapped) == size;
		if (!passed) printf("[FAIL] %s: a %ux%u image was not tone mapped to 24 bits\n", test.id, size, size);
		else printf("%s: %ux%u tone mapped\n", test.id, size, size);
	} else {
		passed = mapped == NULL;
		if (!passed) printf("[FAIL] %s: a %ux%u image, below the pyramid's 32 pixels, returned an image\n", test.id, size, size);
		else printf("%s: %ux%u refused\n", test.id, size, size);
	}
	FreeImage_Unload(mapped);
	FreeImage_Unload(dib);
	return passed;
}

// ==========================================================================
// FreeImage_EnlargeCanvas with negative margins (Background.cpp)
// ==========================================================================
// Negative margins crop. Together they must leave at least one column and
// row: left = right = -6 on a 10-pixel row (24-bit) and top = bottom = -4 on
// 6 rows (8-bit) remove the whole image and must fail.

static const BYTE *canvasPixel(FIBITMAP *dib, unsigned x, unsigned topDownY) {
	const unsigned bytes = FreeImage_GetBPP(dib) / 8;
	return FreeImage_GetScanLine(dib, FreeImage_GetHeight(dib) - 1 - topDownY) + x * bytes;
}

static bool runEnlargeCanvasCase(const CVECase &test) {
	const unsigned bpp = test.variant == CANVAS_NEGATIVE_HEIGHT_8 ? 8 : 24;
	const unsigned width = 10, height = 6, bytes = bpp / 8;
	FIBITMAP *source = FreeImage_Allocate(width, height, bpp);
	if (!source) {
		printf("[FAIL] %s: cannot allocate the bitmap\n", test.id);
		return false;
	}
	if (bpp == 8) {
		RGBQUAD *palette = FreeImage_GetPalette(source);
		for (int i = 0; i < 256; ++i) palette[i].rgbRed = palette[i].rgbGreen = palette[i].rgbBlue = (BYTE)i;
	}
	for (unsigned y = 0; y < height; ++y) {
		BYTE *bits = FreeImage_GetScanLine(source, y);
		for (unsigned i = 0; i < width * bytes; ++i) bits[i] = (BYTE)(i * 5 + y * 40 + 1);
	}
	RGBQUAD color = { 1, 2, 3, 0 };
	bool passed = true;
	if (test.variant == CANVAS_CONTROL) {
		// Crop 3 columns from each side, add 2 rows on top: 4x8.
		FIBITMAP *result = FreeImage_EnlargeCanvas(source, -3, 2, -3, 0, &color, 0);
		if (!result || FreeImage_GetWidth(result) != 4 || FreeImage_GetHeight(result) != 8) {
			printf("[FAIL] %s: margins -3, 2, -3, 0 did not give a 4x8 image\n", test.id);
			passed = false;
		} else {
			for (unsigned y = 0; y < 8 && passed; ++y) {
				for (unsigned x = 0; x < 4 && passed; ++x) {
					const BYTE *actual = canvasPixel(result, x, y);
					if (y < 2) {
						passed = actual[FI_RGBA_BLUE] == color.rgbBlue && actual[FI_RGBA_GREEN] == color.rgbGreen && actual[FI_RGBA_RED] == color.rgbRed;
					} else {
						passed = memcmp(actual, canvasPixel(source, x + 3, y - 2), bytes) == 0;
					}
					if (!passed) printf("[FAIL] %s: pixel (%u,%u) of the result is wrong\n", test.id, x, y);
				}
			}
		}
		if (passed) printf("%s: 10x6 cropped and enlarged to 4x8\n", test.id);
		FreeImage_Unload(result);
	} else {
		FIBITMAP *result = test.variant == CANVAS_NEGATIVE_WIDTH_24
			? FreeImage_EnlargeCanvas(source, -6, 1, -6, 0, &color, 0)
			: FreeImage_EnlargeCanvas(source, 1, -4, 0, -4, &color, 0);
		if (result) {
			printf("[FAIL] %s: margins that remove the whole %ux%u image returned a %ux%u image\n", test.id,
				width, height, FreeImage_GetWidth(result), FreeImage_GetHeight(result));
			passed = false;
			FreeImage_Unload(result);
		} else {
			printf("%s: margins that remove the whole image refused\n", test.id);
		}
	}
	FreeImage_Unload(source);
	return passed;
}

// ==========================================================================
// FreeImage_JPEGTransform* error handling (JPEGTransform.cpp)
// ==========================================================================
// libjpeg's error_exit must not return, whatever the error's parameters. A
// sequential scan with Ss = 13 and an unsupported Se fails in initial_setup
// with JERR_BAD_PROGRESSION (Ss first), so the transform must fail; the
// control (the untouched baseline JPEG) must transform and decode.

static bool runJPEGTransformErrorCase(const CVECase &test) {
	Bytes jpeg = encodeTestJPEG(32, 16);
	if (jpeg.size() < 4) {
		printf("[FAIL] %s: cannot encode the test JPEG\n", test.id);
		return false;
	}
	if (test.variant == JPEGT_BAD_SPECTRAL_SELECTION) {
		// SOF0 -> SOF1 (extended sequential: block size from Se), then Ss = 13, Se = 20.
		bool sof = false, sos = false;
		for (size_t pos = 2; pos + 4 <= jpeg.size() && jpeg[pos] == 0xFF && !sos;) {
			const BYTE marker = jpeg[pos + 1];
			const size_t length = (jpeg[pos + 2] << 8) | jpeg[pos + 3];
			if (marker == 0xC0) {
				jpeg[pos + 1] = 0xC1;
				sof = true;
			} else if (marker == 0xDA) {
				const size_t spectral = pos + 4 + 1 + 2 * jpeg[pos + 4];
				if (spectral + 1 < jpeg.size()) {
					jpeg[spectral] = 13;
					jpeg[spectral + 1] = 20;
					sos = true;
				}
			}
			pos += 2 + length;
		}
		if (!sof || !sos) {
			printf("[FAIL] %s: the test JPEG has no SOF0 or SOS segment\n", test.id);
			return false;
		}
	}
	FIMEMORY *input = FreeImage_OpenMemory(&jpeg[0], (DWORD)jpeg.size());
	FIMEMORY *output = FreeImage_OpenMemory();
	const BOOL transformed = (input && output)
		? FreeImage_JPEGTransformCombinedFromMemory(input, output, FIJPEG_OP_FLIP_H, NULL, NULL, NULL, NULL, FALSE)
		: FALSE;
	bool passed;
	if (test.variant == JPEGT_CONTROL) {
		FIBITMAP *decoded = NULL;
		if (transformed) {
			FreeImage_SeekMemory(output, 0, SEEK_SET);
			decoded = FreeImage_LoadFromMemory(FIF_JPEG, output, 0);
		}
		passed = decoded && FreeImage_GetWidth(decoded) == 32 && FreeImage_GetHeight(decoded) == 16;
		if (!passed) printf("[FAIL] %s: the flipped baseline JPEG did not decode as 32x16\n", test.id);
		else printf("%s: baseline JPEG flipped and decoded\n", test.id);
		FreeImage_Unload(decoded);
	} else {
		passed = !transformed;
		if (!passed) printf("[FAIL] %s: a scan with Ss = 13, Se = 20 transformed\n", test.id);
		else printf("%s: a scan with Ss = 13, Se = 20 refused\n", test.id);
	}
	FreeImage_CloseMemory(output);
	FreeImage_CloseMemory(input);
	return passed;
}

// ==========================================================================
// TIFF sizes from the file against the loader's buffers (PluginTIFF.cpp)
// ==========================================================================
// RGBA path (TIFFReadRGBAImage): the bitmap is created before the raster, so
// a 786432 x 5462 CIELab image is refused as too large, and the raster size
// is computed in size_t.
// Tiled path: the file's row must fit in the bitmap's row, which it does not
// when the file pixel is wider than the bitmap pixel (here 2 x 32-bit float
// samples into a FIT_FLOAT bitmap).
// CMYK path: contiguous pixels and separate plane samples must have the
// bitmap's size, which comes from the sample format (here 3 x 16-bit float
// samples would make a FIT_RGBF bitmap).

struct TIFFLayout {
	DWORD width, height;
	WORD bitsPerSample, samplesPerPixel, photometric;
	WORD sampleFormat;              // 0: no SampleFormat tag
	WORD planar;                    // 1 contiguous, 2 separate planes
	WORD compression;               // 1 none, 8 Deflate
	WORD orientation;               // 0: no Orientation tag
	DWORD tileWidth, tileLength;    // 0: strips
	DWORD rowsPerStrip;
	std::vector<Bytes> blobs;       // distinct strip or tile contents
	std::vector<unsigned> chunks;   // blob of each strip or tile, in order
};

static Bytes buildTIFFLayout(const TIFFLayout &l) {
	const bool tiled = l.tileWidth != 0;
	const DWORD n = (DWORD)l.chunks.size();
	if (!n || l.blobs.empty()) return Bytes();
	const WORD entries = (WORD)(7 + (tiled ? 4 : 3) + (l.orientation ? 1 : 0) + (l.sampleFormat ? 1 : 0));
	const DWORD arrays = 8 + 2 + 12 * entries + 4;
	const DWORD arrayBytes = n > 1 ? 4 * n : 0;
	std::vector<DWORD> blobOffsets;
	DWORD offset = arrays + 2 * arrayBytes;
	for (size_t i = 0; i < l.blobs.size(); ++i) {
		blobOffsets.push_back(offset);
		offset += (DWORD)l.blobs[i].size();
	}
	const DWORD offsetsValue = n > 1 ? arrays : blobOffsets[l.chunks[0]];
	const DWORD countsValue = n > 1 ? arrays + arrayBytes : (DWORD)l.blobs[l.chunks[0]].size();

	Bytes tiff;
	appendBytes(tiff, "II", 2);
	appendLE16(tiff, 42);
	appendLE32(tiff, 8);
	appendLE16(tiff, entries);
	appendTIFFEntry(tiff, 256, 4, 1, l.width);
	appendTIFFEntry(tiff, 257, 4, 1, l.height);
	appendTIFFEntry(tiff, 258, 3, 1, l.bitsPerSample);
	appendTIFFEntry(tiff, 259, 3, 1, l.compression);
	appendTIFFEntry(tiff, 262, 3, 1, l.photometric);
	if (!tiled) appendTIFFEntry(tiff, 273, 4, n, offsetsValue);
	if (l.orientation) appendTIFFEntry(tiff, 274, 3, 1, l.orientation);
	appendTIFFEntry(tiff, 277, 3, 1, l.samplesPerPixel);
	if (!tiled) {
		appendTIFFEntry(tiff, 278, 4, 1, l.rowsPerStrip);
		appendTIFFEntry(tiff, 279, 4, n, countsValue);
	}
	appendTIFFEntry(tiff, 284, 3, 1, l.planar);
	if (tiled) {
		appendTIFFEntry(tiff, 322, 4, 1, l.tileWidth);
		appendTIFFEntry(tiff, 323, 4, 1, l.tileLength);
		appendTIFFEntry(tiff, 324, 4, n, offsetsValue);
		appendTIFFEntry(tiff, 325, 4, n, countsValue);
	}
	if (l.sampleFormat) appendTIFFEntry(tiff, 339, 3, 1, l.sampleFormat);
	appendLE32(tiff, 0);
	if (n > 1) {
		for (DWORD i = 0; i < n; ++i) appendLE32(tiff, blobOffsets[l.chunks[i]]);
		for (DWORD i = 0; i < n; ++i) appendLE32(tiff, (DWORD)l.blobs[l.chunks[i]].size());
	}
	for (size_t i = 0; i < l.blobs.size(); ++i) {
		if (!l.blobs[i].empty()) appendBytes(tiff, &l.blobs[i][0], l.blobs[i].size());
	}
	return tiff;
}

static Bytes zlibCompressBytes(const Bytes &raw) {
	const DWORD bound = (DWORD)(raw.size() + raw.size() / 1000 + 64);
	Bytes out(bound);
	const DWORD size = FreeImage_ZLibCompress(&out[0], bound, const_cast<BYTE *>(&raw[0]), (DWORD)raw.size());
	out.resize(size);
	return out;
}

static void appendFloatLE(Bytes &out, float value) {
	DWORD bits;
	memcpy(&bits, &value, sizeof(bits));
	appendLE32(out, bits);
}

static float tiledTIFFValue(unsigned x, unsigned y) {
	return (float)(x + 100 * y);
}

static TIFFLayout tiffLayoutBase(DWORD width, DWORD height, WORD bps, WORD spp, WORD photometric) {
	TIFFLayout l;
	l.width = width;
	l.height = height;
	l.bitsPerSample = bps;
	l.samplesPerPixel = spp;
	l.photometric = photometric;
	l.sampleFormat = 0;
	l.planar = 1;
	l.compression = 1;
	l.orientation = 0;
	l.tileWidth = l.tileLength = 0;
	l.rowsPerStrip = height;
	return l;
}

static Bytes buildTIFFLayoutVariant(int variant) {
	switch (variant) {
		case TIFFL_RGBA_CONTROL:
		case TIFFL_RGBA_RASTER_WRAPS: {
			// CIELab is read through TIFFReadRGBAImage. 786432 x 5462 pixels
			// is more than a bitmap can hold. One Deflate strip per row, all
			// pointing at the same compressed row of zeros. Bottom-left
			// orientation makes libtiff fill the raster from its start.
			const bool wraps = variant == TIFFL_RGBA_RASTER_WRAPS;
			TIFFLayout l = tiffLayoutBase(wraps ? 786432 : 4, wraps ? 5462 : 2, 8, 3, 8);
			l.compression = 8;
			l.orientation = 4;
			l.rowsPerStrip = 1;
			const Bytes row((size_t)l.width * 3, 0);
			l.blobs.push_back(zlibCompressBytes(row));
			if (l.blobs[0].empty()) return Bytes();
			l.chunks.assign(l.height, 0);
			return buildTIFFLayout(l);
		}
		case TIFFL_TILED_CONTROL:
		case TIFFL_TILED_WIDE_PIXEL: {
			// 16x16 tiles of 32-bit float samples. The control has one sample
			// (FIT_FLOAT) and partial tiles on the right and at the bottom;
			// the wide-pixel image has two samples, still loaded as FIT_FLOAT.
			const bool wide = variant == TIFFL_TILED_WIDE_PIXEL;
			TIFFLayout l = tiffLayoutBase(wide ? 32 : 40, wide ? 16 : 20, 32, wide ? 2 : 1, 1);
			l.sampleFormat = 3;
			l.tileWidth = l.tileLength = 16;
			for (unsigned ty = 0; ty < (l.height + 15) / 16; ++ty) {
				for (unsigned tx = 0; tx < (l.width + 15) / 16; ++tx) {
					Bytes tile;
					for (unsigned j = 0; j < 16; ++j) {
						for (unsigned i = 0; i < 16; ++i) {
							const unsigned x = tx * 16 + i, y = ty * 16 + j;
							const bool inside = x < l.width && y < l.height;
							appendFloatLE(tile, inside ? tiledTIFFValue(x, y) : -1.0f);
							if (wide) appendFloatLE(tile, 0.5f);
						}
					}
					l.chunks.push_back((unsigned)l.blobs.size());
					l.blobs.push_back(tile);
				}
			}
			return buildTIFFLayout(l);
		}
		case TIFFL_CMYK_CONTROL: {
			// 2x1 8-bit CMYK: pure cyan, then white.
			TIFFLayout l = tiffLayoutBase(2, 1, 8, 4, 5);
			const BYTE pixels[8] = { 255, 0, 0, 0, 0, 0, 0, 0 };
			l.blobs.push_back(Bytes(pixels, pixels + sizeof(pixels)));
			l.chunks.push_back(0);
			return buildTIFFLayout(l);
		}
		case TIFFL_CMYK_CONTIG_NARROW:
		case TIFFL_CMYK_SEPARATE_WIDE_SAMPLE: {
			// Separated, 3 x 16-bit float samples: a FIT_RGBF bitmap (12-byte
			// pixels, 4-byte samples) for 6-byte file pixels, 2-byte samples.
			TIFFLayout l = tiffLayoutBase(3, 1, 16, 3, 5);
			l.sampleFormat = 3;
			if (variant == TIFFL_CMYK_CONTIG_NARROW) {
				l.blobs.push_back(Bytes(18, 0x11));
				l.chunks.push_back(0);
			} else {
				l.planar = 2;
				for (unsigned plane = 0; plane < 3; ++plane) {
					l.blobs.push_back(Bytes(6, (BYTE)(0x11 * (plane + 1))));
					l.chunks.push_back(plane);
				}
			}
			return buildTIFFLayout(l);
		}
	}
	return Bytes();
}

static bool checkTIFFLayoutReject(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint, const char *message) {
	if (bitmap) {
		printf("[FAIL] %s: %s decoded the image (%ux%u, type %d, %u bpp)\n", test.id, entryPoint,
			FreeImage_GetWidth(bitmap), FreeImage_GetHeight(bitmap),
			(int)FreeImage_GetImageType(bitmap), FreeImage_GetBPP(bitmap));
		return false;
	}
	if (!strstr(g_cveJ2KMessages, message)) {
		printf("[FAIL] %s: %s rejected without the \"%s\" diagnostic\n", test.id, entryPoint, message);
		return false;
	}
	printf("%s: %s rejected with \"%s\"\n", test.id, entryPoint, message);
	return true;
}

static bool checkTIFFLayoutBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	switch (test.variant) {
		case TIFFL_RGBA_RASTER_WRAPS:
			return checkTIFFLayoutReject(test, bitmap, entryPoint, "DIB allocation failed");
		case TIFFL_TILED_WIDE_PIXEL:
			return checkTIFFLayoutReject(test, bitmap, entryPoint, "Unsupported tiled TIFF sample layout");
		case TIFFL_CMYK_CONTIG_NARROW:
		case TIFFL_CMYK_SEPARATE_WIDE_SAMPLE:
			return checkTIFFLayoutReject(test, bitmap, entryPoint, "Unsupported CMYK sample layout");
		case TIFFL_RGBA_CONTROL:
			if (!bitmap || FreeImage_GetImageType(bitmap) != FIT_BITMAP || FreeImage_GetBPP(bitmap) != 24
				|| FreeImage_GetWidth(bitmap) != 4 || FreeImage_GetHeight(bitmap) != 2) {
				printf("[FAIL] %s: %s did not decode a 4x2 24-bit image\n", test.id, entryPoint);
				return false;
			}
			printf("%s: %s decoded 4x2 24-bit CIELab\n", test.id, entryPoint);
			return true;
		case TIFFL_TILED_CONTROL: {
			if (!bitmap || FreeImage_GetImageType(bitmap) != FIT_FLOAT
				|| FreeImage_GetWidth(bitmap) != 40 || FreeImage_GetHeight(bitmap) != 20) {
				printf("[FAIL] %s: %s did not decode a 40x20 FIT_FLOAT image\n", test.id, entryPoint);
				return false;
			}
			for (unsigned y = 0; y < 20; ++y) {
				const float *row = (const float *)FreeImage_GetScanLine(bitmap, 19 - y);
				for (unsigned x = 0; x < 40; ++x) {
					if (row[x] != tiledTIFFValue(x, y)) {
						printf("[FAIL] %s: %s pixel (%u,%u) is %g, expected %g\n", test.id, entryPoint,
							x, y, row[x], tiledTIFFValue(x, y));
						return false;
					}
				}
			}
			printf("%s: %s decoded 40x20 tiled float, every pixel exact\n", test.id, entryPoint);
			return true;
		}
		case TIFFL_CMYK_CONTROL: {
			const unsigned bpp = bitmap ? FreeImage_GetBPP(bitmap) : 0;
			if (!bitmap || FreeImage_GetImageType(bitmap) != FIT_BITMAP || (bpp != 24 && bpp != 32)
				|| FreeImage_GetWidth(bitmap) != 2 || FreeImage_GetHeight(bitmap) != 1) {
				printf("[FAIL] %s: %s did not decode a 2x1 RGB image\n", test.id, entryPoint);
				return false;
			}
			const BYTE *p = FreeImage_GetScanLine(bitmap, 0);
			const BYTE *q = p + bpp / 8;
			if (p[FI_RGBA_RED] > 1 || p[FI_RGBA_GREEN] < 254 || p[FI_RGBA_BLUE] < 254
				|| q[FI_RGBA_RED] < 254 || q[FI_RGBA_GREEN] < 254 || q[FI_RGBA_BLUE] < 254) {
				printf("[FAIL] %s: %s pixels are (%u,%u,%u) (%u,%u,%u), expected cyan then white\n", test.id, entryPoint,
					p[FI_RGBA_RED], p[FI_RGBA_GREEN], p[FI_RGBA_BLUE], q[FI_RGBA_RED], q[FI_RGBA_GREEN], q[FI_RGBA_BLUE]);
				return false;
			}
			printf("%s: %s decoded CMYK as cyan then white\n", test.id, entryPoint);
			return true;
		}
	}
	return false;
}

static bool runTIFFLayoutCase(const CVECase &test) {
	return runSyntheticLoads(test, buildTIFFLayoutVariant(test.variant), 0, checkTIFFLayoutBitmap);
}

// ==========================================================================
// EXR data windows (PluginEXR.cpp)
// ==========================================================================
// Luminance/chroma (Y, RY, BY) images are read through RgbaInputFile into a
// 16-row chunk buffer whose origin is set with dataWindow.min.y * width in
// 64 bits, so a window starting at y = 2^27 on a 32-pixel row decodes. The
// chunk copy must also fill the last row of the image. RGB images use the
// low-level interface, whose offsets are 64-bit; the control pins that a far
// data window is legal.

struct EXRChannelSpec {
	const char *name;
	int sampling;
	bool chroma;
};

static WORD halfFromSmallInt(unsigned n) {
	if (n == 0) return 0;
	unsigned e = 0;
	while ((n >> (e + 1)) != 0) ++e;
	return (WORD)(((e + 15) << 10) | ((n << (10 - e)) & 0x3FF));
}

static void appendEXRAttribute(Bytes &out, const char *name, const char *type, const Bytes &value) {
	appendBytes(out, name, strlen(name) + 1);
	appendBytes(out, type, strlen(type) + 1);
	appendLE32(out, (DWORD)value.size());
	appendBytes(out, &value[0], value.size());
}

// Uncompressed scanline EXR, one HALF line per block. A luma or colour
// channel holds row + 1 + its index (exact in half); chroma holds 0.
static Bytes buildEXRWindow(const std::vector<EXRChannelSpec> &channels, int width, int yMin, int height) {
	Bytes out;
	const BYTE magic[4] = { 0x76, 0x2f, 0x31, 0x01 };
	appendBytes(out, magic, 4);
	appendLE32(out, 2);

	Bytes chlist;
	for (size_t c = 0; c < channels.size(); ++c) {
		appendBytes(chlist, channels[c].name, strlen(channels[c].name) + 1);
		appendLE32(chlist, 1); // HALF
		appendLE32(chlist, 0); // pLinear + reserved
		appendLE32(chlist, channels[c].sampling);
		appendLE32(chlist, channels[c].sampling);
	}
	chlist.push_back(0);
	appendEXRAttribute(out, "channels", "chlist", chlist);
	appendEXRAttribute(out, "compression", "compression", Bytes(1, 0));
	Bytes window;
	appendLE32(window, 0);
	appendLE32(window, (DWORD)yMin);
	appendLE32(window, (DWORD)(width - 1));
	appendLE32(window, (DWORD)(yMin + height - 1));
	appendEXRAttribute(out, "dataWindow", "box2i", window);
	appendEXRAttribute(out, "displayWindow", "box2i", window);
	appendEXRAttribute(out, "lineOrder", "lineOrder", Bytes(1, 0));
	Bytes one;
	appendFloatLE(one, 1.0f);
	appendEXRAttribute(out, "pixelAspectRatio", "float", one);
	appendEXRAttribute(out, "screenWindowCenter", "v2f", Bytes(8, 0));
	appendEXRAttribute(out, "screenWindowWidth", "float", one);
	out.push_back(0);

	std::vector<Bytes> blocks;
	for (int row = 0; row < height; ++row) {
		const int y = yMin + row;
		Bytes data;
		for (size_t c = 0; c < channels.size(); ++c) {
			const int s = channels[c].sampling;
			if (y % s != 0) continue;
			const WORD value = channels[c].chroma ? 0 : halfFromSmallInt((unsigned)(row + 1 + c));
			for (int x = 0; x < width / s; ++x) appendLE16(data, value);
		}
		Bytes block;
		appendLE32(block, (DWORD)y);
		appendLE32(block, (DWORD)data.size());
		appendBytes(block, &data[0], data.size());
		blocks.push_back(block);
	}
	unsigned long long offset = out.size() + 8ull * height;
	for (int row = 0; row < height; ++row) {
		appendLE32(out, (DWORD)offset);
		appendLE32(out, (DWORD)(offset >> 32));
		offset += blocks[row].size();
	}
	for (int row = 0; row < height; ++row) appendBytes(out, &blocks[row][0], blocks[row].size());
	return out;
}

struct EXRWindowVariant {
	bool yca;
	int width, yMin, height;
};

static EXRWindowVariant exrWindowVariant(int variant) {
	EXRWindowVariant v;
	v.yca = variant != EXRW_RGB_FAR_WINDOW_CONTROL;
	v.width = variant == EXRW_YCA_ROWS ? 4 : 32;
	v.yMin = variant == EXRW_YCA_ROWS ? 0 : (1 << 27);
	v.height = variant == EXRW_YCA_ROWS ? 18 : 2;
	return v;
}

static Bytes buildEXRWindowVariant(int variant) {
	const EXRWindowVariant v = exrWindowVariant(variant);
	std::vector<EXRChannelSpec> channels;
	if (v.yca) {
		// Sorted by name, as OpenEXR stores them; chroma is 2x2 subsampled.
		const EXRChannelSpec by = { "BY", 2, true }, ry = { "RY", 2, true }, y = { "Y", 1, false };
		channels.push_back(by);
		channels.push_back(ry);
		channels.push_back(y);
	} else {
		const EXRChannelSpec b = { "B", 1, false }, g = { "G", 1, false }, r = { "R", 1, false };
		channels.push_back(b);
		channels.push_back(g);
		channels.push_back(r);
	}
	return buildEXRWindow(channels, v.width, v.yMin, v.height);
}

static bool checkEXRWindowBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	const EXRWindowVariant v = exrWindowVariant(test.variant);
	if (!bitmap || FreeImage_GetImageType(bitmap) != FIT_RGBF
		|| (int)FreeImage_GetWidth(bitmap) != v.width || (int)FreeImage_GetHeight(bitmap) != v.height) {
		printf("[FAIL] %s: %s did not decode a %dx%d RGBF image\n", test.id, entryPoint, v.width, v.height);
		return false;
	}
	for (int row = 0; row < v.height; ++row) {
		// The bitmap is bottom-up: file row 0 is the last scanline.
		const FIRGBF *pixel = (const FIRGBF *)FreeImage_GetScanLine(bitmap, v.height - 1 - row);
		// Y is channel 2 of the Yca image, so every colour is row + 3.
		// B, G, R are channels 0, 1, 2 of the RGB image.
		const float r = v.yca ? (float)(row + 3) : (float)(row + 3);
		const float g = v.yca ? (float)(row + 3) : (float)(row + 2);
		const float b = v.yca ? (float)(row + 3) : (float)(row + 1);
		for (int x = 0; x < v.width; ++x) {
			if (fabsf(pixel[x].red - r) > 1e-3f || fabsf(pixel[x].green - g) > 1e-3f || fabsf(pixel[x].blue - b) > 1e-3f) {
				printf("[FAIL] %s: %s row %d pixel %d is (%g,%g,%g), expected (%g,%g,%g)\n", test.id, entryPoint,
					row, x, pixel[x].red, pixel[x].green, pixel[x].blue, r, g, b);
				return false;
			}
		}
	}
	printf("%s: %s decoded %dx%d (window at y = %d), every row exact\n", test.id, entryPoint, v.width, v.height, v.yMin);
	return true;
}

static bool runEXRWindowCase(const CVECase &test) {
	return runSyntheticLoads(test, buildEXRWindowVariant(test.variant), 0, checkEXRWindowBitmap);
}

// ==========================================================================
// TARGA 2.0 postage stamp (PluginTARGA.cpp TargaThumbnail)
// ==========================================================================
// The stamp's width and height come from its first two bytes, and its data
// from the distance between its offset and the footer: a stamp is loaded
// only when that data fills it. A 64x64 stamp declared just before the
// extension area, and a stamp one byte before the footer, must still decode
// the 2x2 main image, without a thumbnail.

static Bytes buildTARGAThumbnailVariant(int variant) {
	Bytes tga;
	// 18-byte header: uncompressed true colour, 2x2, 24 bits, bottom-left.
	const BYTE header[18] = { 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 2, 0, 24, 0 };
	appendBytes(tga, header, sizeof(header));
	for (BYTE i = 0; i < 12; ++i) tga.push_back((BYTE)(0x40 + i));

	DWORD stampOffset = (DWORD)tga.size();
	if (variant == TGAT_ONE_BYTE) {
		stampOffset = 0; // set below: one byte before the footer
	} else {
		tga.push_back(variant == TGAT_OVERSIZE ? 64 : 2);
		tga.push_back(variant == TGAT_OVERSIZE ? 64 : 2);
		for (BYTE i = 0; i < 12; ++i) tga.push_back((BYTE)(0x80 + i));
	}

	const DWORD extensionOffset = (DWORD)tga.size();
	Bytes extension(495, 0);
	extension[0] = 495 & 0xFF;
	extension[1] = 495 >> 8;
	if (variant == TGAT_ONE_BYTE) stampOffset = extensionOffset + 494;
	extension[486] = (BYTE)stampOffset;
	extension[487] = (BYTE)(stampOffset >> 8);
	extension[488] = (BYTE)(stampOffset >> 16);
	extension[489] = (BYTE)(stampOffset >> 24);
	appendBytes(tga, &extension[0], extension.size());

	appendLE32(tga, extensionOffset);
	appendLE32(tga, 0);
	appendBytes(tga, "TRUEVISION-XFILE.", 18);
	return tga;
}

static bool checkTARGAThumbnailBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (!bitmap || FreeImage_GetBPP(bitmap) != 24 || FreeImage_GetWidth(bitmap) != 2 || FreeImage_GetHeight(bitmap) != 2) {
		printf("[FAIL] %s: %s did not decode the 2x2 24-bit main image\n", test.id, entryPoint);
		return false;
	}
	for (unsigned y = 0; y < 2; ++y) {
		const BYTE *row = FreeImage_GetScanLine(bitmap, y);
		for (unsigned i = 0; i < 6; ++i) {
			if (row[i] != 0x40 + 6 * y + i) {
				printf("[FAIL] %s: %s main image byte %u of row %u is 0x%02X\n", test.id, entryPoint, i, y, row[i]);
				return false;
			}
		}
	}
	FIBITMAP *thumbnail = FreeImage_GetThumbnail(bitmap);
	if (test.variant != TGAT_CONTROL) {
		if (thumbnail) {
			printf("[FAIL] %s: %s attached a %ux%u thumbnail the stamp's data cannot fill\n", test.id, entryPoint,
				FreeImage_GetWidth(thumbnail), FreeImage_GetHeight(thumbnail));
			return false;
		}
		printf("%s: %s decoded the main image without a thumbnail\n", test.id, entryPoint);
		return true;
	}
	if (!thumbnail || FreeImage_GetBPP(thumbnail) != 24 || FreeImage_GetWidth(thumbnail) != 2 || FreeImage_GetHeight(thumbnail) != 2) {
		printf("[FAIL] %s: %s did not attach the 2x2 24-bit thumbnail\n", test.id, entryPoint);
		return false;
	}
	for (unsigned line = 0; line < 2; ++line) {
		// The stamp is stored top-down.
		const BYTE *row = FreeImage_GetScanLine(thumbnail, 1 - line);
		for (unsigned i = 0; i < 6; ++i) {
			if (row[i] != 0x80 + 6 * line + i) {
				printf("[FAIL] %s: %s thumbnail byte %u of line %u is 0x%02X\n", test.id, entryPoint, i, line, row[i]);
				return false;
			}
		}
	}
	printf("%s: %s decoded the main image and the exact 2x2 thumbnail\n", test.id, entryPoint);
	return true;
}

static bool runTARGAThumbnailCase(const CVECase &test) {
	return runSyntheticLoads(test, buildTARGAThumbnailVariant(test.variant), 0, checkTARGAThumbnailBitmap);
}

// ==========================================================================
// TIFF 8-bit grey + alpha (PluginTIFF.cpp LoadAs8BitTrns)
// ==========================================================================
// Grey + alpha with 8-bit samples is loaded as an 8-bit image with a
// transparency table. The contiguous loop must step over every sample of the
// file's pixel, here three. Signed samples make a 16-bit FIT_INT16 bitmap,
// which the generic loader fills.

static Bytes buildTIFFGreyAlphaVariant(int variant) {
	const WORD spp = variant == TIFFGA_EXTRA_SAMPLE ? 3 : 2;
	TIFFLayout l = tiffLayoutBase(4, 1, 8, spp, 1);
	if (variant == TIFFGA_SIGNED) l.sampleFormat = 2;
	Bytes strip;
	for (unsigned x = 0; x < 4; ++x) {
		strip.push_back((BYTE)(0x10 * (x + 1)));      // grey
		strip.push_back((BYTE)(0x80 + x));             // alpha
		if (spp == 3) strip.push_back((BYTE)0xEE);     // extra sample
	}
	l.blobs.push_back(strip);
	l.chunks.push_back(0);
	return buildTIFFLayout(l);
}

static bool checkTIFFGreyAlphaBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (!bitmap || FreeImage_GetWidth(bitmap) != 4 || FreeImage_GetHeight(bitmap) != 1) {
		printf("[FAIL] %s: %s did not decode a 4x1 image\n", test.id, entryPoint);
		return false;
	}
	const BYTE *row = FreeImage_GetScanLine(bitmap, 0);
	if (test.variant == TIFFGA_SIGNED) {
		// Signed 8-bit grey + alpha is a FIT_INT16 bitmap holding the file's
		// sample pairs.
		if (FreeImage_GetImageType(bitmap) != FIT_INT16) {
			printf("[FAIL] %s: %s decoded type %d, expected FIT_INT16\n", test.id, entryPoint, (int)FreeImage_GetImageType(bitmap));
			return false;
		}
		for (unsigned x = 0; x < 4; ++x) {
			if (row[2 * x] != 0x10 * (x + 1) || row[2 * x + 1] != 0x80 + x) {
				printf("[FAIL] %s: %s pixel %u holds bytes %02X %02X, expected %02X %02X\n", test.id, entryPoint,
					x, row[2 * x], row[2 * x + 1], 0x10 * (x + 1), 0x80 + x);
				return false;
			}
		}
		printf("%s: %s decoded FIT_INT16 with the file's samples\n", test.id, entryPoint);
		return true;
	}
	if (FreeImage_GetImageType(bitmap) != FIT_BITMAP || FreeImage_GetBPP(bitmap) != 8) {
		printf("[FAIL] %s: %s did not decode an 8-bit image\n", test.id, entryPoint);
		return false;
	}
	const BYTE *trns = FreeImage_GetTransparencyTable(bitmap);
	if (!trns || FreeImage_GetTransparencyCount(bitmap) < 256) {
		printf("[FAIL] %s: %s set no transparency table\n", test.id, entryPoint);
		return false;
	}
	for (unsigned x = 0; x < 4; ++x) {
		const BYTE grey = (BYTE)(0x10 * (x + 1));
		if (row[x] != grey || trns[grey] != 0x80 + x) {
			printf("[FAIL] %s: %s pixel %u is index %02X alpha %02X, expected %02X alpha %02X\n", test.id, entryPoint,
				x, row[x], trns[row[x]], grey, 0x80 + x);
			return false;
		}
	}
	printf("%s: %s decoded 8-bit grey with every alpha in the table\n", test.id, entryPoint);
	return true;
}

static bool runTIFFGreyAlphaCase(const CVECase &test) {
	return runSyntheticLoads(test, buildTIFFGreyAlphaVariant(test.variant), 0, checkTIFFGreyAlphaBitmap);
}

// ==========================================================================
// TARGA colour map first entry (PluginTARGA.cpp)
// ==========================================================================
// The colour map's first entry index is the palette index of the first
// stored map entry. The loader stored map entry 0 at the first entry index
// but stopped at the map length, so the last (first entry index) entries
// were left black.

static Bytes buildTARGAColorMapVariant(int variant) {
	const BYTE first = variant == TGAC_FIRST_ENTRY ? 1 : 0;
	const BYTE length = 3 - first;
	Bytes tga;
	// Uncompressed colour-mapped, 3x1, 8 bits, 24-bit map entries, bottom-left.
	const BYTE header[18] = { 0, 1, 1, first, 0, length, 0, 24, 0, 0, 0, 0, 3, 0, 1, 0, 8, 0 };
	appendBytes(tga, header, sizeof(header));
	for (BYTE i = first; i < 3; ++i) {
		tga.push_back((BYTE)(0x30 + i));   // blue
		tga.push_back((BYTE)(0x60 + i));   // green
		tga.push_back((BYTE)(0x90 + i));   // red
	}
	tga.push_back(first);
	tga.push_back(1);
	tga.push_back(2);
	appendLE32(tga, 0);
	appendLE32(tga, 0);
	appendBytes(tga, "TRUEVISION-XFILE.", 18);
	return tga;
}

static bool checkTARGAColorMapBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (!bitmap || FreeImage_GetBPP(bitmap) != 8 || FreeImage_GetWidth(bitmap) != 3 || FreeImage_GetHeight(bitmap) != 1) {
		printf("[FAIL] %s: %s did not decode a 3x1 8-bit image\n", test.id, entryPoint);
		return false;
	}
	const unsigned first = test.variant == TGAC_FIRST_ENTRY ? 1 : 0;
	const RGBQUAD *palette = FreeImage_GetPalette(bitmap);
	const BYTE *row = FreeImage_GetScanLine(bitmap, 0);
	for (unsigned x = 0; x < 3; ++x) {
		const unsigned index = x < first ? first : x;
		if (row[x] != index) {
			printf("[FAIL] %s: %s pixel %u is index %u, expected %u\n", test.id, entryPoint, x, row[x], index);
			return false;
		}
		const RGBQUAD &c = palette[index];
		if (c.rgbBlue != 0x30 + index || c.rgbGreen != 0x60 + index || c.rgbRed != 0x90 + index) {
			printf("[FAIL] %s: %s palette[%u] is (%02X,%02X,%02X), expected (%02X,%02X,%02X)\n", test.id, entryPoint,
				index, c.rgbRed, c.rgbGreen, c.rgbBlue, 0x90 + index, 0x60 + index, 0x30 + index);
			return false;
		}
	}
	printf("%s: %s decoded every colour-map entry at its index\n", test.id, entryPoint);
	return true;
}

static bool runTARGAColorMapCase(const CVECase &test) {
	return runSyntheticLoads(test, buildTARGAColorMapVariant(test.variant), 0, checkTARGAColorMapBitmap);
}

// ==========================================================================
// GIF LZW decoder (PluginGIF.cpp StringTable)
// ==========================================================================
// The string table has 4096 entries, so the minimum code size must be 11 or
// less. After a clear code, the first code must be a root code: the first
// free code does not name a string yet.

struct GIFCodeWriter {
	Bytes bytes;
	DWORD partial;
	unsigned bits;
	GIFCodeWriter() : partial(0), bits(0) {}
	void put(unsigned code, unsigned size) {
		partial |= (DWORD)code << bits;
		bits += size;
		while (bits >= 8) {
			bytes.push_back((BYTE)(partial & 0xFF));
			partial >>= 8;
			bits -= 8;
		}
	}
	void flush() {
		if (bits) bytes.push_back((BYTE)(partial & 0xFF));
		partial = 0;
		bits = 0;
	}
};

static Bytes buildGIFLZW(BYTE minCodeSize, const Bytes &data) {
	Bytes gif;
	appendBytes(gif, "GIF89a", 6);
	// 4x1 screen, no global colour table.
	const BYTE screen[7] = { 4, 0, 1, 0, 0, 0, 0 };
	appendBytes(gif, screen, sizeof(screen));
	// Image descriptor: 4x1 at (0,0), no local colour table.
	const BYTE descriptor[10] = { 0x2C, 0, 0, 0, 0, 4, 0, 1, 0, 0 };
	appendBytes(gif, descriptor, sizeof(descriptor));
	gif.push_back(minCodeSize);
	for (size_t offset = 0; offset < data.size(); offset += 255) {
		const size_t n = data.size() - offset < 255 ? data.size() - offset : 255;
		gif.push_back((BYTE)n);
		appendBytes(gif, &data[offset], n);
	}
	gif.push_back(0);
	gif.push_back(0x3B);
	return gif;
}

static Bytes buildGIFLZWVariant(int variant) {
	GIFCodeWriter w;
	switch (variant) {
		case GIFL_CONTROL:
			// clear, 1, 2, 3, 4, end (9-bit codes)
			w.put(256, 9); w.put(1, 9); w.put(2, 9); w.put(3, 9); w.put(4, 9); w.put(257, 9);
			w.flush();
			return buildGIFLZW(8, w.bytes);
		case GIFL_WIDE_CODE_SIZE:
			// 13-bit codes: the first free code, 4098.
			w.put(4098, 13);
			w.put(4098, 13);
			w.flush();
			return buildGIFLZW(12, w.bytes);
		case GIFL_STALE_ENTRY:
			// clear, 1, 2 (adds code 258 = {1, 2}), clear, 258, end.
			w.put(256, 9); w.put(1, 9); w.put(2, 9); w.put(256, 9); w.put(258, 9); w.put(257, 9);
			w.flush();
			return buildGIFLZW(8, w.bytes);
	}
	return Bytes();
}

static bool checkGIFLZWBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (test.variant == GIFL_WIDE_CODE_SIZE) {
		if (bitmap) {
			printf("[FAIL] %s: %s decoded an image with a 12-bit minimum code size\n", test.id, entryPoint);
			return false;
		}
		if (!strstr(g_cveJ2KMessages, "Invalid LZW minimum code size")) {
			printf("[FAIL] %s: %s rejected without the code size diagnostic\n", test.id, entryPoint);
			return false;
		}
		printf("%s: %s rejected the minimum code size\n", test.id, entryPoint);
		return true;
	}
	if (!bitmap || FreeImage_GetBPP(bitmap) != 8 || FreeImage_GetWidth(bitmap) != 4 || FreeImage_GetHeight(bitmap) != 1) {
		printf("[FAIL] %s: %s did not decode the 4x1 8-bit image\n", test.id, entryPoint);
		return false;
	}
	// The stale-entry stream ends at the code after the clear: the decoded
	// pixels are 1, 2, and the rest stay 0.
	static const BYTE controlPixels[4] = { 1, 2, 3, 4 };
	static const BYTE stalePixels[4] = { 1, 2, 0, 0 };
	const BYTE *expected = test.variant == GIFL_CONTROL ? controlPixels : stalePixels;
	const BYTE *row = FreeImage_GetScanLine(bitmap, 0);
	if (memcmp(row, expected, 4) != 0) {
		printf("[FAIL] %s: %s pixels are %u %u %u %u, expected %u %u %u %u\n", test.id, entryPoint,
			row[0], row[1], row[2], row[3], expected[0], expected[1], expected[2], expected[3]);
		return false;
	}
	printf("%s: %s decoded pixels %u %u %u %u\n", test.id, entryPoint, row[0], row[1], row[2], row[3]);
	return true;
}

static bool runGIFLZWCase(const CVECase &test) {
	return runSyntheticLoads(test, buildGIFLZWVariant(test.variant), 0, checkGIFLZWBitmap);
}

// ==========================================================================
// HDR short pixel reads (PluginHDR.cpp rgbe_ReadPixels, rgbe_ReadPixels_RLE)
// ==========================================================================
// Each read must return all the bytes asked for. A file ending inside the
// last flat pixel, or inside the last literal run of an RLE scanline, is a
// short read.

static Bytes buildHDRShortReadVariant(int variant) {
	if (variant == HDRS_FLAT_SHORT_PIXEL) {
		// 4x1 flat pixels (width < 8 is never RLE), last pixel 2 bytes short.
		Bytes hdr = buildHDR("-Y 1 +X 4\n", 4, 4);
		if (hdr.size() < 2) return Bytes();
		hdr.resize(hdr.size() - 2);
		return hdr;
	}
	// 8x1 RLE scanline: the first three channels are runs of 8, the last a
	// literal run of 8 values, of which only 4 are in the file.
	Bytes hdr = buildHDR("-Y 1 +X 8\n", 0, 8);
	const BYTE start[4] = { 2, 2, 0, 8 };
	appendBytes(hdr, start, 4);
	for (int channel = 0; channel < 3; ++channel) {
		hdr.push_back(128 + 8);
		hdr.push_back(0x40);
	}
	hdr.push_back(8);
	for (int i = 0; i < 4; ++i) hdr.push_back(0x81);
	return hdr;
}

static bool checkHDRShortReadBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (bitmap) {
		printf("[FAIL] %s: %s decoded an image whose last pixels are not in the file\n", test.id, entryPoint);
		return false;
	}
	if (!strstr(g_cveJ2KMessages, "RGBE read error")) {
		printf("[FAIL] %s: %s rejected without the read error diagnostic\n", test.id, entryPoint);
		return false;
	}
	printf("%s: %s rejected the short pixel data\n", test.id, entryPoint);
	return true;
}

static bool runHDRShortReadCase(const CVECase &test) {
	return runSyntheticLoads(test, buildHDRShortReadVariant(test.variant), 0, checkHDRShortReadBitmap);
}

// ==========================================================================
// JPEG APP0 markers (PluginJPEG.cpp read_markers, jpeg_read_jfxx)
// ==========================================================================
// APP0 is compared with "JFIF\0" and "JFXX\0" only when it is long enough
// to hold them. A JFXX or Exif JPEG thumbnail is loaded without its own
// embedded thumbnails, however deep the nesting in the file.

// A minimal 8x8 greyscale baseline JPEG header (DQT, SOF0, SOS) with no
// entropy-coded data: the decoder warns and fills the image.
static void appendMinimalJPEGTables(Bytes &jpeg) {
	const BYTE dqt[5] = { 0xFF, 0xDB, 0x00, 0x43, 0x00 };
	appendBytes(jpeg, dqt, sizeof(dqt));
	for (int i = 0; i < 64; ++i) jpeg.push_back(1);
	const BYTE sof0[] = { 0xFF, 0xC0, 0x00, 0x0B, 8, 0, 8, 0, 8, 1, 1, 0x11, 0 };
	appendBytes(jpeg, sof0, sizeof(sof0));
	const BYTE sos[] = { 0xFF, 0xDA, 0x00, 0x08, 1, 1, 0x00, 0, 63, 0 };
	appendBytes(jpeg, sos, sizeof(sos));
}

static Bytes buildJFXXJPEG(const Bytes &thumbnail) {
	Bytes jpeg;
	jpeg.push_back(0xFF);
	jpeg.push_back(0xD8);
	jpeg.push_back(0xFF);
	jpeg.push_back(0xE0);
	appendBE16(jpeg, (unsigned)(2 + 5 + 1 + thumbnail.size()));
	appendBytes(jpeg, "JFXX\0", 5);
	jpeg.push_back(0x10);
	if (!thumbnail.empty()) appendBytes(jpeg, &thumbnail[0], thumbnail.size());
	appendMinimalJPEGTables(jpeg);
	return jpeg;
}

// A 16x8 JPEG whose Exif IFD1 holds `thumbnail`.
static Bytes buildExifThumbnailJPEG(const Bytes &thumbnail) {
	// IFD0 @8 {Make @56} -> IFD1 @26 {JPEGInterchangeFormat @64, Length};
	// Make @56; thumbnail @64.
	Bytes tiff = exifTIFFHeader(8);
	const ExifEntry ifd0[] = {{0x010F, 2, 8, 56}};
	putExifIFD(tiff, 8, ifd0, 1, 26);
	const ExifEntry ifd1[] = {{0x0201, 4, 1, 64}, {0x0202, 4, 1, (DWORD)thumbnail.size()}};
	putExifIFD(tiff, 26, ifd1, 2, 0);
	putBytesAt(tiff, 56, "FreeImg\0", 8);
	putBytesAt(tiff, 64, &thumbnail[0], thumbnail.size());
	return buildExifJPEG(tiff);
}

static Bytes buildJPEGMarkerVariant(int variant) {
	switch (variant) {
		case JPEGM_EXIF_NESTED: {
			const Bytes inner = encodeTestJPEG(8, 4);
			if (inner.empty()) return Bytes();
			const Bytes middle = buildExifThumbnailJPEG(inner);
			if (middle.empty()) return Bytes();
			return buildExifThumbnailJPEG(middle);
		}
		case JPEGM_APP0_EMPTY: {
			Bytes jpeg = encodeTestJPEG(16, 8);
			if (jpeg.size() < 4) return Bytes();
			const BYTE app0[4] = { 0xFF, 0xE0, 0x00, 0x02 };
			jpeg.insert(jpeg.begin() + 2, app0, app0 + 4);
			return jpeg;
		}
		case JPEGM_JFXX_CONTROL: {
			Bytes inner;
			inner.push_back(0xFF);
			inner.push_back(0xD8);
			appendMinimalJPEGTables(inner);
			return buildJFXXJPEG(inner);
		}
		case JPEGM_JFXX_NESTED: {
			// As deep as one APP0 segment allows (about 100 bytes a level).
			Bytes level;
			level.push_back(0xFF);
			level.push_back(0xD8);
			appendMinimalJPEGTables(level);
			while (level.size() + 104 + 8 <= 65533) level = buildJFXXJPEG(level);
			return buildJFXXJPEG(level);
		}
	}
	return Bytes();
}

static bool checkJPEGMarkerBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	const bool sixteen = test.variant == JPEGM_APP0_EMPTY || test.variant == JPEGM_EXIF_NESTED;
	const unsigned width = sixteen ? 16 : 8;
	const unsigned height = 8;
	if (!bitmap || FreeImage_GetWidth(bitmap) != width || FreeImage_GetHeight(bitmap) != height) {
		printf("[FAIL] %s: %s did not decode the %ux%u image\n", test.id, entryPoint, width, height);
		return false;
	}
	if (test.variant == JPEGM_APP0_EMPTY) {
		printf("%s: %s decoded %ux%u past the empty APP0\n", test.id, entryPoint, width, height);
		return true;
	}
	FIBITMAP *thumbnail = FreeImage_GetThumbnail(bitmap);
	if (!thumbnail || FreeImage_GetWidth(thumbnail) != width || FreeImage_GetHeight(thumbnail) != height) {
		printf("[FAIL] %s: %s did not attach the %ux%u thumbnail\n", test.id, entryPoint, width, height);
		return false;
	}
	if (FreeImage_GetThumbnail(thumbnail)) {
		printf("[FAIL] %s: %s loaded the thumbnail's own thumbnail\n", test.id, entryPoint);
		return false;
	}
	printf("%s: %s decoded %ux%u with one level of thumbnail\n", test.id, entryPoint, width, height);
	return true;
}

static bool runJPEGMarkerCase(const CVECase &test) {
	return runSyntheticLoads(test, buildJPEGMarkerVariant(test.variant), 0, checkJPEGMarkerBitmap);
}

// ==========================================================================
// JNG JDAT nesting (MNGHelper.cpp mng_ReadChunks)
// ==========================================================================
// The concatenated JDAT data must be a JPEG image: a JDAT holding a JNG
// holding a JDAT, and so on, is not loaded.

static Bytes buildJNGNestedVariant(int) {
	static const BYTE kSignature[8] = { 0x8B, 'J', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A };
	Bytes level(kSignature, kSignature + 8);
	for (int depth = 0; depth < 4000; ++depth) {
		Bytes next(kSignature, kSignature + 8);
		const Bytes jdat = makePNGChunk("JDAT", &level[0], (DWORD)level.size());
		appendBytes(next, &jdat[0], jdat.size());
		const Bytes iend = makePNGChunk("IEND", NULL, 0);
		appendBytes(next, &iend[0], iend.size());
		level.swap(next);
	}
	return level;
}

static bool checkJNGNestedBitmap(const CVECase &test, FIBITMAP *bitmap, const char *entryPoint) {
	if (bitmap) {
		printf("[FAIL] %s: %s decoded a JNG without a JPEG stream\n", test.id, entryPoint);
		return false;
	}
	if (!strstr(g_cveJ2KMessages, "JDAT")) {
		printf("[FAIL] %s: %s rejected without the JDAT diagnostic\n", test.id, entryPoint);
		return false;
	}
	printf("%s: %s rejected the nested JDAT stream\n", test.id, entryPoint);
	return true;
}

static bool runJNGNestedCase(const CVECase &test) {
	return runSyntheticLoads(test, buildJNGNestedVariant(test.variant), 0, checkJNGNestedBitmap);
}

static int runCVEWorker(const CVECase &test, const char *root) {
	if (!checkCVEPrerequisites(test, root)) return 2;
	resetJ2KMessageCapture();
	FreeImage_SetOutputMessage(cveJ2KMessageSink);
	if (test.synthetic) {
		setFormatFixtureRoot(root);
		const bool passed = test.synthetic(test);
		FreeImage_SetOutputMessage(NULL);
		return passed ? 0 : 1;
	}
	const std::string path = fixturePath(test, root);
	const FREE_IMAGE_FORMAT detected = FreeImage_GetFileType(path.c_str());
	if (test.requireExactFormat ? detected != test.format
		: (detected != FIF_UNKNOWN && detected != test.format)) {
		printf("%s: detected format does not match the case registry\n", test.id);
		return 2;
	}
	resetJ2KMessageCapture();
	FIBITMAP *fileBitmap = FreeImage_Load(test.format, path.c_str(), test.flags);
	bool passed = checkCVEBitmap(test, fileBitmap, "file");
	passed = j2kPPMGuard(test, "file") && passed;
	passed = webpExifGuard(test, "file") && passed;
	FILE *input = fopen(path.c_str(), "rb");
	if (!input) return 2;
	if (fseek(input, 0, SEEK_END) != 0) {
		fclose(input);
		return 2;
	}
	const long length = ftell(input);
	if (length <= 0 || length > 16 * 1024 * 1024 || fseek(input, 0, SEEK_SET) != 0) {
		printf("%s: fixture must contain 1 to 16777216 bytes\n", test.id);
		fclose(input);
		return 2;
	}
	BYTE *bytes = (BYTE *)malloc((size_t)length);
	if (!bytes) {
		fclose(input);
		return 2;
	}
	const bool readOK = fread(bytes, 1, (size_t)length, input) == (size_t)length;
	fclose(input);
	if (!readOK) {
		free(bytes);
		return 2;
	}
	FIMEMORY *memory = FreeImage_OpenMemory(bytes, (DWORD)length);
	if (!memory) {
		free(bytes);
		return 2;
	}
	const FREE_IMAGE_FORMAT memoryFormat = FreeImage_GetFileTypeFromMemory(memory);
	if ((test.requireExactFormat ? memoryFormat != test.format
		: (memoryFormat != FIF_UNKNOWN && memoryFormat != test.format))
		|| !FreeImage_SeekMemory(memory, 0, SEEK_SET)) {
		FreeImage_CloseMemory(memory);
		free(bytes);
		return 2;
	}
	resetJ2KMessageCapture();
	FIBITMAP *memoryBitmap = FreeImage_LoadFromMemory(test.format, memory, test.flags);
	passed = checkCVEBitmap(test, memoryBitmap, "memory") && passed;
	passed = j2kPPMGuard(test, "memory") && passed;
	passed = webpExifGuard(test, "memory") && passed;
	if (test.format == FIF_XPM) {
		// The fork disables XPM (recognition-only plugin, load_proc NULL). Also
		// exercise FIF_LOAD_NOPIXELS on both load paths, so a regression that
		// re-enables XPM decoding or header-only loading is caught here as well
		// as under the default flags.
		const int flags[] = {FIF_LOAD_NOPIXELS};
		for (size_t index = 0; index < sizeof(flags) / sizeof(flags[0]); ++index) {
			passed = checkCVEBitmap(test, FreeImage_Load(FIF_XPM, path.c_str(), flags[index]), "file load-mode variant") && passed;
			if (FreeImage_SeekMemory(memory, 0, SEEK_SET)) {
				passed = checkCVEBitmap(test, FreeImage_LoadFromMemory(FIF_XPM, memory, flags[index]), "memory load-mode variant") && passed;
			} else {
				passed = false;
			}
		}
	}
	if (strcmp(test.id, "CVE-2021-40265") == 0 || strcmp(test.id, "CVE-2021-40266") == 0) {
		const int flags[] = {JPEG_GREYSCALE, JPEG_CMYK, JPEG_ACCURATE, FIF_LOAD_NOPIXELS};
		const size_t firstMode = test.format == FIF_TIFF ? 3 : 0;
		for (size_t index = firstMode; index < sizeof(flags) / sizeof(flags[0]); ++index) {
			FIBITMAP *fileBitmap = FreeImage_Load(test.format, path.c_str(), flags[index]);
			if (!FreeImage_SeekMemory(memory, 0, SEEK_SET)) {
				FreeImage_Unload(fileBitmap);
				passed = false;
				break;
			}
			FIBITMAP *memoryBitmap = FreeImage_LoadFromMemory(test.format, memory, flags[index]);
			if (test.format == FIF_TIFF && flags[index] == FIF_LOAD_NOPIXELS) {
				passed = (!fileBitmap || (!FreeImage_HasPixels(fileBitmap) && FreeImage_GetWidth(fileBitmap) > 0 && FreeImage_GetHeight(fileBitmap) > 0)) && passed;
				passed = (!memoryBitmap || (!FreeImage_HasPixels(memoryBitmap) && FreeImage_GetWidth(memoryBitmap) > 0 && FreeImage_GetHeight(memoryBitmap) > 0)) && passed;
				FreeImage_Unload(fileBitmap);
				FreeImage_Unload(memoryBitmap);
			} else {
				passed = checkCVEBitmap(test, fileBitmap, "file load-mode variant") && passed;
				passed = checkCVEBitmap(test, memoryBitmap, "memory load-mode variant") && passed;
			}
		}
		passed = checkJPEGAndTIFFValidImages(test.format) && passed;
	}
	if (test.format == FIF_WEBP && test.expectation == RejectImage) {
		// The malformed EXIF fixtures must not pass by the WebP codec rejecting
		// or crashing on every input: prove a well-formed WebP still decodes in
		// default and header-only modes.
		passed = checkWebPValidImages() && passed;
	}
	FreeImage_CloseMemory(memory);
	free(bytes);
	FreeImage_SetOutputMessage(NULL);
	return passed ? 0 : 1;
}

#ifdef WIN32
enum WorkerResult {
	WorkerPassed,
	WorkerFailed,
	WorkerCrashed,
	WorkerTimedOut,
	WorkerSetupFailed,
	WorkerResourceLimited
};

static std::string quoteArgument(const std::string &argument) {
	std::string quoted = "\"";
	size_t slashes = 0;
	for (size_t index = 0; index < argument.size(); ++index) {
		const char character = argument[index];
		if (character == '\\') {
			++slashes;
		} else {
			quoted.append(character == '"' ? slashes * 2 + 1 : slashes, '\\');
			quoted += character;
			slashes = 0;
		}
	}
	quoted.append(slashes * 2, '\\');
	return quoted + "\"";
}

// Per-worker committed-memory cap. 512 MiB by default (the harness self-test's
// memory-limit probe relies on it); --memory-limit-mb raises it for
// instrumented builds such as AddressSanitizer, whose shadow memory and
// quarantine push the larger RAW/TIFF fixtures past the default.
static const unsigned long kDefaultWorkerMemoryLimitMB = 512;
static unsigned long g_workerMemoryLimitMB = kDefaultWorkerMemoryLimitMB;

static WorkerResult launchCVEWorker(const std::string &arguments, DWORD timeout, DWORD &exitCode) {
	char executable[32768];
	const DWORD executableLength = GetModuleFileNameA(NULL, executable, sizeof(executable));
	if (!executableLength || executableLength >= sizeof(executable)) return WorkerSetupFailed;
	std::string command = quoteArgument(executable) + " " + arguments;
	HANDLE job = CreateJobObjectA(NULL, NULL);
	if (!job) return WorkerSetupFailed;
	HANDLE completionPort = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
	if (!completionPort) {
		CloseHandle(job);
		return WorkerSetupFailed;
	}
	JOBOBJECT_ASSOCIATE_COMPLETION_PORT association = {};
	association.CompletionKey = job;
	association.CompletionPort = completionPort;
	if (!SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &association, sizeof(association))) {
		CloseHandle(completionPort);
		CloseHandle(job);
		return WorkerSetupFailed;
	}
	JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
	limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
	limits.ProcessMemoryLimit = (SIZE_T)g_workerMemoryLimitMB * 1024 * 1024;
	if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
		CloseHandle(completionPort);
		CloseHandle(job);
		return WorkerSetupFailed;
	}
	STARTUPINFOA startup = {};
	startup.cb = sizeof(startup);
	PROCESS_INFORMATION process = {};
	fflush(NULL);
	if (!CreateProcessA(executable, &command[0], NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &startup, &process)) {
		CloseHandle(completionPort);
		CloseHandle(job);
		return WorkerSetupFailed;
	}
	WorkerResult result = WorkerSetupFailed;
	if (AssignProcessToJobObject(job, process.hProcess) && ResumeThread(process.hThread) != (DWORD)-1) {
		const DWORD waitResult = WaitForSingleObject(process.hProcess, timeout);
		if (waitResult == WAIT_TIMEOUT) {
			result = WorkerTimedOut;
		} else if (waitResult == WAIT_OBJECT_0 && GetExitCodeProcess(process.hProcess, &exitCode)) {
			result = exitCode == 0 ? WorkerPassed : (exitCode <= 2 ? WorkerFailed : WorkerCrashed);
		}
	}
	if (result == WorkerTimedOut || result == WorkerSetupFailed) {
		TerminateProcess(process.hProcess, 3);
		WaitForSingleObject(process.hProcess, INFINITE);
	}
	DWORD message = 0;
	ULONG_PTR completionKey = 0;
	LPOVERLAPPED overlapped = NULL;
	while (GetQueuedCompletionStatus(completionPort, &message, &completionKey, &overlapped, 0)) {
		if (message == JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT) result = WorkerResourceLimited;
	}
	CloseHandle(process.hThread);
	CloseHandle(process.hProcess);
	CloseHandle(job);
	CloseHandle(completionPort);
	return result;
}

static int runCVEHarnessSelfTest() {
	const char *probes[] = {"pass", "fail", "crash", "hang", "memory-limit", "quote"};
	const WorkerResult expected[] = {WorkerPassed, WorkerFailed, WorkerCrashed, WorkerTimedOut, WorkerResourceLimited, WorkerPassed};
	bool passed = true;
	for (size_t index = 0; index < sizeof(probes) / sizeof(probes[0]); ++index) {
		DWORD exitCode = 0;
		std::string arguments = std::string("--cve-probe ") + probes[index];
		if (strcmp(probes[index], "quote") == 0) arguments += " " + quoteArgument("C:\\fixture root\\with\"quote\\");
		const WorkerResult result = launchCVEWorker(arguments, 1000, exitCode);
		const bool matched = result == expected[index];
		printf("[%s] harness %s: result=%d exit=0x%08lX\n", matched ? "PASS" : "FAIL", probes[index], result, exitCode);
		passed = matched && passed;
	}
	char temporaryDirectory[MAX_PATH];
	char temporaryFile[MAX_PATH];
	const DWORD directoryLength = GetTempPathA(sizeof(temporaryDirectory), temporaryDirectory);
	if (!directoryLength || directoryLength >= sizeof(temporaryDirectory)
		|| !GetTempFileNameA(temporaryDirectory, "cve", 0, temporaryFile)) return 1;
	const char *filename = strrchr(temporaryFile, '\\');
	if (!filename) {
		DeleteFileA(temporaryFile);
		return 1;
	}
	CVECase prerequisiteProbe = {"harness-prerequisites", filename + 1, FIF_BMP, 0, RejectImage, false};
	const bool emptyRejected = !checkCVEPrerequisites(prerequisiteProbe, temporaryDirectory);
	const bool deleted = DeleteFileA(temporaryFile) != FALSE;
	const bool missingRejected = deleted && !checkCVEPrerequisites(prerequisiteProbe, temporaryDirectory);
	FILE *input = fopen(temporaryFile, "wb");
	if (!input) return 1;
	const bool written = fputc('B', input) != EOF;
	const bool closed = fclose(input) == 0;
	const int previouslyEnabled = FreeImage_IsPluginEnabled(FIF_BMP);
	FreeImage_SetPluginEnabled(FIF_BMP, FALSE);
	const bool disabledRejected = written && closed && !checkCVEPrerequisites(prerequisiteProbe, temporaryDirectory);
	FreeImage_SetPluginEnabled(FIF_BMP, previouslyEnabled);
	const bool cleaned = DeleteFileA(temporaryFile) != FALSE;
	const bool prerequisitesPassed = emptyRejected && missingRejected && disabledRejected && cleaned;
	printf("[%s] harness empty/missing fixture and disabled decoder\n", prerequisitesPassed ? "PASS" : "FAIL");
	passed = prerequisitesPassed && passed;
	FIBITMAP *decoded = FreeImage_Allocate(2, 2, 24);
	if (!decoded) return 1;
	prerequisiteProbe.expectation = DecodeOrReject;
	const bool acceptedDecode = checkCVEBitmap(prerequisiteProbe, decoded, "expectation-probe");
	decoded = FreeImage_Allocate(2, 2, 24);
	if (!decoded) return 1;
	prerequisiteProbe.expectation = RejectImage;
	const bool unexpectedDecodeRejected = !checkCVEBitmap(prerequisiteProbe, decoded, "expectation-probe");
	const bool acceptedRejection = checkCVEBitmap(prerequisiteProbe, NULL, "expectation-probe");
	const bool expectationsPassed = acceptedDecode && unexpectedDecodeRejected && acceptedRejection;
	printf("[%s] harness bitmap expectations\n", expectationsPassed ? "PASS" : "FAIL");
	passed = expectationsPassed && passed;
	return passed ? 0 : 1;
}
#endif

// Some input files are not distributed with the public source tree: the
// third-party POC files under POCFiles/ and the CVE-2023-4799x samples, and
// the real-world camera sample. A case that depends on one of them is
// reported as skipped when the file is absent. Cases whose inputs are
// generated in the worker never skip.
static bool fixtureFileExists(const std::string &path) {
	FILE *input = fopen(path.c_str(), "rb");
	if (!input) return false;
	fclose(input);
	return true;
}

static bool isMissingOptionalFixture(const CVECase &test, const char *root) {
	if (!test.synthetic) {
		return !fixtureFileExists(fixturePath(test, root));
	}
	const char *realWorldFile = NULL;
	if (test.synthetic == runFormatCase && test.variant == FMT_JPEG_REALWORLD) {
		realWorldFile = "realworld-pentax-k20d.jpg";
	}
	return realWorldFile && !fixtureFileExists(std::string(root) + "/" + realWorldFile);
}

static int runCVECases(const char *root, const char *selected, unsigned long timeout) {
	unsigned passed = 0;
	unsigned failed = 0;
	unsigned skipped = 0;
	for (size_t index = 0; index < sizeof(cveCases) / sizeof(cveCases[0]); ++index) {
		const CVECase &test = cveCases[index];
		if (selected && strcmp(selected, test.id) != 0) continue;
		if (isMissingOptionalFixture(test, root)) {
			printf("[SKIP] %s: input file is not distributed with the public source\n", test.id);
			++skipped;
			continue;
		}
		if (!checkCVEPrerequisites(test, root)) {
			++failed;
			continue;
		}
#ifdef WIN32
		DWORD exitCode = 0;
		const WorkerResult result = launchCVEWorker(std::string("--cve-worker ") + quoteArgument(test.id)
			+ " " + quoteArgument(root), timeout, exitCode);
		const char *status[] = {"PASS", "FAIL", "CRASH", "TIMEOUT", "HARNESS ERROR", "RESOURCE LIMIT"};
		printf("[%s] %s (exit=0x%08lX)\n", status[result], test.id, exitCode);
		if (result == WorkerPassed) ++passed; else ++failed;
#else
		printf("[FAIL] %s: isolated CVE execution currently requires Windows\n", test.id);
		++failed;
#endif
	}
	printf("CVE summary: %u passed, %u failed, %u skipped\n", passed, failed, skipped);
	return failed == 0 && passed != 0 ? 0 : 1;
}

int runCVECommandLine(int argc, char *argv[]) {
	if (argc < 2) return -1;
#ifdef WIN32
	if (strcmp(argv[1], "--cve-harness-self-test") == 0 && argc == 2) {
		g_workerMemoryLimitMB = kDefaultWorkerMemoryLimitMB;	// the memory-limit probe allocates 513 MiB
		return runCVEHarnessSelfTest();
	}
	if (strcmp(argv[1], "--cve-probe") == 0 && argc == 4 && strcmp(argv[2], "quote") == 0) {
		return strcmp(argv[3], "C:\\fixture root\\with\"quote\\") == 0 ? 0 : 1;
	}
	if (strcmp(argv[1], "--cve-probe") == 0 && argc == 3) {
		if (strcmp(argv[2], "pass") == 0) return 0;
		if (strcmp(argv[2], "fail") == 0) return 1;
		if (strcmp(argv[2], "memory-limit") == 0) {
			void *allocation = VirtualAlloc(NULL, 513 * 1024 * 1024, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
			if (allocation) VirtualFree(allocation, 0, MEM_RELEASE);
			return 0;
		}
		if (strcmp(argv[2], "crash") == 0) {
			RaiseException(EXCEPTION_ACCESS_VIOLATION, EXCEPTION_NONCONTINUABLE, 0, NULL);
			return 3;
		}
		if (strcmp(argv[2], "hang") == 0) {
			HANDLE event = CreateEventA(NULL, TRUE, FALSE, NULL);
			if (!event) return 2;
			WaitForSingleObject(event, INFINITE);
			CloseHandle(event);
		}
		return 2;
	}
#endif
	if (strcmp(argv[1], "--cve-worker") == 0 && argc == 4) {
		// Unbuffered output: when the harness kills a worker on timeout, the
		// progress it printed so far must not be lost in the CRT buffer.
		setvbuf(stdout, NULL, _IONBF, 0);
		setvbuf(stderr, NULL, _IONBF, 0);
		const CVECase *test = findCVECase(argv[2]);
		return test ? runCVEWorker(*test, argv[3]) : 2;
	}
	if (strcmp(argv[1], "--list-cves") == 0 && argc == 2) {
		for (size_t index = 0; index < sizeof(cveCases) / sizeof(cveCases[0]); ++index) {
			const CVECase &test = cveCases[index];
			const char *expectation = test.expectation == RejectImage ? "reject"
				: test.expectation == DecodeRequired ? "decode-pixels"
				: test.expectation == DecodeAny ? "decode" : "decode-or-reject";
			printf("%s %s %s flags=%d expectation=%s detect=%s entry-points=file,memory\n",
				test.id, test.fixture, FreeImage_GetFormatFromFIF(test.format), test.flags, expectation,
				test.requireExactFormat ? "exact" : "any");
		}
		return 0;
	}
	if (strcmp(argv[1], "--cves") != 0) {
		printf("Unknown test command: %s\n", argv[1]);
		return 2;
	}
	const char *root = ".";
	const char *selected = NULL;
	unsigned long timeout = 10000;
	for (int index = 2; index < argc; ++index) {
		if (index + 1 >= argc) {
			printf("Missing value for CVE option: %s\n", argv[index]);
			return 2;
		}
		const char *option = argv[index];
		const char *value = argv[++index];
		if (strcmp(option, "--fixture-root") == 0) {
			root = value;
		} else if (strcmp(option, "--cve") == 0) {
			if (!findCVECase(value)) {
				printf("Unknown CVE: %s\n", value);
				return 2;
			}
			selected = value;
		} else if (strcmp(option, "--timeout-ms") == 0) {
			char *end = NULL;
			timeout = strtoul(value, &end, 10);
			if (!value[0] || value[0] == '-' || *end || timeout == 0 || timeout > 600000) {
				printf("CVE timeout must be an integer from 1 to 600000 milliseconds\n");
				return 2;
			}
		} else if (strcmp(option, "--memory-limit-mb") == 0) {
			char *end = NULL;
			const unsigned long limit = strtoul(value, &end, 10);
			if (!value[0] || value[0] == '-' || *end || limit < 64 || limit > 65536) {
				printf("CVE worker memory limit must be an integer from 64 to 65536 MiB\n");
				return 2;
			}
#ifdef WIN32
			g_workerMemoryLimitMB = limit;
#endif
		} else {
			printf("Unknown CVE option: %s\n", option);
			return 2;
		}
	}
	return runCVECases(root, selected, timeout);
}

BOOL testCVEs() {
	return runCVECases(".", NULL, 10000) == 0;
}

