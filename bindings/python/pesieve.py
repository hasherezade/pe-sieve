#!/usr/bin/env python3
# Requires Python 3.9+

import ctypes
import os

PESIEVE_MIN_VER = 0x040200 # minimal version of the PE-sieve DLL to work with this wrapper
PESIEVE_MAX_VER = 0x040200 # maximal version of the PE-sieve DLL to work with this wrapper

ERROR_SCAN_FAILURE = 0xFFFFFFFF  # DWORD in t_report
MAX_PATH =  260

def version_to_str(version_val):
    major = (version_val >> 24) & 0xFF
    minor = (version_val >> 16) & 0xFF
    patch = (version_val >> 8) & 0xFF
    build = version_val & 0xFF
    return f"{major}.{minor}.{patch}.{build}"

###

class t_output_filter(ctypes.c_int):
	OUT_FULL = 0
	OUT_NO_DUMPS = 1
	OUT_NO_DIR = 2
	OUT_FILTERS_COUNT = 3

class t_shellc_mode(ctypes.c_int):
	SHELLC_NONE = 0
	SHELLC_PATTERNS = 1
	SHELLC_STATS = 2
	SHELLC_PATTERNS_OR_STATS = 3
	SHELLC_PATTERNS_AND_STATS = 4
	SHELLC_COUNT = 5

class t_obfusc_mode(ctypes.c_int):
	OBFUSC_NONE = 0
	OBFUSC_STRONG_ENC = 1
	OBFUSC_WEAK_ENC = 2
	OBFUSC_ANY = 3
	OBFUSC_COUNT = 4

class t_imprec_mode(ctypes.c_int):
	PE_IMPREC_NONE = 0
	PE_IMPREC_AUTO = 1
	PE_IMPREC_UNERASE = 2
	PE_IMPREC_REBUILD0 = 3
	PE_IMPREC_REBUILD1 = 4
	PE_IMPREC_REBUILD2 = 5
	PE_IMPREC_MODES_COUNT = 6

class t_dump_mode(ctypes.c_int):
	PE_DUMP_AUTO = 0
	PE_DUMP_VIRTUAL = 1
	PE_DUMP_UNMAP = 2
	PE_DUMP_REALIGN = 3
	PE_DUMP_MODES_COUNT = 4

class t_iat_scan_mode(ctypes.c_int):
	PE_IATS_NONE = 0
	PE_IATS_CLEAN_SYS_FILTERED = 1
	PE_IATS_ALL_SYS_FILTERED = 2
	PE_IATS_UNFILTERED = 3
	PE_IATS_MODES_COUNT = 4

class t_dotnet_policy(ctypes.c_int):
	PE_DNET_NONE = 0
	PE_DNET_SKIP_MAPPING = 1
	PE_DNET_SKIP_SHC = 2
	PE_DNET_SKIP_HOOKS = 3
	PE_DNET_SKIP_ALL = 4
	PE_DNET_COUNT = 5

class t_data_scan_mode(ctypes.c_int):
	PE_DATA_NO_SCAN = 0
	PE_DATA_SCAN_DOTNET = 1
	PE_DATA_SCAN_NO_DEP = 2
	PE_DATA_SCAN_ALWAYS = 3
	PE_DATA_SCAN_INACCESSIBLE = 4
	PE_DATA_SCAN_INACCESSIBLE_ONLY = 5
	PE_DATA_COUNT = 6

class t_json_level(ctypes.c_int):
	JSON_BASIC = 0
	JSON_DETAILS = 1
	JSON_DETAILS2 = 2
	JSON_LVL_COUNT = 3

class t_results_filter(ctypes.c_int):
	SHOW_NONE = 0
	SHOW_ERRORS = 1
	SHOW_NOT_SUSPICIOUS = 2
	SHOW_SUSPICIOUS = 4
	SHOW_SUSPICIOUS_AND_ERRORS = 5
	SHOW_SUCCESSFUL_ONLY = 6
	SHOW_ALL = 7

class t_report_type(ctypes.c_int):
	REPORT_NONE = 0
	REPORT_SCANNED = 1
	REPORT_DUMPED = 2
	REPORT_ALL = 3

class PARAM_STRING(ctypes.Structure):
	_fields_ = [
		('length', ctypes.c_ulong),
		('buffer', ctypes.c_char_p)
	]

class t_params(ctypes.Structure):
	_fields_ = [
		('pid', ctypes.c_ulong),
		('dotnet_policy', t_dotnet_policy),
		('imprec_mode', t_imprec_mode),
		('quiet', ctypes.c_bool),
		('out_filter', t_output_filter),
		('no_hooks', ctypes.c_bool),
		('shellcode', t_shellc_mode),
		('obfuscated', t_obfusc_mode),
		('threads', ctypes.c_bool),
		('iat', t_iat_scan_mode),
		('data', t_data_scan_mode),
		('minidump', ctypes.c_bool),
		('rebase', ctypes.c_bool),
		('dump_mode', t_dump_mode),
		('json_output', ctypes.c_bool),
		('make_reflection', ctypes.c_bool),
		('use_cache', ctypes.c_bool),
		('download_symbols', ctypes.c_bool),
		('json_lvl', t_json_level),
		('results_filter', t_results_filter),
		('output_dir', ctypes.c_char * (MAX_PATH + 1)),
		('modules_ignored', PARAM_STRING),
		('pattern_file', PARAM_STRING)
	]

class t_report(ctypes.Structure):
	_fields_ = [
		('pid', ctypes.c_ulong),
		('is_managed', ctypes.c_bool),
		('is_64bit', ctypes.c_bool),
		('is_reflection', ctypes.c_bool),
		('scanned', ctypes.c_ulong),
		('suspicious', ctypes.c_ulong),
		('replaced', ctypes.c_ulong),
		('hdr_mod', ctypes.c_ulong),
		('unreachable_file', ctypes.c_ulong),
		('patched', ctypes.c_ulong),
		('iat_hooked', ctypes.c_ulong),
		('implanted', ctypes.c_ulong),
		('implanted_pe', ctypes.c_ulong),
		('implanted_shc', ctypes.c_ulong),
		('other', ctypes.c_ulong),
		('skipped', ctypes.c_ulong),
		('errors', ctypes.c_ulong)
	]

lib = None
PESieve_version = None

def init():
	global lib
	global PESieve_version
	ptr_size = ctypes.sizeof(ctypes.c_voidp)
	if ptr_size == 4:
		pesieve_dll = "pe-sieve32.dll"
	else:
		pesieve_dll = "pe-sieve64.dll"

	try:
		pesieve_path = os.path.abspath(os.getcwd()) + os.path.sep + pesieve_dll
		candidate = ctypes.cdll.LoadLibrary(pesieve_path)
	except FileNotFoundError:
		if 'PESIEVE_DIR' in os.environ:
			pesieve_path = os.environ.get('PESIEVE_DIR') + os.path.sep + pesieve_dll
			candidate = ctypes.cdll.LoadLibrary(pesieve_path)
		else:
			raise

	version = ctypes.c_uint32.in_dll(candidate, "PESieve_version").value
	if (version < PESIEVE_MIN_VER or version > PESIEVE_MAX_VER):
		dll_version_str = version_to_str(version)
		exception_msg = f"Version mismatch: the PE-sieve.dll version ({dll_version_str}) doesn't match the bindings version"
		raise RuntimeError(exception_msg)

	candidate.PESieve_scan.argtypes = [ctypes.POINTER(t_params)]
	candidate.PESieve_scan.restype = t_report

	candidate.PESieve_scan_ex.argtypes = [
		ctypes.POINTER(t_params),
		t_report_type,
		ctypes.c_char_p,
		ctypes.c_size_t,
		ctypes.POINTER(ctypes.c_size_t),
	]
	candidate.PESieve_scan_ex.restype = t_report

	candidate.PESieve_help.argtypes = []
	candidate.PESieve_help.restype = None

	# Publish only a validated DLL with complete ctypes prototypes.
	PESieve_version = version
	lib = candidate

def PESieve_help():
	if not lib:
		init()
	lib.PESieve_help()

def PESieve_scan(params: t_params) -> t_report:
    if not lib:
        init()
    if not isinstance(params, t_params):
        raise TypeError("params must be t_params")

    return lib.PESieve_scan(ctypes.byref(params))

def PESieve_scan_ex(params: t_params, rtype: t_report_type, buf_size: int) -> tuple[t_report, str, int]:
    if not lib:
        init()
    if not isinstance(params, t_params):
        raise TypeError("params must be t_params")
    if buf_size < 0:
        raise ValueError("buf_size must be >= 0")

    out_size = ctypes.c_size_t(0)

    if buf_size > 0:
        json_buf = ctypes.create_string_buffer(buf_size)
        report = lib.PESieve_scan_ex(
            ctypes.byref(params),
            rtype,
            ctypes.cast(json_buf, ctypes.c_char_p),
            ctypes.c_size_t(buf_size),
            ctypes.byref(out_size)
        )
        json_str = json_buf.value.decode("utf-8", errors="replace")
    else:
        report = lib.PESieve_scan_ex(
            ctypes.byref(params),
            rtype,
            None,
            ctypes.c_size_t(0),
            ctypes.byref(out_size)
        )
        json_str = ""

    return (report, json_str, out_size.value)

def PESieve_scan_ex_auto(params: t_params, rtype: t_report_type, *, buf_size: int = 4 * 1024 * 1024):
    """Scan once. Raise BufferError if the report including its NUL exceeds buf_size.

    A second DLL call would scan again and could repeat dump side effects.
    The exception keeps the results of the finished scan: report, partial_json, needed.
    Use PESieve_scan_ex for explicit size queries or partial output.
    """
    if buf_size <= 0:
        raise ValueError("buf_size must be positive")
    report, json_str, needed = PESieve_scan_ex(params, rtype, buf_size)
    if needed > buf_size:
        err = BufferError(f"PE-sieve report needs {needed} bytes, got {buf_size}. "
                          "The scan already ran. Increase buf_size for a new scan.")
        # do not lose the results of the finished scan:
        err.report = report
        err.partial_json = json_str
        err.needed = needed
        raise err
    return report, json_str
