"""Windows-native security & OS primitives (zero external dependencies):
- Inter-process named mutex file lock (keyed per data directory)
- NTFS private DACL hardening (current user SID + SYSTEM only, inheritance removed)
- Windows DPAPI secret encryption/decryption (crypt32.dll)
- Windows Job Object & process-tree termination for CLI subtasks
"""
from __future__ import annotations

import base64
import contextlib
import ctypes
import hashlib
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Iterator

DPAPI_PREFIX = "dpapi:v1:"

_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
_LOCAL_LOCKS_GUARD = threading.Lock()
_LOCAL_LOCKS: dict[str, threading.RLock] = {}
_HARDENED_PATHS_GUARD = threading.Lock()
_HARDENED_PATHS: set[str] = set()

if sys.platform == "win32":
    from ctypes import wintypes as _wintypes
else:  # pragma: no cover
    _wintypes = None


def _get_local_rlock(key: str) -> threading.RLock:
    with _LOCAL_LOCKS_GUARD:
        lk = _LOCAL_LOCKS.get(key)
        if lk is None:
            lk = threading.RLock()
            _LOCAL_LOCKS[key] = lk
        return lk


# ---------------------------------------------------------------------------
# 1. Cross-Process Named Mutex Lock
# ---------------------------------------------------------------------------

_WAIT_OBJECT_0 = 0x00000000
_WAIT_ABANDONED = 0x00000080
_KERNEL32_LOCK = threading.Lock()
_KERNEL32_DLL: Any = None


def _get_kernel32() -> Any:
    global _KERNEL32_DLL
    if sys.platform != "win32":
        return None
    if _KERNEL32_DLL is not None:
        return _KERNEL32_DLL
    with _KERNEL32_LOCK:
        if _KERNEL32_DLL is not None:
            return _KERNEL32_DLL
        k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        k32.CreateMutexW.argtypes = [_wintypes.LPVOID, _wintypes.BOOL, _wintypes.LPCWSTR]
        k32.CreateMutexW.restype = _wintypes.HANDLE
        k32.WaitForSingleObject.argtypes = [_wintypes.HANDLE, _wintypes.DWORD]
        k32.WaitForSingleObject.restype = _wintypes.DWORD
        k32.ReleaseMutex.argtypes = [_wintypes.HANDLE]
        k32.ReleaseMutex.restype = _wintypes.BOOL
        k32.CloseHandle.argtypes = [_wintypes.HANDLE]
        k32.CloseHandle.restype = _wintypes.BOOL
        k32.LocalFree.argtypes = [_wintypes.HLOCAL]
        k32.LocalFree.restype = _wintypes.HLOCAL
        k32.GetCurrentProcess.argtypes = []
        k32.GetCurrentProcess.restype = _wintypes.HANDLE
        k32.CreateJobObjectW.argtypes = [_wintypes.LPVOID, _wintypes.LPCWSTR]
        k32.CreateJobObjectW.restype = _wintypes.HANDLE
        k32.SetInformationJobObject.argtypes = [
            _wintypes.HANDLE,
            ctypes.c_int,
            _wintypes.LPVOID,
            _wintypes.DWORD,
        ]
        k32.SetInformationJobObject.restype = _wintypes.BOOL
        k32.AssignProcessToJobObject.argtypes = [_wintypes.HANDLE, _wintypes.HANDLE]
        k32.AssignProcessToJobObject.restype = _wintypes.BOOL
        k32.TerminateJobObject.argtypes = [_wintypes.HANDLE, _wintypes.UINT]
        k32.TerminateJobObject.restype = _wintypes.BOOL
        _KERNEL32_DLL = k32
        return _KERNEL32_DLL


@contextlib.contextmanager
def interprocess_file_lock(
    scope_path: str | Path,
    timeout_sec: float = 5.0,
    *,
    fail_open: bool = False,
) -> Iterator[None]:
    """Acquire both an in-process RLock and a Windows Named Mutex scoped to scope_path."""
    norm = os.path.normcase(os.path.normpath(str(scope_path)))
    digest = hashlib.sha256(norm.encode("utf-8", errors="replace")).hexdigest()[:24]
    rlock = _get_local_rlock(digest)

    with rlock:
        if sys.platform != "win32":
            yield
            return
        k32 = _get_kernel32()
        if k32 is None:
            yield
            return
        mutex_name = f"Local\\AntigravityIMLock_{digest}"
        handle = k32.CreateMutexW(None, False, mutex_name)
        if not handle:
            if fail_open:
                yield
                return
            err_code = ctypes.get_last_error()
            raise OSError(f"CreateMutexW failed for {mutex_name} (winerr={err_code})")
        acquired = False
        try:
            wait_ms = max(100, int(float(timeout_sec) * 1000))
            res = int(k32.WaitForSingleObject(handle, wait_ms))
            acquired = res in (_WAIT_OBJECT_0, _WAIT_ABANDONED)
            if not acquired and not fail_open:
                raise TimeoutError(
                    f"Timed out acquiring interprocess lock for {scope_path} (wait_result=0x{res:X})"
                )
            yield
        finally:
            if acquired:
                try:
                    k32.ReleaseMutex(handle)
                except Exception:
                    pass
            try:
                k32.CloseHandle(handle)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# 2. NTFS ACL Hardening (Current User SID + SYSTEM only, protected DACL)
# ---------------------------------------------------------------------------

_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_SDDL_REVISION_1 = 1
_SE_FILE_OBJECT = 1
_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000

_ADVAPI32_LOCK = threading.Lock()
_ADVAPI32_DLL: Any = None
_CURRENT_USER_SID: str | None = None


def _get_advapi32() -> Any:
    global _ADVAPI32_DLL
    if sys.platform != "win32":
        return None
    if _ADVAPI32_DLL is not None:
        return _ADVAPI32_DLL
    with _ADVAPI32_LOCK:
        if _ADVAPI32_DLL is not None:
            return _ADVAPI32_DLL
        adv = ctypes.WinDLL("advapi32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        adv.OpenProcessToken.argtypes = [_wintypes.HANDLE, _wintypes.DWORD, ctypes.POINTER(_wintypes.HANDLE)]
        adv.OpenProcessToken.restype = _wintypes.BOOL
        adv.GetTokenInformation.argtypes = [
            _wintypes.HANDLE,
            ctypes.c_int,
            _wintypes.LPVOID,
            _wintypes.DWORD,
            ctypes.POINTER(_wintypes.DWORD),
        ]
        adv.GetTokenInformation.restype = _wintypes.BOOL
        adv.ConvertSidToStringSidW.argtypes = [_wintypes.LPVOID, ctypes.POINTER(ctypes.c_void_p)]
        adv.ConvertSidToStringSidW.restype = _wintypes.BOOL
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            _wintypes.LPCWSTR,
            _wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(_wintypes.ULONG),
        ]
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = _wintypes.BOOL
        adv.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_wintypes.BOOL),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(_wintypes.BOOL),
        ]
        adv.GetSecurityDescriptorDacl.restype = _wintypes.BOOL
        adv.SetNamedSecurityInfoW.argtypes = [
            _wintypes.LPWSTR,
            ctypes.c_int,
            _wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        adv.SetNamedSecurityInfoW.restype = _wintypes.DWORD
        _ADVAPI32_DLL = adv
        return _ADVAPI32_DLL


def get_current_user_sid() -> str:
    """Return the current Windows user SID string (e.g. 'S-1-5-21-...'), or empty string on failure."""
    global _CURRENT_USER_SID
    if _CURRENT_USER_SID is not None:
        return _CURRENT_USER_SID
    if sys.platform != "win32":
        _CURRENT_USER_SID = ""
        return ""
    k32 = _get_kernel32()
    adv = _get_advapi32()
    if k32 is None or adv is None:
        return ""
    h_tok = _wintypes.HANDLE()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(h_tok)):
        return ""
    try:
        needed = _wintypes.DWORD(0)
        adv.GetTokenInformation(h_tok, _TOKEN_USER, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            return ""
        buf = ctypes.create_string_buffer(needed.value)
        if not adv.GetTokenInformation(h_tok, _TOKEN_USER, buf, needed.value, ctypes.byref(needed)):
            return ""
        # TOKEN_USER starts with SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; }
        sid_ptr = ctypes.c_void_p.from_buffer_copy(buf.raw[: ctypes.sizeof(ctypes.c_void_p)])
        str_ptr = ctypes.c_void_p()
        if not adv.ConvertSidToStringSidW(sid_ptr, ctypes.byref(str_ptr)):
            return ""
        try:
            sid_str = ctypes.wstring_at(str_ptr.value)
            _CURRENT_USER_SID = sid_str
            return sid_str
        finally:
            k32.LocalFree(str_ptr)
    except Exception:
        return ""
    finally:
        k32.CloseHandle(h_tok)


def harden_private_path_acl(
    path: Path,
    *,
    is_dir: bool | None = None,
    force: bool = False,
    cache: bool = True,
) -> bool:
    """Restrict NTFS DACL on a private directory or credential file to current user SID + SYSTEM only."""
    if sys.platform != "win32":
        return False
    norm_key = os.path.normcase(os.path.normpath(str(path)))
    if not force and cache:
        with _HARDENED_PATHS_GUARD:
            if norm_key in _HARDENED_PATHS:
                return True
    if not path.exists():
        return False
    sid = get_current_user_sid()
    if not sid:
        return False
    k32 = _get_kernel32()
    adv = _get_advapi32()
    if k32 is None or adv is None:
        return False

    target_is_dir = path.is_dir() if is_dir is None else bool(is_dir)
    flags = "OICI" if target_is_dir else ""
    sddl = f"D:P(A;{flags};FA;;;{sid})(A;{flags};FA;;;SY)"

    p_sd = ctypes.c_void_p()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl,
        _SDDL_REVISION_1,
        ctypes.byref(p_sd),
        None,
    ):
        return False
    try:
        dacl_present = _wintypes.BOOL(False)
        dacl_defaulted = _wintypes.BOOL(False)
        p_dacl = ctypes.c_void_p()
        if not adv.GetSecurityDescriptorDacl(
            p_sd,
            ctypes.byref(dacl_present),
            ctypes.byref(p_dacl),
            ctypes.byref(dacl_defaulted),
        ):
            return False
        if not dacl_present.value:
            return False
        err = int(
            adv.SetNamedSecurityInfoW(
                str(path),
                _SE_FILE_OBJECT,
                _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                p_dacl,
                None,
            )
        )
        if err == 0:
            if cache:
                with _HARDENED_PATHS_GUARD:
                    _HARDENED_PATHS.add(norm_key)
            return True
        return False
    except Exception:
        return False
    finally:
        k32.LocalFree(p_sd)


# ---------------------------------------------------------------------------
# 3. Windows DPAPI Secret Encryption (crypt32.dll)
# ---------------------------------------------------------------------------

_CRYPTPROTECT_UI_FORBIDDEN = 0x01
_CRYPT32_LOCK = threading.Lock()
_CRYPT32_DLL: Any = None
_DPAPI_TLS = threading.local()


def get_last_dpapi_error() -> int:
    """Return the last Win32 GetLastError() code captured by protect_secret_dpapi on this thread (0 if none)."""
    return int(getattr(_DPAPI_TLS, "last_error", 0) or 0)


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_uint32),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _get_crypt32() -> Any:
    global _CRYPT32_DLL
    if sys.platform != "win32":
        return None
    if _CRYPT32_DLL is not None:
        return _CRYPT32_DLL
    with _CRYPT32_LOCK:
        if _CRYPT32_DLL is not None:
            return _CRYPT32_DLL
        c32 = ctypes.WinDLL("crypt32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        c32.CryptProtectData.argtypes = [
            ctypes.POINTER(_DATA_BLOB),
            _wintypes.LPCWSTR,
            ctypes.POINTER(_DATA_BLOB),
            ctypes.c_void_p,
            ctypes.c_void_p,
            _wintypes.DWORD,
            ctypes.POINTER(_DATA_BLOB),
        ]
        c32.CryptProtectData.restype = _wintypes.BOOL
        c32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(_DATA_BLOB),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(_DATA_BLOB),
            ctypes.c_void_p,
            ctypes.c_void_p,
            _wintypes.DWORD,
            ctypes.POINTER(_DATA_BLOB),
        ]
        c32.CryptUnprotectData.restype = _wintypes.BOOL
        _CRYPT32_DLL = c32
        return _CRYPT32_DLL


def protect_secret_dpapi(plaintext: str) -> str:
    """Encrypt a non-empty secret string with Windows DPAPI (current user scope).

    Returns `'dpapi:v1:<base64>'`, or original string if empty / non-Windows / already protected.
    On Windows failure, captures Win32 GetLastError() into thread-local storage retrievable via get_last_dpapi_error().
    """
    _DPAPI_TLS.last_error = 0
    raw = str(plaintext or "")
    if not raw or raw.startswith(DPAPI_PREFIX) or sys.platform != "win32":
        return raw
    c32 = _get_crypt32()
    k32 = _get_kernel32()
    if c32 is None or k32 is None:
        _DPAPI_TLS.last_error = int(ctypes.get_last_error() or 0)
        return raw
    data = raw.encode("utf-8")
    in_buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    in_blob = _DATA_BLOB(len(data), in_buf)
    out_blob = _DATA_BLOB()
    ctypes.set_last_error(0)
    ok = c32.CryptProtectData(
        ctypes.byref(in_blob),
        "AntigravityIMNotifierSecret",
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok or not out_blob.pbData or out_blob.cbData == 0:
        err_code = int(ctypes.get_last_error() or 0)
        _DPAPI_TLS.last_error = err_code
        if out_blob.pbData:
            try:
                k32.LocalFree(out_blob.pbData)
            except Exception:
                pass
        return raw
    try:
        enc_bytes = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return DPAPI_PREFIX + base64.b64encode(enc_bytes).decode("ascii")
    finally:
        k32.LocalFree(out_blob.pbData)


def unprotect_secret_dpapi(stored: str) -> str:
    """Decrypt a `'dpapi:v1:...'` value back to plaintext; returns legacy plaintext values unchanged."""
    raw = str(stored or "")
    if not raw or not raw.startswith(DPAPI_PREFIX):
        return raw
    if sys.platform != "win32":
        return ""
    c32 = _get_crypt32()
    k32 = _get_kernel32()
    if c32 is None or k32 is None:
        return ""
    try:
        enc_bytes = base64.b64decode(raw[len(DPAPI_PREFIX) :].encode("ascii"), validate=True)
    except Exception:
        return ""
    if not enc_bytes:
        return ""
    in_buf = (ctypes.c_ubyte * len(enc_bytes)).from_buffer_copy(enc_bytes)
    in_blob = _DATA_BLOB(len(enc_bytes), in_buf)
    out_blob = _DATA_BLOB()
    ok = c32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok or not out_blob.pbData:
        return ""
    try:
        plain = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return plain.decode("utf-8", errors="replace")
    finally:
        k32.LocalFree(out_blob.pbData)


# ---------------------------------------------------------------------------
# 4. Windows Job Object & Process Tree Cleanup (for CLI subtasks)
# ---------------------------------------------------------------------------

_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def assign_process_to_kill_job(proc: subprocess.Popen[Any]) -> int:
    """Attach proc to an anonymous Windows Job Object with KILL_ON_JOB_CLOSE. Returns job handle or 0."""
    if sys.platform != "win32":
        return 0
    k32 = _get_kernel32()
    if k32 is None:
        return 0
    proc_handle = getattr(proc, "_handle", None)
    if not isinstance(proc_handle, int) or proc_handle <= 0:
        return 0
    h_job = k32.CreateJobObjectW(None, None)
    if not h_job:
        return 0
    try:
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok_set = k32.SetInformationJobObject(
            h_job,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok_set:
            k32.CloseHandle(h_job)
            return 0
        ok_assign = k32.AssignProcessToJobObject(h_job, int(proc_handle))
        if not ok_assign:
            k32.CloseHandle(h_job)
            return 0
        return int(h_job)
    except Exception:
        try:
            k32.CloseHandle(h_job)
        except Exception:
            pass
        return 0


def close_job_handle(job_handle: int) -> None:
    if not job_handle or sys.platform != "win32":
        return
    k32 = _get_kernel32()
    if k32 is not None:
        try:
            k32.CloseHandle(int(job_handle))
        except Exception:
            pass


def terminate_process_tree(proc: subprocess.Popen[Any], job_handle: int = 0) -> None:
    """Kill proc and its entire child process tree (via Job Object, taskkill /T /F, and proc.kill)."""
    if sys.platform == "win32":
        k32 = _get_kernel32()
        if job_handle and k32 is not None:
            try:
                if k32.TerminateJobObject(int(job_handle), 1):
                    return
            except Exception:
                pass
        pid = getattr(proc, "pid", None)
        if isinstance(pid, int) and pid > 0:
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    timeout=5,
                )
            except Exception:
                pass
    try:
        proc.kill()
    except OSError:
        pass
