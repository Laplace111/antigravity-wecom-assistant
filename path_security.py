"""Unified Windows/cross-platform path security, canonicalization, and Known Folder helpers."""
from __future__ import annotations

import ctypes
import os
import re
import sys
from pathlib import Path

_CONV_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_WINDOWS_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
    }
)

SENSITIVE_FILENAMES: frozenset[str] = frozenset(
    {
        ".env",
        "id_rsa",
        "id_ed25519",
        "id_dsa",
        "id_ecdsa",
        "authorized_keys",
        "known_hosts",
        "credentials.json",
        "secrets.json",
        "secret.json",
        "token.json",
        "oauth_creds.json",
        "bridge_token",
        "hooks.json",
        "mcp_config.json",
        "kubeconfig",
        "terraform.tfstate",
        "terraform.tfstate.backup",
        ".npmrc",
        ".netrc",
        ".pypirc",
        ".git-credentials",
        "login data",
        "cookies",
        "cookies.sqlite",
        "local state",
        "web data",
        "key4.db",
        "logins.json",
        "ls_session.json",
    }
)

_SAFE_ENV_TEMPLATES: frozenset[str] = frozenset(
    {
        ".env.example",
        ".env.sample",
        ".env.template",
        "example.env",
        "sample.env",
        "template.env",
    }
)

SENSITIVE_EXTS: frozenset[str] = frozenset(
    {
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".kdbx",
        ".jks",
        ".keystore",
        ".ppk",
        ".ovpn",
    }
)

SENSITIVE_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        ".azure",
        ".gcloud",
        ".system_generated",
    }
)

_SENSITIVE_DIR_PAIRS: frozenset[tuple[str, str]] = frozenset(
    {
        (".config", "gcloud"),
        ("microsoft", "credentials"),
        ("microsoft", "protect"),
        ("microsoft", "vault"),
    }
)


def strip_windows_trailing_dots_spaces(name: str) -> str:
    """Strip trailing spaces and dots that Windows NTFS silently ignores on lookup."""
    return (name or "").rstrip(" .")


def has_unsafe_windows_path_syntax(raw_path: str | Path) -> str | None:
    """Reject Windows device/extended prefixes, UNC shares, reserved device names, control chars, and NTFS ADS BEFORE any FS syscall."""
    if raw_path is None:
        return "空路径"
    s = str(raw_path)
    if not s.strip():
        return "空路径"
    if "\x00" in s or any(ord(ch) < 32 for ch in s):
        return "包含控制字符"

    # Normalize mixed slashes BEFORE prefix checks so `\/host\share` and `/\.\CON` never slip through to Win32 syscalls
    lead_norm = s.lstrip().replace("/", "\\")
    if lead_norm.startswith(("\\\\?\\", "\\\\.\\", "\\??\\")):
        return "Windows 扩展或设备路径前缀"
    if lead_norm.startswith("\\\\"):
        return "UNC 网络共享路径"

    # NTFS Alternate Data Streams (e.g. .env::$DATA or C:\foo\bar:stream)
    rest = lead_norm[2:] if _DRIVE_PREFIX_RE.match(lead_norm) else lead_norm
    if ":" in rest:
        return "NTFS 备用数据流 (ADS) 路径"

    # Legacy Windows reserved DOS device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9, with or without extension)
    for seg in rest.split("\\"):
        if not seg or seg in (".", ".."):
            continue
        canon = strip_windows_trailing_dots_spaces(seg)
        if not canon:
            continue
        stem = canon.split(".", 1)[0].strip().upper()
        if stem in _WINDOWS_RESERVED_DEVICE_NAMES:
            return f"Windows 保留设备名路径 ({stem})"

    return None


def safe_resolve_path(raw_path: str | Path) -> Path | None:
    """Fail-closed path resolution that rejects unsafe Windows prefixes, UNC, ADS, and resolution errors."""
    if has_unsafe_windows_path_syntax(raw_path) is not None:
        return None
    try:
        resolved = Path(raw_path).expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    res_str = str(resolved)
    if has_unsafe_windows_path_syntax(res_str) is not None:
        return None
    return resolved


def is_within_root(path: Path | str, root: Path | str) -> bool:
    """Fail-closed case-insensitive containment check on resolved paths."""
    p = safe_resolve_path(path)
    r = safe_resolve_path(root)
    if p is None or r is None:
        return False
    norm_p = os.path.normcase(os.path.normpath(str(p)))
    norm_r = os.path.normcase(os.path.normpath(str(r)))
    if norm_p == norm_r:
        return True
    prefix = norm_r if norm_r.endswith(os.sep) else (norm_r + os.sep)
    return norm_p.startswith(prefix)


def safe_brain_conv_dir(conv_id: str, brain_dir: Path) -> Path | None:
    """Strictly validate conv_id and return a direct child directory inside brain_dir (no traversal)."""
    cid = (conv_id or "").strip()
    if not cid or cid in (".", "..") or not _CONV_ID_RE.fullmatch(cid):
        return None
    root = safe_resolve_path(brain_dir)
    if root is None:
        return None
    cand = safe_resolve_path(root / cid)
    if cand is None:
        return None
    if not is_within_root(cand, root):
        return None
    if os.path.normcase(str(cand.parent)) != os.path.normcase(str(root)):
        return None
    return cand


def _check_sensitive_basename(raw_name: str) -> str | None:
    canon = strip_windows_trailing_dots_spaces(raw_name)
    if not canon:
        return None
    name_low = canon.lower()
    ext_low = Path(canon).suffix.lower()

    if name_low in SENSITIVE_FILENAMES:
        return f"敏感配置文件 ({canon})"
    if name_low.startswith("terraform.tfstate"):
        return f"敏感状态文件 ({canon})"
    if (name_low.startswith(".env.") or name_low.endswith(".env")) and name_low not in _SAFE_ENV_TEMPLATES:
        return f"环境变量密钥文件 ({canon})"
    if ext_low in SENSITIVE_EXTS:
        return f"私钥/证书/密码库文件 ({canon})"
    return None


def is_sensitive_file_path(
    path: Path | str,
    *,
    data_dir: Path,
    gemini_config_dir: Path,
) -> str | None:
    """Return a block reason if sending this path could leak secrets or abuse unsafe Windows path syntax."""
    unsafe = has_unsafe_windows_path_syntax(path)
    if unsafe is not None:
        return f"不安全路径格式 ({unsafe})"

    # Check raw basename BEFORE resolve() too (in case trailing dot/space is altered on non-existent paths)
    raw_tail = str(path).replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]
    raw_hit = _check_sensitive_basename(raw_tail)
    if raw_hit:
        return raw_hit

    resolved = safe_resolve_path(path)
    if resolved is None:
        return "无法安全解析的路径"

    # 1. Protect our own notifier data/ directory
    if is_within_root(resolved, data_dir):
        return f"推送助手内部数据/凭证文件 ({resolved.name})"

    # 2. Protect ~/.gemini/config
    if is_within_root(resolved, gemini_config_dir):
        return f"Antigravity 全局配置目录文件 ({resolved.name})"

    # 3. Protect ~/.gemini/antigravity/mcp_config.json and cloud/Windows credential roots
    home_res = safe_resolve_path(Path.home())
    if home_res is not None:
        mcp_cfg = home_res / ".gemini" / "antigravity" / "mcp_config.json"
        if is_within_root(resolved, mcp_cfg):
            return f"Antigravity MCP 配置文件 ({resolved.name})"

    appdata = os.environ.get("APPDATA", "").strip()
    if appdata:
        for sub, label in (
            (Path(appdata) / "gcloud", "Google Cloud 凭证目录"),
            (Path(appdata) / "Microsoft" / "Credentials", "Windows 凭证库目录"),
            (Path(appdata) / "Microsoft" / "Protect", "Windows DPAPI 密钥目录"),
            (Path(appdata) / "Microsoft" / "Vault", "Windows Vault 目录"),
        ):
            if is_within_root(resolved, sub):
                return f"{label} ({resolved.name})"

    localappdata = os.environ.get("LOCALAPPDATA", "").strip()
    if localappdata:
        for sub, label in (
            (Path(localappdata) / "Microsoft" / "Credentials", "Windows 凭证库目录"),
            (Path(localappdata) / "Microsoft" / "Vault", "Windows Vault 目录"),
        ):
            if is_within_root(resolved, sub):
                return f"{label} ({resolved.name})"

    # 4. Canonical filename & extension blacklists
    name_hit = _check_sensitive_basename(resolved.name)
    if name_hit:
        return name_hit

    # 5. Sensitive directory components & consecutive pairs
    norm_parts = [strip_windows_trailing_dots_spaces(part).lower() for part in resolved.parts]
    for orig_part, part_low in zip(resolved.parts, norm_parts):
        if part_low in SENSITIVE_DIR_NAMES:
            return f"系统密钥/内部目录文件 ({orig_part}/{resolved.name})"
    for idx in range(len(norm_parts) - 1):
        pair = (norm_parts[idx], norm_parts[idx + 1])
        if pair in _SENSITIVE_DIR_PAIRS:
            return f"系统凭证目录文件 ({resolved.parts[idx]}/{resolved.parts[idx + 1]}/{resolved.name})"

    return None


def is_safe_inbound_save_dir_path(
    target_dir: Path | str,
    *,
    app_dir: Path,
    data_dir: Path | None = None,
    gemini_config_dir: Path | None = None,
) -> tuple[bool, str]:
    """Validate target_dir for saving inbound WeCom files (blocks APP_DIR, system, startup, credential, UNC/ADS dirs)."""
    raw = str(target_dir or "").strip()
    if not raw:
        return False, "保存目录不能为空"

    unsafe = has_unsafe_windows_path_syntax(raw)
    if unsafe is not None:
        return False, f"禁止使用不安全的目录路径格式（{unsafe}）"

    p = safe_resolve_path(raw)
    if p is None:
        return False, "无效或无法解析的目录路径"
    if p.exists() and not p.is_dir():
        return False, f"目标路径不是文件夹：{p}"

    norm_parts = [strip_windows_trailing_dots_spaces(part).lower() for part in p.parts]
    for bad in SENSITIVE_DIR_NAMES:
        if bad in norm_parts:
            return False, f"禁止保存到敏感凭证目录（{bad}）"
    for idx in range(len(norm_parts) - 1):
        if (norm_parts[idx], norm_parts[idx + 1]) in _SENSITIVE_DIR_PAIRS:
            return False, f"禁止保存到系统凭证目录（{p.parts[idx]}/{p.parts[idx + 1]}）"

    home = Path.home()
    gem_cfg = gemini_config_dir if gemini_config_dir is not None else (home / ".gemini" / "config")
    blocked_roots: list[tuple[Path, str]] = [
        (app_dir, "推送助手程序目录"),
        (home / ".gemini", "Gemini 配置与内部数据目录"),
        (gem_cfg, "Gemini 配置目录"),
        (home / ".gemini" / "antigravity", "Antigravity 内部数据目录"),
    ]
    if data_dir is not None:
        blocked_roots.append((data_dir, "推送助手内部数据目录"))

    appdata = os.environ.get("APPDATA", "").strip()
    if appdata:
        blocked_roots.append(
            (Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup", "Windows 开机自启目录")
        )
        blocked_roots.append(
            (Path(appdata) / "Microsoft" / "Windows" / "SendTo", "Windows 发送到目录")
        )
        blocked_roots.append((Path(appdata) / "gcloud", "Google Cloud 凭证目录"))

    windir = os.environ.get("WINDIR") or os.environ.get("SystemRoot") or r"C:\Windows"
    blocked_roots.append((Path(windir), "Windows 系统目录"))
    for env_key, label in (
        ("ProgramFiles", "Program Files 目录"),
        ("ProgramFiles(x86)", "Program Files (x86) 目录"),
        ("ProgramData", "ProgramData 系统目录"),
    ):
        val = os.environ.get(env_key, "").strip()
        if val:
            blocked_roots.append((Path(val), label))

    for root_path, label in blocked_roots:
        if is_within_root(p, root_path):
            return False, f"禁止保存到{label}（{p}）"

    return True, str(p)


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def _parse_guid(guid_str: str) -> _GUID:
    import uuid as _uuid

    u = _uuid.UUID(guid_str)
    b = u.bytes_le
    data1 = int.from_bytes(b[0:4], "little")
    data2 = int.from_bytes(b[4:6], "little")
    data3 = int.from_bytes(b[6:8], "little")
    data4 = (ctypes.c_ubyte * 8)(*b[8:16])
    return _GUID(data1, data2, data3, data4)


_FOLDERID_DESKTOP = "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}"
_FOLDERID_DOWNLOADS = "{374DE290-123F-4565-9164-39C4925E467B}"
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800


def get_windows_known_folder(folder_guid: str) -> Path | None:
    """Query Windows SHGetKnownFolderPath (handles OneDrive-redirected Desktop/Downloads cleanly)."""
    if sys.platform != "win32":
        return None
    try:
        shell32 = ctypes.WinDLL("shell32.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        ole32 = ctypes.WinDLL("ole32.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        shell32.SHGetKnownFolderPath.argtypes = [
            ctypes.POINTER(_GUID),
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        shell32.SHGetKnownFolderPath.restype = ctypes.c_long
        ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        ole32.CoTaskMemFree.restype = None

        rfid = _parse_guid(folder_guid)
        p_path = ctypes.c_void_p()
        hr = shell32.SHGetKnownFolderPath(ctypes.byref(rfid), 0, None, ctypes.byref(p_path))
        if hr != 0 or not p_path.value:
            return None
        try:
            raw = ctypes.wstring_at(p_path.value)
            if raw and has_unsafe_windows_path_syntax(raw) is None:
                return Path(raw)
            return None
        finally:
            ole32.CoTaskMemFree(p_path)
    except Exception:
        return None


def get_windows_desktop_dir() -> Path:
    """Return the user's real Desktop directory (supports OneDrive Known Folder redirection)."""
    known = get_windows_known_folder(_FOLDERID_DESKTOP)
    if known is not None and known.exists():
        return known
    return Path.home() / "Desktop"


def get_windows_downloads_dir() -> Path:
    """Return the user's real Downloads directory (supports Known Folder redirection)."""
    known = get_windows_known_folder(_FOLDERID_DOWNLOADS)
    if known is not None and known.exists():
        return known
    return Path.home() / "Downloads"
