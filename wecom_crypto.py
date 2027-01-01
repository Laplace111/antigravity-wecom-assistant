"""Zero-dependency WeCom AI Bot inbound media download, AES-256-CBC crypto, and safe storage.

Implements the official WeCom AI Bot media encryption specification:
- AES-256-CBC with IV = key[:16]
- PKCS#7 padding with 32-byte block size (also accepts standard 16-byte PKCS#7 padding on decrypt)
- Crypto backend priority: cryptography -> PyCryptodome -> Windows native CNG (bcrypt.dll via ctypes)
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import ctypes
import hmac
import mimetypes
import os
import posixpath
import re
import shutil
import sys
import tempfile
import threading
import urllib.parse
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

import aiohttp

from net_utils import (
    async_validate_media_download_url,
    truncate_utf8_bytes as _truncate_utf8_bytes,
)
from path_security import (
    has_unsafe_windows_path_syntax,
    is_safe_inbound_save_dir_path,
    safe_resolve_path,
)

APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
MAX_INBOUND_MEDIA_BYTES = 25 * 1024 * 1024
DEFAULT_INBOUND_DIR_NAME = "wecom_inbox"
INBOUND_INBOX_MAX_AGE_SEC = 7 * 24 * 3600.0
INBOUND_INBOX_MAX_BYTES = 200 * 1024 * 1024


def _resolve_default_inbound_dir() -> Path:
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        return Path(local_app) / "AntigravityIMNotifier" / DEFAULT_INBOUND_DIR_NAME
    return Path(tempfile.gettempdir()) / "AntigravityIMNotifier" / DEFAULT_INBOUND_DIR_NAME


DEFAULT_INBOUND_DIR = _resolve_default_inbound_dir()

_AES_BLOCK_SIZE = 16
_WECOM_PAD_BLOCK_SIZE = 32
_DOWNLOAD_CHUNK_BYTES = 64 * 1024
_THREAD_OFFLOAD_THRESHOLD = 256 * 1024

_WINDOWS_RESERVED_STEMS = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_GENERIC_STEMS = frozenset(
    {
        "image",
        "img",
        "photo",
        "picture",
        "file",
        "attachment",
        "media",
        "video",
        "voice",
        "audio",
        "document",
        "doc",
        "untitled",
        "download",
        "blob",
    }
)

_ILLEGAL_FILENAME_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f]')
_VALID_EXTENSION_RE = re.compile(r"^\.[A-Za-z0-9_-]{1,15}$")

_MIME_EXTENSION_MAP: dict[str, str] = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/gif": ".gif",
    "image/webp": ".webp",
    "image/bmp": ".bmp",
    "image/x-ms-bmp": ".bmp",
    "image/svg+xml": ".svg",
    "image/tiff": ".tiff",
    "application/pdf": ".pdf",
    "application/zip": ".zip",
    "application/x-zip-compressed": ".zip",
    "application/gzip": ".gz",
    "application/x-gzip": ".gz",
    "application/json": ".json",
    "application/xml": ".xml",
    "text/plain": ".txt",
    "text/markdown": ".md",
    "text/csv": ".csv",
    "text/html": ".html",
    "text/xml": ".xml",
    "video/mp4": ".mp4",
    "audio/mpeg": ".mp3",
    "audio/mp3": ".mp3",
    "audio/wav": ".wav",
    "audio/x-wav": ".wav",
    "audio/ogg": ".ogg",
    "audio/amr": ".amr",
    "audio/mp4": ".m4a",
    "application/msword": ".doc",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.ms-excel": ".xls",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "application/vnd.ms-powerpoint": ".ppt",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
}

_OOXML_MIME_MAP: dict[str, str] = {
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
}

_GENERIC_MIME_TYPES = frozenset(
    {
        "",
        "application/octet-stream",
        "binary/octet-stream",
        "application/force-download",
        "application/x-download",
    }
)

# ---------------------------------------------------------------------------
# AES-256-CBC Backends (cryptography -> PyCryptodome -> Windows CNG bcrypt.dll)
# ---------------------------------------------------------------------------

_BCRYPT_LOCK = threading.Lock()
_BCRYPT_DLL: Any = None
_BCRYPT_CHAIN_MODE_CBC_BYTES = "ChainingModeCBC\x00".encode("utf-16-le")


def _load_windows_bcrypt() -> Any:
    """Lazily load bcrypt.dll and bind explicit 64-bit-safe argtypes/restype."""
    global _BCRYPT_DLL
    if _BCRYPT_DLL is not None:
        return _BCRYPT_DLL
    if sys.platform != "win32":
        raise RuntimeError("Windows CNG bcrypt.dll backend is only available on Windows")

    with _BCRYPT_LOCK:
        if _BCRYPT_DLL is not None:
            return _BCRYPT_DLL

        dll = ctypes.WinDLL("bcrypt.dll", winmode=0x00000800)

        # NTSTATUS BCryptOpenAlgorithmProvider(BCRYPT_ALG_HANDLE*, LPCWSTR, LPCWSTR, ULONG)
        dll.BCryptOpenAlgorithmProvider.argtypes = [
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_ulong,
        ]
        dll.BCryptOpenAlgorithmProvider.restype = ctypes.c_long

        # NTSTATUS BCryptSetProperty(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG)
        dll.BCryptSetProperty.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_char_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        dll.BCryptSetProperty.restype = ctypes.c_long

        # NTSTATUS BCryptGetProperty(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG*, ULONG)
        dll.BCryptGetProperty.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.c_ulong,
        ]
        dll.BCryptGetProperty.restype = ctypes.c_long

        # NTSTATUS BCryptGenerateSymmetricKey(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG)
        dll.BCryptGenerateSymmetricKey.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_char_p,
            ctypes.c_ulong,
            ctypes.c_char_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        dll.BCryptGenerateSymmetricKey.restype = ctypes.c_long

        # NTSTATUS BCryptEncrypt / BCryptDecrypt(
        #   BCRYPT_KEY_HANDLE, PUCHAR, ULONG, VOID*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG*, ULONG)
        _cipher_argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_ulong,
            ctypes.c_char_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.c_ulong,
        ]
        dll.BCryptEncrypt.argtypes = _cipher_argtypes
        dll.BCryptEncrypt.restype = ctypes.c_long
        dll.BCryptDecrypt.argtypes = _cipher_argtypes
        dll.BCryptDecrypt.restype = ctypes.c_long

        # NTSTATUS BCryptDestroyKey(BCRYPT_KEY_HANDLE)
        dll.BCryptDestroyKey.argtypes = [ctypes.c_void_p]
        dll.BCryptDestroyKey.restype = ctypes.c_long

        # NTSTATUS BCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE, ULONG)
        dll.BCryptCloseAlgorithmProvider.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        dll.BCryptCloseAlgorithmProvider.restype = ctypes.c_long

        _BCRYPT_DLL = dll
        return _BCRYPT_DLL


def _check_ntstatus(status: int, operation: str) -> None:
    if status != 0:
        raise RuntimeError(f"Windows CNG {operation} failed (NTSTATUS=0x{status & 0xFFFFFFFF:08x})")


def _windows_cng_aes_cbc(key: bytes, iv: bytes, data: bytes, *, encrypt: bool) -> bytes:
    """Raw AES-256-CBC (no CNG block padding) via Windows CNG bcrypt.dll."""
    bcrypt = _load_windows_bcrypt()
    h_alg = ctypes.c_void_p()
    h_key = ctypes.c_void_p()
    key_obj = None

    try:
        status = bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0)
        _check_ntstatus(status, "BCryptOpenAlgorithmProvider")

        status = bcrypt.BCryptSetProperty(
            h_alg,
            "ChainingMode",
            _BCRYPT_CHAIN_MODE_CBC_BYTES,
            len(_BCRYPT_CHAIN_MODE_CBC_BYTES),
            0,
        )
        _check_ntstatus(status, "BCryptSetProperty(ChainingMode)")

        obj_len = ctypes.c_ulong(0)
        cb_result = ctypes.c_ulong(0)
        status = bcrypt.BCryptGetProperty(
            h_alg,
            "ObjectLength",
            ctypes.byref(obj_len),
            ctypes.sizeof(obj_len),
            ctypes.byref(cb_result),
            0,
        )
        _check_ntstatus(status, "BCryptGetProperty(ObjectLength)")
        if obj_len.value == 0:
            raise RuntimeError("Windows CNG returned zero ObjectLength for AES key")

        # Keep key_obj alive until after BCryptDestroyKey.
        key_obj = ctypes.create_string_buffer(obj_len.value)
        status = bcrypt.BCryptGenerateSymmetricKey(
            h_alg,
            ctypes.byref(h_key),
            key_obj,
            obj_len.value,
            key,
            len(key),
            0,
        )
        _check_ntstatus(status, "BCryptGenerateSymmetricKey")

        # BCryptEncrypt / BCryptDecrypt mutate pbIV in place; always copy IV into a fresh buffer.
        # Pass bytes directly as pbInput to avoid an extra 25MB memory copy.
        iv_buf = ctypes.create_string_buffer(iv, len(iv))
        out_buf = ctypes.create_string_buffer(len(data))
        out_len = ctypes.c_ulong(0)

        fn = bcrypt.BCryptEncrypt if encrypt else bcrypt.BCryptDecrypt
        op_name = "BCryptEncrypt" if encrypt else "BCryptDecrypt"
        status = fn(
            h_key,
            data,
            len(data),
            None,
            iv_buf,
            len(iv),
            out_buf,
            len(data),
            ctypes.byref(out_len),
            0,
        )
        _check_ntstatus(status, op_name)
        return out_buf.raw[: out_len.value]
    finally:
        if h_key.value:
            bcrypt.BCryptDestroyKey(h_key)
        if h_alg.value:
            bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)
        del key_obj


def _aes_cbc_transform(key: bytes, iv: bytes, data: bytes, *, encrypt: bool) -> bytes:
    """Perform raw AES-256-CBC transform using the highest-priority available backend."""
    # 1) cryptography
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # type: ignore[import-not-found]
    except ImportError:
        pass
    else:
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        ctx = cipher.encryptor() if encrypt else cipher.decryptor()
        return ctx.update(data) + ctx.finalize()

    # 2) PyCryptodome (Crypto.Cipher.AES)
    try:
        from Crypto.Cipher import AES as _CryptoAES  # type: ignore[import-not-found]
    except ImportError:
        pass
    else:
        cipher = _CryptoAES.new(key, _CryptoAES.MODE_CBC, iv)
        return cipher.encrypt(data) if encrypt else cipher.decrypt(data)

    # 3) Native Windows CNG bcrypt.dll
    if sys.platform == "win32":
        return _windows_cng_aes_cbc(key, iv, data, encrypt=encrypt)

    raise RuntimeError(
        "No AES-256-CBC backend available: install 'cryptography' or 'pycryptodome', "
        "or run on Windows (CNG bcrypt.dll)"
    )


def get_aes_backend() -> str:
    """Return the active AES-256-CBC backend name ('cryptography', 'pycryptodome', or 'windows_cng')."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher  # noqa: F401
        return "cryptography"
    except ImportError:
        pass
    try:
        from Crypto.Cipher import AES  # noqa: F401
        return "pycryptodome"
    except ImportError:
        pass
    if sys.platform == "win32":
        _load_windows_bcrypt()
        return "windows_cng"
    raise RuntimeError("No AES-256-CBC backend available")


# ---------------------------------------------------------------------------
# Key Decoding & PKCS#7 Padding
# ---------------------------------------------------------------------------

def decode_wecom_aes_key(aeskey: str | bytes) -> bytes:
    """Decode a WeCom AES-256 key from a Base64 string (auto-padded) or raw 32-byte bytes."""
    if isinstance(aeskey, (bytes, bytearray, memoryview)):
        key = bytes(aeskey)
        if len(key) != 32:
            raise ValueError(f"Invalid AES key length: expected 32 bytes, got {len(key)}")
        return key

    if not isinstance(aeskey, str):
        raise ValueError("AES key must be a Base64 string or 32-byte bytes")

    cleaned = aeskey.strip()
    if not cleaned:
        raise ValueError("AES key must not be empty")

    rem = len(cleaned) % 4
    if rem == 1:
        raise ValueError("Invalid Base64 AES key length")
    if rem:
        cleaned = cleaned + ("=" * (4 - rem))

    try:
        key = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Invalid Base64 AES key") from None

    if len(key) != 32:
        raise ValueError(f"Invalid AES key length: expected 32 bytes, got {len(key)}")
    return key


def _pkcs7_pad(data: bytes, block_size: int = _WECOM_PAD_BLOCK_SIZE) -> bytes:
    if block_size not in (16, 32):
        raise ValueError(f"Unsupported PKCS#7 block_size: {block_size} (expected 16 or 32)")
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def _pkcs7_unpad(raw: bytes) -> bytes:
    if len(raw) < _AES_BLOCK_SIZE or len(raw) % _AES_BLOCK_SIZE != 0:
        raise ValueError("Invalid decrypted block length")
    pad = raw[-1]
    if pad < 1 or pad > _WECOM_PAD_BLOCK_SIZE or pad > len(raw):
        raise ValueError("Invalid PKCS#7 padding (wrong key or corrupted ciphertext)")
    expected = bytes([pad]) * pad
    if not hmac.compare_digest(raw[-pad:], expected):
        raise ValueError("Invalid PKCS#7 padding (wrong key or corrupted ciphertext)")
    return raw[:-pad]


def encrypt_wecom_media(plaintext: bytes, aeskey: str | bytes, block_size: int = 32) -> bytes:
    """Encrypt plaintext with WeCom AES-256-CBC (IV = key[:16]) and PKCS#7 padding."""
    if not isinstance(plaintext, (bytes, bytearray, memoryview)):
        raise ValueError("Plaintext must be bytes")
    key = decode_wecom_aes_key(aeskey)
    iv = key[:16]
    padded = _pkcs7_pad(bytes(plaintext), block_size=block_size)
    return _aes_cbc_transform(key, iv, padded, encrypt=True)


def decrypt_wecom_media(ciphertext: bytes, aeskey: str | bytes) -> bytes:
    """Decrypt WeCom AES-256-CBC media bytes (IV = key[:16]) and verify PKCS#7 unpadding."""
    if not isinstance(ciphertext, (bytes, bytearray, memoryview)):
        raise ValueError("Ciphertext must be bytes")
    raw_ct = bytes(ciphertext)
    if len(raw_ct) < _AES_BLOCK_SIZE or len(raw_ct) % _AES_BLOCK_SIZE != 0:
        raise ValueError("Ciphertext length must be a positive multiple of 16 bytes")
    key = decode_wecom_aes_key(aeskey)
    iv = key[:16]
    decrypted = _aes_cbc_transform(key, iv, raw_ct, encrypt=False)
    return _pkcs7_unpad(decrypted)


# ---------------------------------------------------------------------------
# Filename & MIME Helpers
# ---------------------------------------------------------------------------

def _strip_path_components(name: str) -> str:
    """Strip any POSIX/Windows directory components and reject dot-segments."""
    cleaned = name.replace("\x00", "").replace("\r", "").replace("\n", "").strip()
    if not cleaned:
        return ""
    normalized = cleaned.replace("\\", "/")
    base = posixpath.basename(normalized).strip()
    if base in ("", ".", ".."):
        return ""
    return base


def _split_header_params(header_value: str) -> list[str]:
    """Split HTTP header parameters on unquoted semicolons."""
    parts: list[str] = []
    buf: list[str] = []
    in_quotes = False
    escaped = False
    for ch in header_value:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\" and in_quotes:
            buf.append(ch)
            escaped = True
        elif ch == '"':
            in_quotes = not in_quotes
            buf.append(ch)
        elif ch == ";" and not in_quotes:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return parts


def parse_content_disposition_filename(header_value: str | None) -> str:
    """Extract a traversal-safe filename from a Content-Disposition header.

    Prefers RFC 5987 ``filename*=`` (charset'lang'percent-encoded) over ``filename=``.
    """
    if not header_value:
        return ""

    ext_filename = ""
    plain_filename = ""

    for segment in _split_header_params(header_value):
        if "=" not in segment:
            continue
        raw_key, raw_val = segment.split("=", 1)
        param = raw_key.strip().lower()
        val = raw_val.strip()
        if not val:
            continue

        if param == "filename*":
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                val = val[1:-1].strip()
            if val.count("'") >= 2:
                charset, _lang, encoded = val.split("'", 2)
                enc = charset.strip() or "utf-8"
                try:
                    decoded = urllib.parse.unquote(encoded, encoding=enc, errors="replace")
                except LookupError:
                    decoded = urllib.parse.unquote(encoded, encoding="utf-8", errors="replace")
            else:
                decoded = urllib.parse.unquote(val, encoding="utf-8", errors="replace")
            candidate = _strip_path_components(decoded)
            if candidate and not ext_filename:
                ext_filename = candidate

        elif param == "filename":
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                val = val[1:-1].replace(r"\"", '"')
            if re.search(r"%[0-9A-Fa-f]{2}", val):
                val = urllib.parse.unquote(val, encoding="utf-8", errors="replace")
            candidate = _strip_path_components(val)
            if candidate and not plain_filename:
                plain_filename = candidate

    return ext_filename or plain_filename


def _normalize_ext(ext: str) -> str:
    cleaned = (ext or "").strip().lower()
    if not cleaned:
        return ""
    if not cleaned.startswith("."):
        cleaned = "." + cleaned
    return cleaned


def _is_likely_utf8_text(data: bytes) -> bool:
    if not data:
        return False
    sample = data[:8192]
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError as exc:
        if len(data) > len(sample) and exc.start >= len(sample) - 3:
            try:
                sample[: exc.start].decode("utf-8")
            except UnicodeDecodeError:
                return False
        else:
            return False

    # Reject non-whitespace ASCII control characters (allow \t, \n, \f, \r, ESC).
    for byte in sample:
        if (byte < 0x20 and byte not in (0x09, 0x0A, 0x0C, 0x0D, 0x1B)) or byte == 0x7F:
            return False
    return True


def _extension_from_content_type(content_type: str) -> str:
    mime = (content_type or "").split(";", 1)[0].strip().lower()
    if mime in _GENERIC_MIME_TYPES:
        return ""
    if mime in _MIME_EXTENSION_MAP:
        return _MIME_EXTENSION_MAP[mime]
    guessed = mimetypes.guess_extension(mime, strict=False) or ""
    if guessed in (".jpe", ".jpeg"):
        return ".jpg"
    if guessed == ".htm":
        return ".html"
    if guessed and _VALID_EXTENSION_RE.fullmatch(guessed):
        return guessed.lower()
    return ""


def infer_file_extension(data: bytes, content_type: str = "", default_ext: str = ".bin") -> str:
    """Infer file extension from magic bytes, non-generic Content-Type, or UTF-8 text heuristic."""
    fallback = _normalize_ext(default_ext) or ".bin"
    mime = (content_type or "").split(";", 1)[0].strip().lower()

    if data:
        if data.startswith(b"\x89PNG\r\n\x1a\n"):
            return ".png"
        if data.startswith(b"\xff\xd8\xff"):
            return ".jpg"
        if data.startswith((b"GIF87a", b"GIF89a")):
            return ".gif"
        if len(data) >= 12 and data[:4] == b"RIFF":
            fourcc = data[8:12]
            if fourcc == b"WEBP":
                return ".webp"
            if fourcc == b"WAVE":
                return ".wav"
        if data.startswith(b"BM") and len(data) >= 14 and data[6:10] == b"\x00\x00\x00\x00":
            return ".bmp"
        if data.startswith(b"%PDF-"):
            return ".pdf"
        if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
            if mime in _OOXML_MIME_MAP:
                return _OOXML_MIME_MAP[mime]
            return ".zip"
        if data.startswith(b"\x1f\x8b"):
            return ".gz"
        if len(data) >= 12 and data[4:8] == b"ftyp":
            if data[8:12] in (b"M4A ", b"M4B "):
                return ".m4a"
            return ".mp4"
        if data.startswith(b"ID3") or (
            len(data) >= 2 and data[0] == 0xFF and data[1] in (0xFB, 0xF3, 0xF2, 0xFA)
        ):
            return ".mp3"
        if data.startswith(b"OggS"):
            return ".ogg"
        if data.startswith(b"#!AMR"):
            return ".amr"

    ct_ext = _extension_from_content_type(content_type)
    if ct_ext:
        return ct_ext

    if _is_likely_utf8_text(data):
        return ".txt"

    return fallback


def _neutralize_windows_reserved(stem: str) -> str:
    """Prefix Windows reserved device stems (CON, PRN, AUX, NUL, COM1..9, LPT1..9)."""
    first_part = stem.split(".", 1)[0].strip().upper()
    if first_part in _WINDOWS_RESERVED_STEMS:
        return f"_{stem}"
    return stem


def _split_sanitized_stem_ext(name: str) -> tuple[str, str]:
    """Split a sanitized basename into (stem, ext) only when ext looks like a real extension."""
    dot_idx = name.rfind(".")
    if dot_idx > 0:
        stem = name[:dot_idx].rstrip(". ")
        ext = name[dot_idx:]
        if stem and _VALID_EXTENSION_RE.fullmatch(ext):
            return stem, ext
    return name.rstrip(". "), ""


def sanitize_media_filename(
    name: str,
    *,
    fallback_stem: str = "attachment",
    default_ext: str = ".bin",
    max_bytes: int = 120,
) -> str:
    """Sanitize a media filename for safe cross-platform / Windows local storage."""
    safe_fallback = _ILLEGAL_FILENAME_CHARS_RE.sub("_", (fallback_stem or "attachment")).strip(". ")
    if not safe_fallback or safe_fallback in (".", ".."):
        safe_fallback = "attachment"
    safe_fallback = _neutralize_windows_reserved(safe_fallback)

    norm_default_ext = _normalize_ext(default_ext)
    if norm_default_ext and not _VALID_EXTENSION_RE.fullmatch(norm_default_ext):
        norm_default_ext = ".bin"

    base = _strip_path_components(name or "")
    if base:
        base = _ILLEGAL_FILENAME_CHARS_RE.sub("_", base).strip(". ")

    if not base or base in (".", ".."):
        stem = safe_fallback
        ext = norm_default_ext
    else:
        stem, ext = _split_sanitized_stem_ext(base)
        if not stem or stem in (".", ".."):
            stem = safe_fallback
        if not ext:
            ext = norm_default_ext

    stem = _neutralize_windows_reserved(stem)

    limit = max(8, int(max_bytes))
    ext_bytes = len(ext.encode("utf-8"))
    if ext_bytes >= limit:
        ext = ""
        ext_bytes = 0
    stem_budget = max(1, limit - ext_bytes)

    stem = _truncate_utf8_bytes(stem, stem_budget).rstrip(". ")
    if not stem or stem in (".", ".."):
        stem = _truncate_utf8_bytes(safe_fallback, stem_budget) or "f"
    stem = _neutralize_windows_reserved(stem)
    if len(stem.encode("utf-8")) > stem_budget:
        stem = _truncate_utf8_bytes(stem, stem_budget).rstrip(". ") or "f"

    return f"{stem}{ext}"


# ---------------------------------------------------------------------------
# Atomic Storage & Async Download
# ---------------------------------------------------------------------------

def _fallback_stem_for_kind(kind: str) -> str:
    cleaned = _ILLEGAL_FILENAME_CHARS_RE.sub("_", (kind or "file").strip().lower()).strip(". ")
    if cleaned in ("image", "file", "video", "voice", "audio"):
        return cleaned
    return "attachment"


def _make_unique_filename(stem: str, ext: str, *, max_bytes: int = 120) -> str:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    uid = uuid.uuid4().hex[:6]
    suffix = f"_{ts}_{uid}{ext}"
    suffix_bytes = len(suffix.encode("utf-8"))
    stem_budget = max(1, max_bytes - suffix_bytes)
    clamped = _truncate_utf8_bytes(stem, stem_budget).rstrip(". ")
    if not clamped or clamped in (".", ".."):
        clamped = "media"
    clamped = _neutralize_windows_reserved(clamped)
    return f"{clamped}{suffix}"


def save_inbound_wecom_media(
    data: bytes,
    target_dir: Path | str,
    *,
    filename: str = "",
    content_type: str = "",
    kind: str = "file",
) -> Path:
    """Safely and atomically store inbound WeCom media in target_dir."""
    dest_dir = Path(target_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)

    inferred_ext = infer_file_extension(data, content_type=content_type, default_ext=".bin")
    fallback_stem = _fallback_stem_for_kind(kind)
    raw_name = (filename or "").strip()
    sanitized = sanitize_media_filename(
        raw_name,
        fallback_stem=fallback_stem,
        default_ext=inferred_ext,
    )
    stem, ext = _split_sanitized_stem_ext(sanitized)
    if not ext:
        ext = inferred_ext

    is_generic = (not raw_name) or (stem.lstrip("_").lower() in _GENERIC_STEMS)
    o_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    candidate: Path | None = None
    reserved_fd: int | None = None

    if not is_generic:
        first_try = dest_dir / f"{stem}{ext}"
        try:
            reserved_fd = os.open(str(first_try), o_flags, 0o600)
            candidate = first_try
        except FileExistsError:
            reserved_fd = None

    if reserved_fd is None:
        for _ in range(32):
            unique_name = _make_unique_filename(stem, ext)
            cand = dest_dir / unique_name
            try:
                reserved_fd = os.open(str(cand), o_flags, 0o600)
                candidate = cand
                break
            except FileExistsError:
                continue

    if reserved_fd is None or candidate is None:
        raise OSError("Unable to allocate unique destination filename for inbound media")

    try:
        with os.fdopen(reserved_fd, "wb") as fp:
            fp.write(data)
            fp.flush()
            try:
                os.fsync(fp.fileno())
            except OSError:
                pass
    except BaseException:
        try:
            candidate.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return candidate.resolve()


def cleanup_inbound_inbox(
    inbox_dir: Path | str | None = None,
    *,
    max_age_sec: float = INBOUND_INBOX_MAX_AGE_SEC,
    max_bytes: int = INBOUND_INBOX_MAX_BYTES,
) -> int:
    """Best-effort TTL & quota cleanup for temporary staging inbox files."""
    target = Path(inbox_dir) if inbox_dir is not None else DEFAULT_INBOUND_DIR
    if not target.is_dir():
        return 0
    now = datetime.now().timestamp()
    entries: list[tuple[float, int, Path]] = []
    removed = 0
    try:
        for p in target.iterdir():
            if not p.is_file() or p.is_symlink():
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            if max_age_sec > 0 and (now - st.st_mtime) > max_age_sec:
                try:
                    p.unlink(missing_ok=True)
                    removed += 1
                except OSError:
                    pass
                continue
            entries.append((st.st_mtime, st.st_size, p))
    except OSError:
        return removed

    if max_bytes > 0 and entries:
        total = sum(sz for _, sz, _ in entries)
        if total > max_bytes:
            entries.sort(key=lambda item: item[0])  # oldest first
            for _mtime, sz, p in entries:
                if total <= max_bytes:
                    break
                try:
                    p.unlink(missing_ok=True)
                    total -= sz
                    removed += 1
                except OSError:
                    pass
    return removed


def is_safe_inbound_save_dir(target_dir: Path | str) -> tuple[bool, str]:
    """Validate that target_dir is safe for saving inbound WeCom files (blocks APP_DIR/system/startup/credential/UNC/ADS dirs)."""
    return is_safe_inbound_save_dir_path(
        target_dir,
        app_dir=APP_DIR,
        data_dir=APP_DIR / "data",
    )


def copy_inbound_media_to_dir(
    src_path: Path | str,
    dest_dir: Path | str,
    *,
    preferred_name: str = "",
    move: bool = False,
) -> Path:
    """Safely copy (or move) a decrypted inbound media file into dest_dir without overwriting existing files."""
    if has_unsafe_windows_path_syntax(src_path) is not None:
        raise PermissionError("源文件路径包含不安全格式")
    src = safe_resolve_path(src_path)
    if src is None or not src.is_file():
        raise FileNotFoundError(f"源文件不存在：{src_path}")

    ok_dir, dir_detail = is_safe_inbound_save_dir(dest_dir)
    if not ok_dir:
        raise PermissionError(dir_detail)

    dest = Path(dir_detail)
    dest.mkdir(parents=True, exist_ok=True)
    if os.path.normcase(str(src.parent)) == os.path.normcase(str(dest)):
        return src

    raw_name = (preferred_name or src.name or "attachment").strip()
    fallback_ext = src.suffix or ".bin"
    sanitized = sanitize_media_filename(raw_name, fallback_stem="attachment", default_ext=fallback_ext)
    stem, ext = _split_sanitized_stem_ext(sanitized)
    if not ext:
        ext = fallback_ext

    o_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    candidate: Path | None = None
    reserved_fd: int | None = None

    # 1. Exact original filename first
    first_try = dest / f"{stem}{ext}"
    try:
        reserved_fd = os.open(str(first_try), o_flags, 0o600)
        candidate = first_try
    except FileExistsError:
        reserved_fd = None

    # 2. Friendly numbered suffix: name (2).ext .. name (20).ext
    if reserved_fd is None:
        for num in range(2, 21):
            cand = dest / f"{stem} ({num}){ext}"
            try:
                reserved_fd = os.open(str(cand), o_flags, 0o600)
                candidate = cand
                break
            except FileExistsError:
                continue

    # 3. Timestamp + random fallback
    if reserved_fd is None:
        for _ in range(32):
            cand = dest / _make_unique_filename(stem, ext)
            try:
                reserved_fd = os.open(str(cand), o_flags, 0o600)
                candidate = cand
                break
            except FileExistsError:
                continue

    if reserved_fd is None or candidate is None:
        raise OSError("无法在目标目录分配不重名文件")

    try:
        with os.fdopen(reserved_fd, "wb") as dst_fp, src.open("rb") as src_fp:
            shutil.copyfileobj(src_fp, dst_fp, length=256 * 1024)
            dst_fp.flush()
            try:
                os.fsync(dst_fp.fileno())
            except OSError:
                pass
    except BaseException:
        try:
            candidate.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    if move:
        try:
            src.unlink(missing_ok=True)
        except OSError:
            pass

    return candidate.resolve()


async def download_and_decrypt_wecom_media(
    session: aiohttp.ClientSession,
    url: str,
    aeskey: str | bytes = "",
    target_dir: Path | str | None = None,
    *,
    filename_hint: str = "",
    kind: str = "file",
    timeout_sec: float = 30.0,
    max_bytes: int = MAX_INBOUND_MEDIA_BYTES,
    allow_insecure_loopback: bool = False,
) -> dict[str, Any]:
    """Download inbound WeCom media safely (HTTPS, SSRF/redirect/bomb guarded), decrypt AES-256-CBC, and save locally."""
    url_str = (url or "").strip()
    try:
        _parsed_media = urllib.parse.urlsplit(url_str)
    except ValueError:
        return {"ok": False, "error": "Invalid media URL"}
    _media_host = (_parsed_media.hostname or "").strip().lower()
    _is_wecom_cdn = any(
        _media_host == dom or _media_host.endswith("." + dom)
        for dom in ("weixin.qq.com", "qpic.cn", "wecom.work", "qq.com", "myqcloud.com")
    )
    ok_url, url_err = await async_validate_media_download_url(
        url_str,
        allow_insecure_loopback=allow_insecure_loopback,
        allow_fakeip_tun=_is_wecom_cdn,
    )
    if not ok_url:
        return {"ok": False, "error": url_err}

    limit = int(max_bytes)
    if limit <= 0:
        return {"ok": False, "error": "Invalid max_bytes limit"}

    has_key = bool(aeskey.strip() if isinstance(aeskey, str) else aeskey)
    key_bytes: bytes | None = None
    if has_key:
        try:
            key_bytes = decode_wecom_aes_key(aeskey)
        except ValueError as exc:
            return {"ok": False, "error": f"Invalid media decryption key: {exc}"}

    use_default_inbox = target_dir is None or not str(target_dir).strip()
    resolved_dir = DEFAULT_INBOUND_DIR if use_default_inbox else Path(target_dir)

    timeout = aiohttp.ClientTimeout(total=float(timeout_sec))
    buf = bytearray()
    content_disposition = ""
    content_type = ""

    try:
        async with session.get(
            url_str,
            timeout=timeout,
            allow_redirects=False,
            auto_decompress=False,
            headers={"Accept-Encoding": "identity"},
        ) as resp:
            if resp.status in (301, 302, 303, 307, 308):
                return {"ok": False, "error": f"Media download redirects are blocked (HTTP {resp.status})"}
            if resp.status != 200:
                return {"ok": False, "error": f"Media download failed: HTTP {resp.status}"}

            content_length_hdr = resp.headers.get("Content-Length")
            if content_length_hdr:
                try:
                    if int(content_length_hdr) > limit:
                        return {
                            "ok": False,
                            "error": f"Media download exceeded max_bytes limit ({limit} bytes)",
                        }
                except ValueError:
                    pass

            content_disposition = resp.headers.get("Content-Disposition", "")
            content_type = resp.headers.get("Content-Type", "")

            async for chunk in resp.content.iter_chunked(_DOWNLOAD_CHUNK_BYTES):
                if len(buf) + len(chunk) > limit:
                    return {
                        "ok": False,
                        "error": f"Media download exceeded max_bytes limit ({limit} bytes)",
                    }
                buf.extend(chunk)
    except asyncio.TimeoutError:
        return {"ok": False, "error": f"Media download timed out after {timeout_sec}s"}
    except (aiohttp.ClientError, OSError) as exc:
        return {"ok": False, "error": f"Media download failed: {type(exc).__name__}"}

    raw_bytes = bytes(buf)
    buf.clear()

    if key_bytes is not None:
        try:
            if len(raw_bytes) > _THREAD_OFFLOAD_THRESHOLD:
                plain_bytes = await asyncio.to_thread(decrypt_wecom_media, raw_bytes, key_bytes)
            else:
                plain_bytes = decrypt_wecom_media(raw_bytes, key_bytes)
        except (ValueError, RuntimeError) as exc:
            return {"ok": False, "error": f"Media decryption failed: {exc}"}
        finally:
            del raw_bytes
    else:
        plain_bytes = raw_bytes

    explicit_hint = _strip_path_components((filename_hint or "").strip())
    resolved_filename = explicit_hint or parse_content_disposition_filename(content_disposition)

    try:
        if len(plain_bytes) > _THREAD_OFFLOAD_THRESHOLD:
            saved_path = await asyncio.to_thread(
                save_inbound_wecom_media,
                plain_bytes,
                resolved_dir,
                filename=resolved_filename,
                content_type=content_type,
                kind=kind,
            )
        else:
            saved_path = save_inbound_wecom_media(
                plain_bytes,
                resolved_dir,
                filename=resolved_filename,
                content_type=content_type,
                kind=kind,
            )
    except OSError as exc:
        return {"ok": False, "error": f"Failed to save inbound media: {exc}"}

    if use_default_inbox:
        try:
            await asyncio.to_thread(cleanup_inbound_inbox, resolved_dir)
        except Exception:
            pass

    return {
        "ok": True,
        "path": str(saved_path),
        "name": saved_path.name,
        "size": len(plain_bytes),
        "kind": kind,
        "decrypted": has_key,
    }


__all__ = [
    "DEFAULT_INBOUND_DIR",
    "DEFAULT_INBOUND_DIR_NAME",
    "INBOUND_INBOX_MAX_AGE_SEC",
    "INBOUND_INBOX_MAX_BYTES",
    "MAX_INBOUND_MEDIA_BYTES",
    "cleanup_inbound_inbox",
    "copy_inbound_media_to_dir",
    "decode_wecom_aes_key",
    "decrypt_wecom_media",
    "download_and_decrypt_wecom_media",
    "encrypt_wecom_media",
    "get_aes_backend",
    "infer_file_extension",
    "is_safe_inbound_save_dir",
    "parse_content_disposition_filename",
    "sanitize_media_filename",
    "save_inbound_wecom_media",
]
