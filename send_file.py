"""CLI & Windows Explorer SendTo utility to push local files/folders to WeCom via Antigravity推送助手."""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
if not getattr(sys, "frozen", False) and str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from bridge_client import MAX_BRIDGE_RESPONSE_BYTES, get_json_loopback, post_json_loopback  # noqa: E402
from config_store import (  # noqa: E402
    APP_NAME,
    detect_python_exe,
    get_launcher_display_path,
    get_or_create_bridge_token,
    load_config,
    sanitize_utf8_text,
)
from net_utils import urlopen_loopback  # noqa: E402
from path_security import has_unsafe_windows_path_syntax, is_within_root, safe_resolve_path  # noqa: E402
from transcript_parser import format_file_size, is_sensitive_file  # noqa: E402

MAX_WECOM_FILE_BYTES = 20 * 1024 * 1024
DEFAULT_SEND_TIMEOUT_SEC = 160.0
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
DEFAULT_ZIP_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        ".mypy_cache",
        ".pytest_cache",
    }
)
MAX_ZIP_FILE_COUNT = 2000
MAX_ZIP_UNCOMPRESSED_BYTES = 200 * 1024 * 1024


class _ZipLimitError(Exception):
    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


def _is_reparse_or_symlink(p: Path) -> bool:
    """Return True for symlinks, Windows NTFS directory junctions, and any other reparse point."""
    try:
        if p.is_symlink():
            return True
        is_junc = getattr(p, "is_junction", None)
        if callable(is_junc) and is_junc():
            return True
        st = os.lstat(p)
        if getattr(st, "st_reparse_tag", 0):
            return True
        if getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
            return True
    except OSError:
        return True
    return False


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def read_paths_from_file(list_path: str | Path) -> list[str]:
    """Read newline-delimited local file/folder paths (auto-detects UTF-16 BOM from VBScript or UTF-8)."""
    p = Path(list_path)
    raw = p.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16", errors="replace")
    elif raw.startswith(b"\xef\xbb\xbf"):
        text = raw.decode("utf-8-sig", errors="replace")
    else:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("gbk", errors="replace")

    paths: list[str] = []
    for line in text.splitlines():
        item = line.strip()
        if len(item) >= 2 and item[0] == '"' and item[-1] == '"':
            item = item[1:-1].strip()
        if item:
            paths.append(item)
    return paths


def _dedupe_paths(raw_paths: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_paths:
        cleaned = (item or "").strip()
        if not cleaned:
            continue
        resolved = safe_resolve_path(cleaned)
        norm = os.path.normcase(str(resolved)) if resolved is not None else os.path.normcase(cleaned)
        if norm in seen:
            continue
        seen.add(norm)
        out.append(cleaned)
    return out


def package_directory_to_zip(
    dir_path: str | Path,
    *,
    max_zip_bytes: int = MAX_WECOM_FILE_BYTES,
    include_build: bool = False,
    max_file_count: int = MAX_ZIP_FILE_COUNT,
    max_uncompressed_bytes: int = MAX_ZIP_UNCOMPRESSED_BYTES,
) -> tuple[bool, Path | None, dict[str, Any]]:
    """Zip a local directory safely (skipping sensitive & build/cache dirs) for WeCom file transmission."""
    unsafe = has_unsafe_windows_path_syntax(dir_path)
    if unsafe is not None:
        return False, None, {"error": f"安全拦截：禁止使用不安全目录路径（{unsafe}）"}
    src_dir = safe_resolve_path(dir_path)
    if src_dir is None or not src_dir.is_dir():
        return False, None, {"error": f"目录不存在：{dir_path}"}

    # Block zipping a top-level sensitive directory itself
    dir_block = is_sensitive_file(src_dir)
    if dir_block:
        return False, None, {"error": f"安全拦截：禁止打包发送敏感目录（{dir_block}）"}

    safe_stem = "".join(ch if ch not in '<>:"/\\|?*' else "_" for ch in (src_dir.name or "folder")).strip(". ") or "folder"
    tmp_dir = Path(tempfile.mkdtemp(prefix="agy_sendzip_"))
    zip_path = tmp_dir / f"{safe_stem}.zip"

    file_count = 0
    total_uncompressed = 0
    skipped_sensitive: list[str] = []
    skipped_excluded: list[str] = []
    try:
        with zipfile.ZipFile(zip_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for root, dirs, files in os.walk(src_dir, followlinks=False):
                root_p = Path(root)
                # Prune symlinks, NTFS directory junctions / reparse points, build/cache dirs, out-of-tree dirs, and sensitive dirs
                kept_dirs: list[str] = []
                for dname in sorted(dirs):
                    dp = root_p / dname
                    if _is_reparse_or_symlink(dp) or not is_within_root(dp, src_dir):
                        continue
                    if (not include_build) and dname.lower() in DEFAULT_ZIP_SKIP_DIRS:
                        skipped_excluded.append(str(dp.relative_to(src_dir)))
                        continue
                    if is_sensitive_file(dp):
                        skipped_sensitive.append(str(dp.relative_to(src_dir)))
                        continue
                    kept_dirs.append(dname)
                dirs[:] = kept_dirs

                for fname in sorted(files):
                    fp = root_p / fname
                    if _is_reparse_or_symlink(fp) or not fp.is_file() or not is_within_root(fp, src_dir):
                        continue
                    if is_sensitive_file(fp):
                        skipped_sensitive.append(str(fp.relative_to(src_dir)))
                        continue
                    if max_file_count > 0 and file_count >= max_file_count:
                        raise _ZipLimitError(
                            "file_count",
                            f"文件夹「{src_dir.name}」包含文件数超过上限（最多 {max_file_count} 个文件），"
                            "已中止打包以防卡死；请先精简目录或分批发送",
                        )
                    try:
                        fsize = fp.stat().st_size
                    except OSError:
                        continue
                    if max_uncompressed_bytes > 0 and (total_uncompressed + fsize) > max_uncompressed_bytes:
                        raise _ZipLimitError(
                            "uncompressed_bytes",
                            f"文件夹「{src_dir.name}」待压缩内容总大小超过上限（{format_file_size(max_uncompressed_bytes)}），"
                            "已中止打包以防卡死；请先精简目录或手动压缩后发送",
                        )
                    arcname = fp.relative_to(src_dir).as_posix()
                    zinfo = zipfile.ZipInfo.from_file(fp, arcname=arcname)
                    zinfo.compress_type = zipfile.ZIP_DEFLATED
                    written_since_check = 0
                    with fp.open("rb") as src_fh, zf.open(zinfo, mode="w") as dst_fh:
                        while True:
                            chunk = src_fh.read(262144)
                            if not chunk:
                                break
                            total_uncompressed += len(chunk)
                            if max_uncompressed_bytes > 0 and total_uncompressed > max_uncompressed_bytes:
                                raise _ZipLimitError(
                                    "uncompressed_bytes",
                                    f"文件夹「{src_dir.name}」待压缩内容总大小超过上限（{format_file_size(max_uncompressed_bytes)}），"
                                    "已中止打包以防卡死；请先精简目录或手动压缩后发送",
                                )
                            dst_fh.write(chunk)
                            written_since_check += len(chunk)
                            if written_since_check >= 1024 * 1024:
                                written_since_check = 0
                                try:
                                    if zip_path.stat().st_size > max_zip_bytes:
                                        raise OverflowError("zip_size_exceeded")
                                except OSError:
                                    pass
                    file_count += 1
                    try:
                        if zip_path.stat().st_size > max_zip_bytes:
                            raise OverflowError("zip_size_exceeded")
                    except OSError:
                        pass

        if file_count == 0:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            notes: list[str] = []
            if skipped_sensitive:
                notes.append(f"已安全过滤 {len(skipped_sensitive)} 个敏感文件")
            if skipped_excluded:
                notes.append(f"已默认跳过 {len(skipped_excluded)} 个构建/缓存目录")
            extra = f"（{'，'.join(notes)}）" if notes else ""
            return False, None, {"error": f"文件夹「{src_dir.name}」为空，无法发送{extra}"}

        final_size = zip_path.stat().st_size
        if final_size > max_zip_bytes:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            return False, None, {
                "error": (
                    f"文件夹「{src_dir.name}」打包后为 {format_file_size(final_size)}，"
                    f"超过企业微信 {format_file_size(max_zip_bytes)} 单文件上限"
                )
            }

        return True, zip_path, {
            "temp_dir": str(tmp_dir),
            "display_name": zip_path.name,
            "source_dir": str(src_dir),
            "file_count": file_count,
            "size": final_size,
            "uncompressed_bytes": total_uncompressed,
            "skipped_sensitive": skipped_sensitive,
            "skipped_excluded": skipped_excluded,
        }
    except _ZipLimitError as exc:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return False, None, {"error": exc.detail, "limit_reason": exc.reason}
    except OverflowError:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return False, None, {
            "error": f"文件夹「{src_dir.name}」打包后超过企业微信 {format_file_size(max_zip_bytes)} 单文件上限"
        }
    except Exception as exc:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return False, None, {"error": f"打包文件夹「{src_dir.name}」失败：{exc}"}


def check_bridge_status(port: int, timeout: float = 1.5) -> dict[str, Any]:
    """Query GET /ping on the running notifier bridge to check reachability and WeCom status."""
    ok, _code, data, err = get_json_loopback(port, "/ping", timeout=timeout)
    if ok:
        data.setdefault("reachable", True)
        return data
    return {"reachable": False, "ok": False, "error": err or "unreachable"}


def _launch_notifier_background() -> tuple[bool, str]:
    """Launch notifier --minimized detached in the background (no console window)."""
    if getattr(sys, "frozen", False):
        cmd = [str(Path(sys.executable).resolve()), "--minimized"]
    else:
        app_script = APP_DIR / "app.py"
        if not app_script.is_file():
            return False, f"找不到主程序：{app_script}"
        py_exe = detect_python_exe(gui=True)
        cmd = [py_exe, str(app_script), "--minimized"]
    flags = (
        getattr(subprocess, "CREATE_NO_WINDOW", 0)
        | getattr(subprocess, "DETACHED_PROCESS", 0)
        | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    )
    try:
        subprocess.Popen(
            cmd,
            cwd=str(APP_DIR),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            creationflags=flags,
            close_fds=True,
        )
        return True, ""
    except Exception as exc:
        return False, f"自动启动推送助手失败：{exc}"


def _is_ping_ready(st: dict[str, Any], target_bot_id: str = "") -> tuple[bool, str]:
    """Check /ping readiness using online_bot_ids / primary_connected when present, else legacy wecom_connected."""
    want_bid = str(target_bot_id or "").strip()
    has_online_ids = isinstance(st.get("online_bot_ids"), list)
    has_primary = isinstance(st.get("primary_connected"), bool)

    if want_bid:
        if has_online_ids:
            online_set = {str(x).strip() for x in st["online_bot_ids"] if str(x or "").strip()}
            if want_bid in online_set:
                return True, "online"
            return False, f"指定的企业微信机器人 ({want_bid}) 暂未上线"
        if st.get("wecom_connected", True):
            return True, "online"
        return False, "企业微信长连接暂未上线"

    if has_primary:
        if st["primary_connected"]:
            return True, "online"
        return False, "主机器人企业微信长连接暂未上线"

    if has_online_ids:
        online_set = {str(x).strip() for x in st["online_bot_ids"] if str(x or "").strip()}
        if online_set:
            return True, "online"
        return False, "企业微信长连接暂未上线"

    if st.get("wecom_connected", True):
        return True, "online"
    return False, "企业微信长连接暂未上线"


def ensure_assistant_running_and_online(
    port: int,
    wait_sec: float = 16.0,
    target_bot_id: str = "",
) -> tuple[bool, str]:
    """Ensure local push assistant is running and target WeCom WebSocket is connected."""
    st = check_bridge_status(port, timeout=1.2)
    launched = False
    last_reason = "企业微信长连接暂未上线"
    if st.get("reachable"):
        ok_r, reason_r = _is_ping_ready(st, target_bot_id=target_bot_id)
        if ok_r:
            return True, "online"
        last_reason = reason_r
        if st.get("wecom_configured") is False:
            return False, "推送助手已运行，但尚未配置企业微信 BotID/Secret，请先在主界面完成配置。"
    else:
        ok_launch, err_launch = _launch_notifier_background()
        if not ok_launch:
            return False, err_launch
        launched = True

    deadline = time.monotonic() + max(2.0, float(wait_sec))
    last_st = st
    while time.monotonic() < deadline:
        time.sleep(0.5)
        cur = check_bridge_status(port, timeout=1.2)
        last_st = cur
        if cur.get("reachable"):
            ok_r, reason_r = _is_ping_ready(cur, target_bot_id=target_bot_id)
            if ok_r:
                return True, "online"
            last_reason = reason_r
            if cur.get("wecom_configured") is False:
                return False, "推送助手已启动，但尚未配置企业微信 BotID/Secret，请先在主界面完成配置。"

    if last_st.get("reachable"):
        return False, f"推送助手已运行，但{last_reason}（请打开主界面检查网络或配置）。"
    if launched:
        return False, f"已尝试自动启动推送助手，但本地服务 (127.0.0.1:{port}) 未在 {int(wait_sec)} 秒内就绪。"
    return False, f"无法连接推送助手本地服务 (127.0.0.1:{port})。"


def post_tray_balloon(title: str, text: str, *, port: int | None = None, timeout: float = 2.0) -> bool:
    """Request the running push assistant to show a native Windows tray balloon."""
    cfg = load_config()
    target_port = int(port if port is not None else cfg.get("server_port", 18765))
    ok, _code, _data, _err = post_json_loopback(
        target_port,
        "/notify_balloon",
        {"title": title, "text": text},
        timeout=timeout,
    )
    return ok


def _mask_privacy_feedback_error(err_txt: str, sensitive_tokens: list[str]) -> str:
    """Hide filenames and local paths from GUI feedback popups when privacy_mode is enabled."""
    out = str(err_txt or "").strip() or "发送失败"
    for tok in sorted({str(t) for t in sensitive_tokens if str(t or "").strip()}, key=len, reverse=True):
        if tok in out:
            out = out.replace(f"文件「{tok}」", "隐私文件")
            out = out.replace(f"图片「{tok}」", "隐私图片")
            out = out.replace(f"「{tok}」", "隐私文件")
            out = out.replace(tok, "隐私文件")
    return out


def show_windows_message(title: str, text: str, *, kind: str = "info") -> None:
    """Display a lightweight native Win32 MessageBox (no Tkinter startup lag)."""
    if sys.platform != "win32":
        return
    flags = 0x00001000  # MB_SYSTEMMODAL / topmost
    if kind == "error":
        flags |= 0x00000010  # MB_ICONERROR
    elif kind == "warn":
        flags |= 0x00000030  # MB_ICONWARNING
    else:
        flags |= 0x00000040  # MB_ICONINFORMATION
    try:
        from ctypes import wintypes

        u32 = ctypes.WinDLL("user32", winmode=0x00000800)
        u32.MessageBoxW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
        u32.MessageBoxW.restype = ctypes.c_int
        u32.MessageBoxW(None, str(text), str(title), flags)
    except Exception:
        pass


def send_file_via_bridge(
    file_path: str | Path,
    *,
    media_type: str = "auto",
    chatid: str = "",
    caption: str = "",
    bot_id: str = "",
    conversation_id: str = "",
    workspace_path: str = "",
    port: int | None = None,
    timeout: float = DEFAULT_SEND_TIMEOUT_SEC,
    display_name: str = "",
    source_path: str = "",
    notify_balloon: bool = False,
) -> tuple[bool, dict[str, Any]]:
    """Send a single local file through the running notifier's POST /send_file endpoint."""
    unsafe = has_unsafe_windows_path_syntax(file_path)
    if unsafe is not None:
        return False, {"ok": False, "path": str(file_path), "error": f"安全拦截：禁止发送不安全路径格式（{unsafe}）"}
    resolved = safe_resolve_path(file_path)
    if resolved is None or not resolved.is_file():
        return False, {"ok": False, "path": str(file_path), "error": f"本地文件不存在：{file_path}"}

    cfg = load_config()
    target_port = int(port if port is not None else cfg.get("server_port", 18765))
    token = get_or_create_bridge_token()
    payload: dict[str, Any] = {
        "path": str(resolved),
        "media_type": (media_type or "auto").strip().lower() or "auto",
    }
    if chatid.strip():
        payload["chatid"] = chatid.strip()
    if caption.strip():
        payload["caption"] = caption.strip()
    if bot_id.strip():
        payload["bot_id"] = bot_id.strip()
    eff_conv = (conversation_id or os.environ.get("ANTIGRAVITY_CONVERSATION_ID") or "").strip()
    if eff_conv:
        payload["conversation_id"] = eff_conv
    eff_ws = (workspace_path or source_path or "").strip()
    if eff_ws:
        payload["workspace_path"] = eff_ws
    if display_name.strip():
        payload["display_name"] = display_name.strip()
    if source_path.strip():
        payload["source_path"] = source_path.strip()
    if notify_balloon:
        payload["notify_balloon"] = True

    body = sanitize_utf8_text(json.dumps(payload, ensure_ascii=False)).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{target_port}/send_file",
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-Bridge-Token": token,
        },
    )
    try:
        with urlopen_loopback(req, timeout=timeout) as resp:
            raw = resp.read(MAX_BRIDGE_RESPONSE_BYTES).decode("utf-8", errors="replace")
            data = json.loads(raw) if raw.strip() else {"ok": True}
            if not isinstance(data, dict):
                data = {"ok": True, "detail": str(data)}
            return bool(data.get("ok", True)), data
    except urllib.error.HTTPError as exc:
        err_raw = ""
        try:
            err_raw = exc.read(65536).decode("utf-8", errors="replace")
        except Exception:
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        parsed: dict[str, Any] = {}
        if err_raw.strip():
            try:
                obj = json.loads(err_raw)
                if isinstance(obj, dict):
                    parsed = obj
            except json.JSONDecodeError:
                pass
        msg = str(parsed.get("error") or parsed.get("detail") or f"HTTP {exc.code}: {exc.reason}")
        if exc.code == 404 and not parsed.get("error") and not parsed.get("detail"):
            launcher_hint = Path(get_launcher_display_path()).name
            msg = f"运行中的推送助手尚未加载 /send_file 接口，请重启「{launcher_hint}」后再试。"
        parsed.setdefault("ok", False)
        parsed.setdefault("path", str(resolved))
        parsed["error"] = msg
        parsed["http_status"] = exc.code
        return False, parsed
    except (TimeoutError, socket.timeout):
        return False, {
            "ok": False,
            "status": "timeout",
            "path": str(resolved),
            "error": (
                f"上传超时（超过 {int(timeout)} 秒未收到本地桥接响应），"
                "文件可能较大或网络较慢，请稍后在企业微信核对是否已送达，或调大 --timeout 后重试。"
            ),
        }
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (TimeoutError, socket.timeout)) or "timed out" in str(reason or "").lower():
            return False, {
                "ok": False,
                "status": "timeout",
                "path": str(resolved),
                "error": (
                    f"上传超时（超过 {int(timeout)} 秒未收到本地桥接响应），"
                    "文件可能较大或网络较慢，请稍后在企业微信核对是否已送达，或调大 --timeout 后重试。"
                ),
            }
        return False, {
            "ok": False,
            "path": str(resolved),
            "error": (
                f"无法连接推送助手本地服务 (127.0.0.1:{target_port})：{exc.reason}。"
                f"请先启动推送助手（{get_launcher_display_path()}）。"
            ),
        }
    except Exception as exc:
        return False, {"ok": False, "path": str(resolved), "error": f"发送文件请求异常：{exc}"}


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="通过运行中的 Antigravity 推送助手将指定本地文件或文件夹直接发送到企业微信（单文件上限 20 MB）。",
    )
    parser.add_argument(
        "files",
        nargs="*",
        help="要发送的一个或多个本地文件/文件夹路径（支持相对路径或绝对路径；文件夹会自动安全打包为 ZIP）",
    )
    parser.add_argument(
        "--files-from",
        dest="files_from",
        default="",
        help="从文本文件逐行读取待发送路径（支持 UTF-16LE/UTF-8，供 Windows 右键「发送到」使用）",
    )
    parser.add_argument(
        "--delete-files-from",
        action="store_true",
        dest="delete_files_from",
        help="读取完 --files-from 列表文件后自动删除该临时文件",
    )
    parser.add_argument(
        "-t",
        "--type",
        dest="media_type",
        choices=("auto", "file", "image", "video", "voice"),
        default="auto",
        help="发送类型：auto（默认，<=10MB 的 PNG/JPG/GIF 按图片发，其余按文件发）或显式指定 file/image/video/voice",
    )
    parser.add_argument(
        "--chatid",
        default="",
        help="可选：指定接收人 UserID 或群聊 ChatID（留空则发给推送助手当前绑定的默认接收人）",
    )
    parser.add_argument(
        "--bot-id",
        dest="bot_id",
        default="",
        help="可选：显式指定发送的企业微信机器人 BotID（留空则自动按会话/项目专属机器人或主机器人路由）",
    )
    parser.add_argument(
        "--conv-id",
        dest="conv_id",
        default="",
        help="可选：关联的 Antigravity 对话 ID（用于自动匹配来源机器人）",
    )
    parser.add_argument(
        "-m",
        "--caption",
        default="",
        help="可选：随文件附带发送一条文字说明（多文件时仅附带在最后一个成功文件之后）",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="可选：覆盖本地监听端口（默认读取 data/config.json 中的 server_port）",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_SEND_TIMEOUT_SEC,
        help=f"单文件上传发送超时秒数（默认 {int(DEFAULT_SEND_TIMEOUT_SEC)} 秒）",
    )
    parser.add_argument(
        "--auto-start",
        action="store_true",
        dest="auto_start",
        help="若推送助手未运行，自动静默启动并等待企业微信长连接上线后再发送",
    )
    parser.add_argument(
        "--gui-feedback",
        action="store_true",
        dest="gui_feedback",
        help="启用桌面气泡进度/结果提示，出错时弹出原生提示框（适合无黑框 pythonw.exe / 右键发送到）",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="以 JSON 格式输出结果（便于脚本与 AI Agent 解析）",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdio()
    args = build_arg_parser().parse_args(argv)

    raw_inputs: list[str] = list(args.files or [])
    if args.files_from:
        list_p = Path(args.files_from)
        try:
            raw_inputs.extend(read_paths_from_file(list_p))
        except Exception as exc:
            msg = f"读取待发送文件列表失败：{exc}"
            if args.gui_feedback:
                show_windows_message(APP_NAME, msg, kind="error")
            elif args.as_json:
                print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False, indent=2))
            else:
                print(f"❌ {msg}", file=sys.stderr)
            return 1
        finally:
            if args.delete_files_from:
                try:
                    list_p.unlink(missing_ok=True)
                except OSError:
                    pass

    inputs = _dedupe_paths(raw_inputs)
    if not inputs:
        msg = "未指定任何要发送的文件或文件夹。"
        if args.gui_feedback:
            show_windows_message(APP_NAME, msg, kind="info")
        elif args.as_json:
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False, indent=2))
        else:
            print(f"❌ {msg}", file=sys.stderr)
        return 2

    cfg = load_config()
    privacy_mode = bool(cfg.get("privacy_mode", False))
    target_port = int(args.port if args.port is not None else cfg.get("server_port", 18765))

    if args.auto_start:
        ok_ready, err_ready = ensure_assistant_running_and_online(
            target_port,
            target_bot_id=args.bot_id,
        )
        if not ok_ready:
            if args.gui_feedback:
                show_windows_message(APP_NAME, f"无法发送到企业微信：\n{err_ready}", kind="error")
            elif args.as_json:
                print(json.dumps({"ok": False, "error": err_ready}, ensure_ascii=False, indent=2))
            else:
                print(f"❌ {err_ready}", file=sys.stderr)
            return 1

    total = len(inputs)
    if args.gui_feedback:
        if privacy_mode:
            start_txt = (
                "正在发送 1 个隐私文件到企业微信..."
                if total == 1
                else f"正在发送 {total} 个隐私项目到企业微信..."
            )
        else:
            first_name = Path(inputs[0]).name or inputs[0]
            start_txt = (
                f"正在发送「{first_name}」到企业微信..."
                if total == 1
                else f"正在发送 {total} 个项目到企业微信（{first_name} 等）..."
            )
        post_tray_balloon("正在推送到企业微信", start_txt, port=target_port)

    results: list[dict[str, Any]] = []
    all_ok = True
    total_sent_bytes = 0
    sent_names: list[str] = []
    failed_lines: list[str] = []
    caption_text = (args.caption or "").strip()
    caption_sent = False
    caption_error = ""
    caption_retry_info: dict[str, Any] | None = None
    caption_ambiguous_groups: list[dict[str, Any]] = []
    caption_attempt: dict[str, Any] | None = None
    delivered_groups: dict[tuple[str, str], dict[str, Any]] = {}

    # Pre-check which items are locally reachable so --caption targets the last sendable item
    # rather than silently dropping if the final item is a missing/invalid path.
    sendable_indices: list[int] = []
    for idx_chk, fpath_chk in enumerate(inputs):
        if has_unsafe_windows_path_syntax(fpath_chk) is not None:
            continue
        p_chk = safe_resolve_path(fpath_chk)
        if p_chk is not None and (p_chk.is_file() or p_chk.is_dir()):
            sendable_indices.append(idx_chk)
    last_sendable_idx = sendable_indices[-1] if sendable_indices else (total - 1)

    for idx, fpath in enumerate(inputs):
        cap = caption_text if (caption_text and idx == last_sendable_idx) else ""
        if has_unsafe_windows_path_syntax(fpath) is not None:
            err_msg = f"安全拦截：禁止发送不安全路径格式（{has_unsafe_windows_path_syntax(fpath)}）"
            res = {"ok": False, "path": str(fpath), "error": err_msg}
            results.append(res)
            all_ok = False
            if privacy_mode:
                safe_err = _mask_privacy_feedback_error(err_msg, [str(fpath), Path(fpath).name])
                failed_lines.append(f"• 第 {idx + 1} 个隐私项目：{safe_err}")
            else:
                failed_lines.append(f"• {fpath}：{err_msg}")
            if not args.as_json and not args.gui_feedback:
                print(f"❌ 发送失败 [{fpath}]: {err_msg}", file=sys.stderr)
            continue

        src_p = Path(fpath).expanduser()
        temp_zip_dir: str = ""
        send_target: Path = src_p
        display_name = ""
        source_path = ""
        zip_meta: dict[str, Any] = {}

        if src_p.is_dir():
            ok_zip, zip_p, zip_meta = package_directory_to_zip(src_p)
            if not ok_zip or zip_p is None:
                err_msg = str(zip_meta.get("error") or "文件夹打包失败")
                res = {"ok": False, "path": str(src_p), "error": err_msg}
                results.append(res)
                all_ok = False
                if privacy_mode:
                    safe_err = _mask_privacy_feedback_error(err_msg, [str(src_p), str(fpath), src_p.name])
                    failed_lines.append(f"• 第 {idx + 1} 个隐私项目：{safe_err}")
                else:
                    failed_lines.append(f"• {src_p.name or fpath}：{err_msg}")
                if not args.as_json and not args.gui_feedback:
                    print(f"❌ 发送失败 [{fpath}]: {err_msg}", file=sys.stderr)
                continue
            temp_zip_dir = str(zip_meta.get("temp_dir") or "")
            send_target = zip_p
            display_name = str(zip_meta.get("display_name") or zip_p.name)
            source_path = str(zip_meta.get("source_dir") or src_p.resolve())

        try:
            ok, res = send_file_via_bridge(
                send_target,
                media_type=args.media_type,
                chatid=args.chatid,
                caption=cap,
                bot_id=args.bot_id,
                conversation_id=args.conv_id,
                port=target_port,
                timeout=args.timeout,
                display_name=display_name,
                source_path=source_path,
                notify_balloon=False,
            )
        finally:
            if temp_zip_dir:
                shutil.rmtree(temp_zip_dir, ignore_errors=True)

        if zip_meta:
            res.setdefault("packaged_from_dir", source_path)
            res.setdefault("packaged_file_count", zip_meta.get("file_count", 0))
            if zip_meta.get("skipped_sensitive"):
                res["skipped_sensitive_count"] = len(zip_meta["skipped_sensitive"])

        results.append(res)
        if not ok:
            all_ok = False
            err_txt = str(res.get("error") or res.get("detail") or "未知错误")
            if privacy_mode:
                safe_err = _mask_privacy_feedback_error(
                    err_txt,
                    [str(src_p), str(fpath), source_path, str(src_p.parent), display_name, src_p.name],
                )
                failed_lines.append(f"• 第 {idx + 1} 个隐私文件：{safe_err}")
            else:
                failed_lines.append(f"• {display_name or src_p.name or fpath}：{err_txt}")
            if not args.as_json and not args.gui_feedback:
                print(f"❌ 发送失败 [{fpath}]: {err_txt}", file=sys.stderr)
        else:
            sent_name = str(res.get("filename") or display_name or src_p.name)
            actual_bot = str(res.get("bot_id") or args.bot_id or "").strip()
            actual_chat = str(res.get("chatid") or args.chatid or "").strip()
            resolved_sent = safe_resolve_path(res.get("path") or src_p)
            item_ws = source_path or (str(resolved_sent.parent) if resolved_sent is not None else str(src_p.resolve().parent))
            grp_key = (actual_bot, actual_chat)
            grp_entry = delivered_groups.get(grp_key)
            if grp_entry is None:
                delivered_groups[grp_key] = {
                    "bot_id": actual_bot,
                    "chatid": actual_chat,
                    "workspace_path": item_ws,
                    "files": [sent_name],
                }
            else:
                grp_entry["files"].append(sent_name)

            if cap:
                if res.get("caption_ok"):
                    caption_sent = True
                else:
                    cap_det = str(res.get("caption_detail") or "")
                    cap_status = str(res.get("caption_status") or "").strip().lower()
                    cap_unconf = (
                        bool(res.get("caption_unconfirmed"))
                        or cap_status in ("unconfirmed", "partial")
                        or ("未确认" in cap_det)
                        or ("未收到企业微信回执" in cap_det)
                    )
                    caption_attempt = {
                        "bot_id": actual_bot,
                        "chatid": actual_chat,
                        "workspace_path": item_ws,
                        "unconfirmed": cap_unconf,
                        "detail": cap_det,
                        "result_index": len(results) - 1,
                        "files": [sent_name],
                    }

            total_sent_bytes += int(res.get("size") or 0)
            sent_names.append(sent_name)
            if not args.as_json and not args.gui_feedback:
                print(f"✅ {res.get('detail') or '发送成功'} ({res.get('path') or fpath})")
                if cap and res.get("caption_ok") is False:
                    print(f"⚠️ 文件已送达，但附带说明发送失败：{res.get('caption_detail', '')}", file=sys.stderr)

    # Standalone caption delivery/retry:
    # 1) Never retry an unconfirmed inline caption (avoid duplicate delivery).
    # 2) Reuse the exact delivered (bot_id, chatid, workspace_path) rather than falling back to primary.
    # 3) If multiple files went to distinct (bot_id, chatid) groups and the caption file itself failed,
    #    refuse to guess which group owns the caption.
    if caption_text and sent_names and not caption_sent:
        eff_cid_cap = (args.conv_id or os.environ.get("ANTIGRAVITY_CONVERSATION_ID") or "").strip()

        def _post_standalone_caption(
            cap_bot: str,
            cap_chat: str,
            cap_ws: str,
            group_files: list[str],
        ) -> tuple[bool, dict[str, Any], str]:
            cap_payload: dict[str, Any] = {
                "caption_only": True,
                "caption": caption_text,
            }
            if cap_chat:
                cap_payload["chatid"] = cap_chat
            if cap_bot:
                cap_payload["bot_id"] = cap_bot
            if cap_ws:
                cap_payload["workspace_path"] = cap_ws
            if eff_cid_cap:
                cap_payload["conversation_id"] = eff_cid_cap
            ok_c, _code_c, data_c, err_c = post_json_loopback(
                target_port,
                "/send_file",
                cap_payload,
                timeout=20.0,
            )
            c_ok = bool(ok_c and data_c.get("ok", True))
            c_err = "" if c_ok else str(data_c.get("error") or data_c.get("detail") or err_c or "附带说明补发失败")
            info_c = {
                "ok": c_ok,
                "bot_id": str(data_c.get("bot_id") or cap_bot),
                "chatid": str(data_c.get("chatid") or cap_chat),
                "unconfirmed": bool(data_c.get("unconfirmed", False)),
                "files": list(group_files),
            }
            if c_err:
                info_c["error"] = c_err
            return c_ok, info_c, c_err

        if caption_attempt is not None:
            r_idx = int(caption_attempt["result_index"])
            if caption_attempt["unconfirmed"]:
                all_ok = False
                caption_error = (
                    f"附带说明未收到企业微信回执（状态未确认），为避免重复发送未自动重试："
                    f"{caption_attempt['detail'] or '请先核对企业微信收件记录'}"
                )
                results[r_idx]["caption_unconfirmed"] = True
                results[r_idx]["caption_status"] = "unconfirmed"
                failed_lines.append(f"• 附带说明：{caption_error}")
                if not args.as_json and not args.gui_feedback:
                    print(f"⚠️ {caption_error}", file=sys.stderr)
            else:
                grp_files = list(
                    (delivered_groups.get((caption_attempt["bot_id"], caption_attempt["chatid"])) or {}).get("files")
                    or caption_attempt["files"]
                )
                c_ok, caption_retry_info, c_err = _post_standalone_caption(
                    caption_attempt["bot_id"],
                    caption_attempt["chatid"],
                    caption_attempt["workspace_path"],
                    grp_files,
                )
                if c_ok:
                    caption_sent = True
                    results[r_idx]["caption_ok"] = True
                    results[r_idx]["caption_status"] = "sent"
                    results[r_idx]["caption_retried"] = True
                    results[r_idx]["caption_bot_id"] = caption_retry_info["bot_id"]
                    results[r_idx]["caption_chatid"] = caption_retry_info["chatid"]
                else:
                    all_ok = False
                    caption_error = c_err
                    results[r_idx]["caption_ok"] = False
                    results[r_idx]["caption_retry_error"] = c_err
                    if caption_retry_info.get("unconfirmed"):
                        results[r_idx]["caption_unconfirmed"] = True
                        results[r_idx]["caption_status"] = "unconfirmed"
                    failed_lines.append(f"• 附带说明补发失败：{c_err}")
                    if not args.as_json and not args.gui_feedback:
                        print(f"⚠️ 文件已送达，但附带说明补发失败：{c_err}", file=sys.stderr)
        else:
            # The file carrying --caption failed before sending; inspect delivered target groups
            if len(delivered_groups) == 1:
                only_grp = next(iter(delivered_groups.values()))
                c_ok, caption_retry_info, c_err = _post_standalone_caption(
                    only_grp["bot_id"],
                    only_grp["chatid"],
                    only_grp["workspace_path"],
                    only_grp["files"],
                )
                if c_ok:
                    caption_sent = True
                else:
                    all_ok = False
                    caption_error = c_err
                    failed_lines.append(f"• 附带说明补发失败：{c_err}")
                    if not args.as_json and not args.gui_feedback:
                        print(f"⚠️ 部分文件已送达，但附带说明补发失败：{c_err}", file=sys.stderr)
            else:
                all_ok = False
                caption_ambiguous_groups = [
                    {"bot_id": g["bot_id"], "chatid": g["chatid"], "files": list(g["files"])}
                    for g in delivered_groups.values()
                ]
                caption_error = (
                    f"已送达的文件分属 {len(caption_ambiguous_groups)} 个不同收件人/机器人，"
                    "无法自动确定附言归属；请使用 --bot-id 与 --chatid 明确指定目标后单独发送附言"
                )
                failed_lines.append(f"• 附带说明：{caption_error}")
                if not args.as_json and not args.gui_feedback:
                    print(f"⚠️ {caption_error}", file=sys.stderr)

    if args.gui_feedback:
        if all_ok:
            sz_all = format_file_size(total_sent_bytes)
            if privacy_mode:
                if len(sent_names) == 1:
                    ok_txt = f"已发送 1 个隐私文件 ({sz_all}) 到企业微信！"
                else:
                    ok_txt = f"已发送 {len(sent_names)} 个隐私文件（共 {sz_all}）到企业微信！"
            elif len(sent_names) == 1:
                ok_txt = f"已发送「{sent_names[0]}」({sz_all}) 到企业微信！"
            else:
                preview = "、".join(sent_names[:3]) + (" 等" if len(sent_names) > 3 else "")
                ok_txt = f"已发送 {len(sent_names)} 个文件（{preview}，共 {sz_all}）到企业微信！"
            balloon_ok = post_tray_balloon("✅ 发送成功 · 企业微信", ok_txt, port=target_port)
            if not balloon_ok:
                show_windows_message(APP_NAME, f"✅ {ok_txt}", kind="info")
        else:
            summary_parts: list[str] = []
            if sent_names:
                unit_lbl = "隐私文件" if privacy_mode else "文件"
                summary_parts.append(f"已成功发送 {len(sent_names)} 个{unit_lbl}。")
            summary_parts.append(f"以下 {len(failed_lines)} 项发送失败：")
            summary_parts.extend(failed_lines[:8])
            if len(failed_lines) > 8:
                summary_parts.append(f"… 等共 {len(failed_lines)} 项失败")
            show_windows_message(APP_NAME, "\n".join(summary_parts), kind="error")

    if args.as_json:
        if len(results) == 1:
            out: Any = dict(results[0])
            if caption_text and not caption_sent:
                if out.get("ok"):
                    out["file_ok"] = True
                out["ok"] = False
                out["caption_ok"] = False
                if caption_error:
                    out["error"] = caption_error
            if caption_retry_info is not None:
                out["caption_retry"] = caption_retry_info
        else:
            out = {"ok": all_ok, "results": results}
            if caption_text:
                out["caption_ok"] = caption_sent
                if caption_error:
                    out["caption_error"] = caption_error
                if caption_retry_info is not None:
                    out["caption_retry"] = caption_retry_info
                if caption_ambiguous_groups:
                    out["caption_ambiguous_groups"] = caption_ambiguous_groups
        print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
