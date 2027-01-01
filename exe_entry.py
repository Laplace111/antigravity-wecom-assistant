"""Unified entry point for the packaged Windows EXE (Antigravity推送助手.exe).

Routes lightweight CLI subcommands BEFORE importing Tkinter or GUI modules:
  - ``--hook-dispatch`` : Antigravity lifecycle hook handler (reads stdin JSON, writes stdout JSON)
  - ``--send-file ...`` : Push local files/folders to WeCom (also used by Explorer SendTo shortcut)
  - ``--ask-wecom ...`` : Ask user on WeCom and wait for reply
  - (default / ``--minimized``) : Launch the desktop settings GUI + Windows system tray notifier
"""
from __future__ import annotations

import ctypes
import io
import os
import sys
import traceback
from pathlib import Path

IS_FROZEN = bool(getattr(sys, "frozen", False))
APP_DIR = Path(sys.executable).resolve().parent if IS_FROZEN else Path(__file__).resolve().parent
if not IS_FROZEN and str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))


def _stream_is_usable(stream: object | None) -> bool:
    if stream is None:
        return False
    cls_name = type(stream).__name__
    if cls_name == "NullWriter":
        return False
    try:
        fn = getattr(stream, "fileno", None)
        if callable(fn):
            return int(fn()) >= 0
    except Exception:
        pass
    return hasattr(stream, "read") or hasattr(stream, "write")


def _reattach_windows_std_handle(std_id: int, is_input: bool) -> object | None:
    """Attach a valid inherited Windows pipe/file std handle in a GUI-subsystem EXE."""
    if os.name != "nt":
        return None
    try:
        import msvcrt

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetStdHandle.argtypes = [ctypes.c_ulong]
        kernel32.GetStdHandle.restype = ctypes.c_void_p
        kernel32.GetFileType.argtypes = [ctypes.c_void_p]
        kernel32.GetFileType.restype = ctypes.c_ulong

        handle = kernel32.GetStdHandle(std_id & 0xFFFFFFFF)
        invalid = ctypes.c_void_p(-1).value
        if not handle or handle == invalid:
            return None
        # FILE_TYPE_UNKNOWN (0) means no valid underlying pipe/disk/char handle
        if kernel32.GetFileType(handle) == 0:
            return None
        flags = os.O_RDONLY if is_input else os.O_WRONLY
        fd = msvcrt.open_osfhandle(int(handle), flags)
        raw = io.open(fd, "rb" if is_input else "wb", buffering=0, closefd=False)
        return io.TextIOWrapper(
            raw,
            encoding="utf-8",
            errors="replace",
            line_buffering=(not is_input),
        )
    except Exception:
        return None


def _ensure_cli_stdio() -> None:
    """Ensure stdin/stdout/stderr work cleanly with UTF-8 pipes even under --windowed EXE."""
    specs = (
        ("stdin", -10, True),
        ("stdout", -11, False),
        ("stderr", -12, False),
    )
    for attr, std_id, is_input in specs:
        cur = getattr(sys, attr, None)
        if not _stream_is_usable(cur):
            attached = _reattach_windows_std_handle(std_id, is_input)
            if attached is not None:
                setattr(sys, attr, attached)
            elif is_input:
                setattr(sys, attr, io.StringIO(""))
            else:
                setattr(sys, attr, open(os.devnull, "w", encoding="utf-8"))
        else:
            reconf = getattr(cur, "reconfigure", None)
            if callable(reconf):
                try:
                    reconf(encoding="utf-8", errors="replace")
                except Exception:
                    pass


def _show_fatal_dialog(title: str, detail: str) -> None:
    if os.name != "nt":
        return
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.MessageBoxW(0, str(detail), str(title), 0x10)
    except Exception:
        pass


def _flush_cli_stdio() -> None:
    for attr in ("stdout", "stderr"):
        stream = getattr(sys, attr, None)
        if stream is not None:
            try:
                stream.flush()
            except Exception:
                pass


def dispatch(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = args[0] if args else ""

    if cmd == "--hook-dispatch":
        _ensure_cli_stdio()
        try:
            import hook_dispatch

            hook_dispatch.main()
            return 0
        finally:
            _flush_cli_stdio()

    if cmd == "--send-file":
        _ensure_cli_stdio()
        try:
            import send_file

            rc = send_file.main(args[1:])
            return int(rc or 0)
        finally:
            _flush_cli_stdio()

    if cmd == "--ask-wecom":
        _ensure_cli_stdio()
        try:
            import ask_wecom

            rc = ask_wecom.main(args[1:])
            return int(rc or 0)
        finally:
            _flush_cli_stdio()

    # Normal GUI / tray launch
    try:
        import app

        app.main()
        return 0
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 0
    except Exception:
        tb = traceback.format_exc()
        try:
            from config_store import append_log

            append_log(f"主程序启动致命异常:\n{tb}")
        except Exception:
            pass
        _show_fatal_dialog(
            "Antigravity IM 推送助手 - 启动失败",
            f"程序启动时遇到未处理异常，详情已记录到 data/runtime.log：\n\n{tb[-1200:]}",
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(dispatch())
