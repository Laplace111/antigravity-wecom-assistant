# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for building standalone Antigravity推送助手.exe (one-file, Windows GUI)."""
from __future__ import annotations

from pathlib import Path
from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo,
    StringFileInfo,
    StringStruct,
    StringTable,
    VarFileInfo,
    VarStruct,
    VSVersionInfo,
)

ROOT = Path(SPECPATH).resolve()

DATAS = []
icon_file = ROOT / "assets" / "app.ico"
if icon_file.is_file():
    DATAS.append((str(icon_file), "assets"))

skill_file = ROOT / "skills" / "wecom-ask-user" / "SKILL.md"
if skill_file.is_file():
    DATAS.append((str(skill_file), "skills/wecom-ask-user"))

HIDDENIMPORTS = [
    # All project modules (ensures lazy/dynamic imports and CLI subcommands are bundled)
    "agy_controller",
    "app",
    "ask_wecom",
    "bridge_client",
    "config_store",
    "hook_dispatch",
    "interactive_gate",
    "net_utils",
    "path_security",
    "plan1_smart_push",
    "plan2_advanced_cards",
    "plan3_progress_dashboard",
    "plan4_mobile_settings",
    "plan8_coalesce_feedback",
    "project_bot_ui",
    "push_modes",
    "send_file",
    "system_presence",
    "transcript_parser",
    "tray_icon",
    "ui_theme",
    "wecom_bot",
    "wecom_cards",
    "wecom_crypto",
    "win_security",
    # Pillow & Tkinter plugins
    "PIL._tkinter_finder",
    "PIL.Image",
    "PIL.ImageDraw",
    "PIL.ImageTk",
    "PIL.IcoImagePlugin",
    "PIL.PngImagePlugin",
    "PIL.JpegImagePlugin",
    "PIL.GifImagePlugin",
    "PIL.BmpImagePlugin",
    "PIL.WebPImagePlugin",
    "tkinter",
    "tkinter.ttk",
    "tkinter.filedialog",
    "tkinter.messagebox",
    "tkinter.scrolledtext",
    "winsound",
    # aiohttp & runtime dependencies
    "aiohttp",
    "aiohttp.client",
    "aiohttp.connector",
    "aiohttp.http_websocket",
    "aiohttp._websocket",
    "aiohappyeyeballs",
    "aiosignal",
    "attrs",
    "frozenlist",
    "multidict",
    "propcache",
    "yarl",
    "idna",
    "charset_normalizer",
]

EXCLUDES = [
    "numpy",
    "scipy",
    "pandas",
    "matplotlib",
    "PyQt5",
    "PyQt6",
    "PySide2",
    "PySide6",
    "wx",
    "torch",
    "tensorflow",
    "cv2",
    "sklearn",
    "pytest",
    "IPython",
    "jupyter",
    "notebook",
    "sphinx",
    "docutils",
    "tkinter.test",
    "test",
    "idlelib",
    "turtledemo",
]

VERSION_INFO = VSVersionInfo(
    ffi=FixedFileInfo(
        filevers=(1, 1, 0, 0),
        prodvers=(1, 1, 0, 0),
        mask=0x3F,
        flags=0x0,
        OS=0x40004,
        fileType=0x1,
        subtype=0x0,
        date=(0, 0),
    ),
    kids=[
        StringFileInfo(
            [
                StringTable(
                    "080404B0",
                    [
                        StringStruct("CompanyName", "Community Open Source"),
                        StringStruct("FileDescription", "Unofficial WeCom Push & Control Assistant for Antigravity（非官方企业微信推送与桌面托盘）"),
                        StringStruct("FileVersion", "1.1.0.0"),
                        StringStruct("InternalName", "Antigravity推送助手"),
                        StringStruct("OriginalFilename", "Antigravity推送助手.exe"),
                        StringStruct("ProductName", "Unofficial WeCom Push & Control Assistant for Antigravity"),
                        StringStruct("ProductVersion", "1.1.0.0"),
                    ],
                )
            ]
        ),
        VarFileInfo([VarStruct("Translation", [0x0804, 1200])]),
    ],
)

a = Analysis(
    [str(ROOT / "exe_entry.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=DATAS,
    hiddenimports=HIDDENIMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDES,
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="Antigravity推送助手",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(icon_file) if icon_file.is_file() else None,
    version=VERSION_INFO,
)
