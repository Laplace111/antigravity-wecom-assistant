"""Build standalone Antigravity推送助手.exe via PyInstaller."""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SPEC_PATH = ROOT / "Antigravity推送助手.spec"
EXE_NAME = "Antigravity推送助手.exe"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="构建独立的 Windows 单文件 EXE（Antigravity推送助手.exe）")
    parser.add_argument(
        "--no-copy-root",
        action="store_true",
        help="仅保留在 dist/ 目录，不复制到项目根目录",
    )
    parser.add_argument(
        "--keep-build",
        action="store_true",
        help="保留 build/ 中间缓存目录（默认自动清理）",
    )
    args = parser.parse_args(argv)

    # Ensure assets/app.ico exists before PyInstaller packages it
    sys.path.insert(0, str(ROOT))
    from config_store import ensure_app_icon

    ico = ensure_app_icon()
    print(f"[build] Icon ready: {ico}")

    if not SPEC_PATH.is_file():
        print(f"[build] ERROR: spec file not found: {SPEC_PATH}", file=sys.stderr)
        return 1

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        str(SPEC_PATH),
    ]
    print(f"[build] Running: {' '.join(cmd)}")
    proc = subprocess.run(cmd, cwd=str(ROOT))
    if proc.returncode != 0:
        print(f"[build] ERROR: PyInstaller failed with exit code {proc.returncode}", file=sys.stderr)
        return proc.returncode

    dist_exe = ROOT / "dist" / EXE_NAME
    if not dist_exe.is_file():
        print(f"[build] ERROR: expected output not found: {dist_exe}", file=sys.stderr)
        return 1

    size_mb = dist_exe.stat().st_size / (1024 * 1024)
    print(f"[build] Built: {dist_exe} ({size_mb:.2f} MB)")

    if not args.no_copy_root:
        root_exe = ROOT / EXE_NAME
        try:
            shutil.copy2(dist_exe, root_exe)
            print(f"[build] Copied to root: {root_exe}")
        except PermissionError as exc:
            print(
                f"[build] WARN: 无法覆盖 {root_exe}（可能正在运行中），新版本仍保存在 {dist_exe}：{exc}",
                file=sys.stderr,
            )

    if not args.keep_build:
        build_dir = ROOT / "build"
        if build_dir.is_dir():
            shutil.rmtree(build_dir, ignore_errors=True)
            print("[build] Cleaned intermediate build/ directory.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
