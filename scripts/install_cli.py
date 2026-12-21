#!/usr/bin/env python3
"""Install or uninstall the global `wechat-keep` CLI symlink under ~/.local/bin."""

from __future__ import annotations

import argparse
import os
import stat
from pathlib import Path

DEFAULT_BIN_DIR = Path.home() / ".local" / "bin"
DEFAULT_NAME = "wechat-keep"


def install(script_path: Path, bin_dir: Path = DEFAULT_BIN_DIR, name: str = DEFAULT_NAME) -> Path:
    if not script_path.is_file():
        raise FileNotFoundError(f"Target script not found: {script_path}")
    mode = script_path.stat().st_mode
    if not (mode & stat.S_IXUSR):
        script_path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    bin_dir.mkdir(parents=True, exist_ok=True)
    link_path = bin_dir / name
    if link_path.is_symlink() or link_path.exists():
        if link_path.is_symlink() and link_path.resolve() == script_path.resolve():
            return link_path
        link_path.unlink()
    link_path.symlink_to(script_path.resolve())
    return link_path


def uninstall(bin_dir: Path = DEFAULT_BIN_DIR, name: str = DEFAULT_NAME) -> bool:
    link_path = bin_dir / name
    if link_path.is_symlink():
        link_path.unlink()
        return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Install/uninstall the wechat-keep CLI shortcut.")
    parser.add_argument("--bin-dir", default=str(DEFAULT_BIN_DIR))
    parser.add_argument("--name", default=DEFAULT_NAME)
    parser.add_argument("--uninstall", action="store_true")
    args = parser.parse_args()

    script_path = Path(__file__).resolve().parent / "wechat_antirecall.py"
    bin_dir = Path(args.bin_dir)
    if args.uninstall:
        removed = uninstall(bin_dir, args.name)
        print("uninstalled" if removed else "not-installed")
        return 0
    installed = install(script_path, bin_dir, args.name)
    in_path = str(bin_dir) in os.environ.get("PATH", "").split(os.pathsep)
    print(f"installed: {installed} (in_path={in_path})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
