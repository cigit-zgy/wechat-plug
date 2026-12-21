#!/usr/bin/env python3
"""Pure-stdlib Mach-O LC_LOAD_WEAK_DYLIB injector/remover for 64-bit arm64 slices."""

from __future__ import annotations

import os
import shutil
import stat
import struct
import tempfile
from pathlib import Path
from typing import List, Tuple

from mach_o import MachOError, open_arm64_slice

LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_SEGMENT_64 = 0x19


def _parse_load_commands(data: bytes, slice_off: int) -> Tuple[int, int, int, int, List[Tuple[int, int, int]]]:
    """Return (ncmds, sizeofcmds, min_sec_off, header_size, [(offset, cmd, cmdsize), ...])."""
    hdr_size = 32
    magic, _cpu, _sub, _ft, ncmds, sizeofcmds, _flags, _res = struct.unpack_from("<IIIIIIII", data, slice_off)
    if magic != 0xFEEDFACF:
        raise MachOError(f"Unsupported Mach-O magic in slice: {magic:#x}")
    pos = slice_off + hdr_size
    end = pos + sizeofcmds
    if end > len(data):
        raise MachOError("Truncated load commands")
    min_sec_off = len(data)
    cmds: List[Tuple[int, int, int]] = []
    for _ in range(ncmds):
        if pos + 8 > end:
            raise MachOError("Load command overflows sizeofcmds")
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            raise MachOError(f"Invalid load command size {cmdsize} at {pos:#x}")
        cmds.append((pos, cmd, cmdsize))
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            nsects = struct.unpack_from("<I", data, pos + 64)[0]
            for s in range(nsects):
                soff = pos + 72 + s * 80
                if soff + 52 <= pos + cmdsize:
                    sec_off = struct.unpack_from("<I", data, soff + 48)[0]
                    if sec_off > 0 and sec_off < min_sec_off:
                        min_sec_off = sec_off
        pos += cmdsize
    return ncmds, sizeofcmds, min_sec_off, hdr_size, cmds


def _dylib_cmd_name(data: bytes, cmd_pos: int, cmdsize: int) -> str:
    if cmdsize < 24:
        return ""
    name_off = struct.unpack_from("<I", data, cmd_pos + 8)[0]
    if name_off < 24 or name_off >= cmdsize:
        return ""
    raw = data[cmd_pos + name_off : cmd_pos + cmdsize]
    nul = raw.find(b"\x00")
    if nul != -1:
        raw = raw[:nul]
    return raw.decode("utf-8", errors="replace")


def has_load_dylib(dylib_path: Path, install_name: str) -> bool:
    macho = open_arm64_slice(dylib_path)
    data = dylib_path.read_bytes()
    _ncmds, _sz, _min_off, _hdr, cmds = _parse_load_commands(data, macho.info.offset)
    for pos, cmd, cmdsize in cmds:
        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB) and _dylib_cmd_name(data, pos, cmdsize) == install_name:
            return True
    return False


def _refuse_symlink(path: Path) -> None:
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise MachOError(f"Refusing to modify non-regular file: {path}")


def _atomic_write(target: Path, payload: bytes) -> None:
    _refuse_symlink(target)
    fd, tmp_name = tempfile.mkstemp(prefix=".macho_inj_", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        os.close(fd)
        shutil.copy2(target, tmp_path)
        with tmp_path.open("wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def inject_weak_dylib(dylib_path: Path, install_name: str) -> bool:
    """Append LC_LOAD_WEAK_DYLIB for install_name into the arm64 slice header. Returns True if modified."""
    _refuse_symlink(dylib_path)
    macho = open_arm64_slice(dylib_path)
    buf = bytearray(dylib_path.read_bytes())
    slice_off = macho.info.offset
    ncmds, sizeofcmds, min_sec_off, hdr_size, cmds = _parse_load_commands(buf, slice_off)

    for pos, cmd, cmdsize in cmds:
        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB) and _dylib_cmd_name(buf, pos, cmdsize) == install_name:
            return False

    name_bytes = install_name.encode("utf-8") + b"\x00"
    raw_size = 24 + len(name_bytes)
    cmdsize = (raw_size + 7) & ~7
    cmd_end = slice_off + hdr_size + sizeofcmds
    if hdr_size + sizeofcmds + cmdsize > min_sec_off:
        raise MachOError(
            f"Insufficient Mach-O header slack for {install_name}: need {cmdsize}B, "
            f"have {min_sec_off - (hdr_size + sizeofcmds)}B"
        )
    if any(buf[cmd_end : cmd_end + cmdsize]):
        raise MachOError(f"Non-zero bytes in Mach-O header padding at {cmd_end:#x}")

    lc = bytearray(cmdsize)
    struct.pack_into("<IIIIII", lc, 0, LC_LOAD_WEAK_DYLIB, cmdsize, 24, 2, 0x00010000, 0x00010000)
    lc[24 : 24 + len(name_bytes)] = name_bytes
    buf[cmd_end : cmd_end + cmdsize] = lc
    struct.pack_into("<II", buf, slice_off + 16, ncmds + 1, sizeofcmds + cmdsize)

    _atomic_write(dylib_path, bytes(buf))
    return True


def remove_weak_dylib(dylib_path: Path, install_name: str) -> bool:
    """Remove LC_LOAD_WEAK_DYLIB matching install_name from arm64 slice header. Returns True if modified."""
    _refuse_symlink(dylib_path)
    macho = open_arm64_slice(dylib_path)
    buf = bytearray(dylib_path.read_bytes())
    slice_off = macho.info.offset
    ncmds, sizeofcmds, _min_off, hdr_size, cmds = _parse_load_commands(buf, slice_off)

    cmd_start = slice_off + hdr_size
    cmd_end = cmd_start + sizeofcmds
    new_cmds = bytearray()
    removed = 0
    for pos, cmd, cmdsize in cmds:
        if cmd == LC_LOAD_WEAK_DYLIB and _dylib_cmd_name(buf, pos, cmdsize) == install_name:
            removed += 1
            continue
        new_cmds.extend(buf[pos : pos + cmdsize])

    if not removed:
        return False

    buf[cmd_start:cmd_end] = b"\x00" * sizeofcmds
    buf[cmd_start : cmd_start + len(new_cmds)] = new_cmds
    struct.pack_into("<II", buf, slice_off + 16, ncmds - removed, len(new_cmds))

    _atomic_write(dylib_path, bytes(buf))
    return True
