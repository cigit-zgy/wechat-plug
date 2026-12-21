#!/usr/bin/env python3
"""Minimal pure-stdlib Mach-O (Fat & Thin 64-bit) parser for macOS arm64 binaries."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBABECA
MH_MAGIC_64 = 0xFEEDFACF

CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C

LC_SEGMENT_64 = 0x19
MH_DYLIB = 6


@dataclass(frozen=True)
class SliceInfo:
    cputype: int
    cpusubtype: int
    offset: int
    size: int
    align: int

    @property
    def arch_name(self) -> str:
        if self.cputype == CPU_TYPE_ARM64:
            return "arm64"
        if self.cputype == CPU_TYPE_X86_64:
            return "x86_64"
        return f"cpu_{self.cputype:#x}"


@dataclass(frozen=True)
class Segment64:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    nsects: int


@dataclass(frozen=True)
class Section64:
    segname: str
    sectname: str
    addr: int
    size: int
    offset: int
    flags: int

    @property
    def key(self) -> str:
        return f"{self.segname},{self.sectname}"


class MachOError(RuntimeError):
    """Raised on malformed, unsupported, or out-of-bounds Mach-O structures."""


class MachOSlice:
    """Represents a single 64-bit Mach-O slice inside a thin or fat binary."""

    def __init__(self, path: Path, slice_info: SliceInfo) -> None:
        self.path = path
        self.info = slice_info
        self.segments: List[Segment64] = []
        self.sections: Dict[str, Section64] = {}
        self.filetype: int = 0
        self.flags: int = 0
        self._parse_load_commands()

    def _parse_load_commands(self) -> None:
        with self.path.open("rb") as f:
            f.seek(self.info.offset)
            hdr = f.read(32)
            if len(hdr) != 32:
                raise MachOError("Truncated Mach-O 64-bit header")
            magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack(
                "<IIIIIIII", hdr
            )
            if magic != MH_MAGIC_64:
                raise MachOError(f"Unsupported Mach-O header magic: {magic:#x}")
            if cputype != self.info.cputype:
                raise MachOError(
                    f"Slice cputype mismatch: header={cputype:#x} fat={self.info.cputype:#x}"
                )
            self.filetype = filetype
            self.flags = flags

            cmd_end = self.info.offset + 32 + sizeofcmds
            if cmd_end > self.info.offset + self.info.size:
                raise MachOError("Load commands exceed slice bounds")

            for _ in range(ncmds):
                pos = f.tell()
                if pos + 8 > cmd_end:
                    raise MachOError("Truncated load command header")
                cmd, cmdsize = struct.unpack("<II", f.read(8))
                if cmdsize < 8 or pos + cmdsize > cmd_end:
                    raise MachOError(f"Invalid load command size: {cmdsize}")
                if cmd == LC_SEGMENT_64:
                    if cmdsize < 72:
                        raise MachOError("Truncated LC_SEGMENT_64 command")
                    (
                        segname_raw,
                        vmaddr,
                        vmsize,
                        fileoff,
                        filesize,
                        _maxprot,
                        _initprot,
                        nsects,
                        _segflags,
                    ) = struct.unpack("<16sQQQQIIII", f.read(64))
                    segname = segname_raw.split(b"\x00", 1)[0].decode("ascii", "replace")
                    seg = Segment64(segname, vmaddr, vmsize, fileoff, filesize, nsects)
                    self.segments.append(seg)
                    if 72 + nsects * 80 > cmdsize:
                        raise MachOError(f"Truncated section headers in segment {segname}")
                    for _s in range(nsects):
                        (
                            sectname_raw,
                            secseg_raw,
                            addr,
                            size,
                            offset,
                            _align,
                            _reloff,
                            _nreloc,
                            sflags,
                            _r1,
                            _r2,
                            _r3,
                        ) = struct.unpack("<16s16sQQIIIIIIII", f.read(80))
                        sectname = sectname_raw.split(b"\x00", 1)[0].decode("ascii", "replace")
                        secseg = secseg_raw.split(b"\x00", 1)[0].decode("ascii", "replace")
                        sec = Section64(secseg, sectname, addr, size, offset, sflags)
                        self.sections[sec.key] = sec
                f.seek(pos + cmdsize)

    def vmaddr_to_slice_offset(self, vmaddr: int, length: int = 1) -> int:
        if length < 0:
            raise MachOError("Negative length requested")
        matches: List[int] = []
        for seg in self.segments:
            if seg.filesize == 0:
                continue
            start = seg.vmaddr
            end = seg.vmaddr + seg.filesize
            if start <= vmaddr and vmaddr + length <= end:
                rel = vmaddr - seg.vmaddr
                slice_rel = seg.fileoff + rel
                if slice_rel + length > self.info.size:
                    raise MachOError(f"Mapped range {vmaddr:#x}+{length} exceeds slice size")
                matches.append(slice_rel)
        if len(matches) > 1:
            raise MachOError(f"Overlapping segments cover vmaddr {vmaddr:#x} (len={length})")
        if len(matches) == 1:
            return matches[0]
        raise MachOError(f"vmaddr {vmaddr:#x} (len={length}) is not mapped in any file-backed segment")

    def vmaddr_to_file_offset(self, vmaddr: int, length: int = 1) -> int:
        return self.info.offset + self.vmaddr_to_slice_offset(vmaddr, length)

    def read_vm(self, vmaddr: int, length: int) -> bytes:
        file_off = self.vmaddr_to_file_offset(vmaddr, length)
        with self.path.open("rb") as f:
            f.seek(file_off)
            data = f.read(length)
        if len(data) != length:
            raise MachOError(f"Short read at vmaddr {vmaddr:#x} (got {len(data)}, expected {length})")
        return data

    def read_section(self, key: str) -> Tuple[Section64, bytes]:
        if key not in self.sections:
            raise MachOError(f"Missing section {key}")
        sec = self.sections[key]
        if sec.offset + sec.size > self.info.size:
            raise MachOError(f"Section {key} exceeds slice bounds")
        with self.path.open("rb") as f:
            f.seek(self.info.offset + sec.offset)
            data = f.read(sec.size)
        if len(data) != sec.size:
            raise MachOError(f"Short read on section {key}")
        return sec, data

    def find_cstring(self, needle: bytes) -> Optional[int]:
        """Return vmaddr of exact null-terminated C string in __TEXT,__cstring."""
        sec, data = self.read_section("__TEXT,__cstring")
        target = b"\x00" + needle + b"\x00"
        idx = data.find(target)
        if idx != -1:
            return sec.addr + idx + 1
        if data.startswith(needle + b"\x00"):
            return sec.addr
        return None


def list_slices(path: Path) -> List[SliceInfo]:
    file_size = path.stat().st_size
    with path.open("rb") as f:
        head = f.read(8)
        if len(head) < 8:
            raise MachOError(f"File too small to be Mach-O: {path}")
        magic_be = struct.unpack(">I", head[:4])[0]
        magic_le = struct.unpack("<I", head[:4])[0]
        if magic_le == MH_MAGIC_64:
            f.seek(0)
            _, cputype, cpusub = struct.unpack("<III", f.read(12))
            return [SliceInfo(cputype, cpusub, 0, file_size, 0)]
        if magic_be == FAT_MAGIC:
            nfat = struct.unpack(">I", head[4:8])[0]
            slices: List[SliceInfo] = []
            for _ in range(nfat):
                entry = f.read(20)
                if len(entry) != 20:
                    raise MachOError("Truncated fat_arch entry")
                cputype, cpusub, off, size, align = struct.unpack(">IIIII", entry)
                if off + size > file_size:
                    raise MachOError(f"Fat slice exceeds file size: off={off:#x} size={size:#x}")
                slices.append(SliceInfo(cputype, cpusub, off, size, align))
            return slices
        if magic_be == FAT_MAGIC_64:
            nfat = struct.unpack(">I", head[4:8])[0]
            slices = []
            for _ in range(nfat):
                entry = f.read(32)
                if len(entry) != 32:
                    raise MachOError("Truncated fat_arch_64 entry")
                cputype, cpusub, off, size, align, _ = struct.unpack(">IIQQII", entry)
                if off + size > file_size:
                    raise MachOError(f"Fat64 slice exceeds file size: off={off:#x} size={size:#x}")
                slices.append(SliceInfo(cputype, cpusub, off, size, align))
            return slices
    raise MachOError(f"Unrecognized Mach-O magic: {head[:4].hex()}")


def open_arm64_slice(path: Path) -> MachOSlice:
    for s in list_slices(path):
        if s.cputype == CPU_TYPE_ARM64:
            return MachOSlice(path, s)
    raise MachOError(f"No arm64 slice found in {path}")
