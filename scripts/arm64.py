#!/usr/bin/env python3
"""Minimal pure-stdlib ARM64 instruction decode/encode helpers."""

from __future__ import annotations

import struct
from typing import Optional, Tuple


def sign_extend(val: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    return (val & (sign_bit - 1)) - (val & sign_bit)


def unpack_u32(raw: bytes) -> int:
    if len(raw) != 4:
        raise ValueError(f"Expected 4 bytes, got {len(raw)}")
    return struct.unpack("<I", raw)[0]


def pack_u32(ins: int) -> bytes:
    return struct.pack("<I", ins & 0xFFFFFFFF)


def is_adrp(ins: int) -> bool:
    return (ins & 0x9F000000) == 0x90000000


def decode_adrp(pc: int, ins: int) -> Optional[Tuple[int, int]]:
    """Return (rd, target_page) if ins is ADRP Xd, page."""
    if not is_adrp(ins):
        return None
    immlo = (ins >> 29) & 0x3
    immhi = (ins >> 5) & 0x7FFFF
    imm = sign_extend((immhi << 2) | immlo, 21)
    rd = ins & 0x1F
    return rd, (pc & ~0xFFF) + (imm << 12)


def encode_adrp(pc: int, rd: int, target_page: int) -> int:
    if target_page & 0xFFF:
        raise ValueError("ADRP target_page must be 4KB aligned")
    diff = (target_page - (pc & ~0xFFF)) >> 12
    if not (-(1 << 20) <= diff < (1 << 20)):
        raise ValueError(f"ADRP target out of range: {diff}")
    imm = diff & 0x1FFFFF
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def decode_add_imm64(ins: int) -> Optional[Tuple[int, int, int]]:
    """Return (rd, rn, imm12) if ins is ADD Xd, Xn, #imm12 (shift=0)."""
    if (ins & 0xFFC00000) != 0x91000000:
        return None
    rd = ins & 0x1F
    rn = (ins >> 5) & 0x1F
    imm12 = (ins >> 10) & 0xFFF
    return rd, rn, imm12


def decode_b_or_bl(pc: int, ins: int) -> Optional[Tuple[str, int]]:
    """Return ('B'|'BL', target) for unconditional PC-relative branch."""
    op = ins & 0xFC000000
    if op == 0x14000000:
        kind = "B"
    elif op == 0x94000000:
        kind = "BL"
    else:
        return None
    imm26 = sign_extend(ins & 0x03FFFFFF, 26)
    return kind, pc + (imm26 << 2)


def encode_b(pc: int, target: int) -> int:
    diff = target - pc
    if diff % 4 != 0:
        raise ValueError("Branch target must be 4-byte aligned")
    imm26 = diff >> 2
    if not (-(1 << 25) <= imm26 < (1 << 25)):
        raise ValueError(f"B target out of range: {diff:#x}")
    return 0x14000000 | (imm26 & 0x03FFFFFF)


def encode_bl(pc: int, target: int) -> int:
    diff = target - pc
    if diff % 4 != 0:
        raise ValueError("BL target must be 4-byte aligned")
    imm26 = diff >> 2
    if not (-(1 << 25) <= imm26 < (1 << 25)):
        raise ValueError(f"BL target out of range: {diff:#x}")
    return 0x94000000 | (imm26 & 0x03FFFFFF)


def encode_ldr_x_uoff(rt: int, rn: int, offset: int) -> int:
    if offset < 0 or offset % 8 != 0 or (offset // 8) > 0xFFF:
        raise ValueError(f"Invalid LDR X unsigned offset: {offset:#x}")
    return 0xF9400000 | ((offset // 8) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def encode_cbz_x(rt: int, pc: int, target: int) -> int:
    diff = target - pc
    if diff % 4 != 0:
        raise ValueError("CBZ target must be 4-byte aligned")
    imm19 = diff >> 2
    if not (-(1 << 18) <= imm19 < (1 << 18)):
        raise ValueError(f"CBZ target out of range: {diff:#x}")
    return 0xB4000000 | ((imm19 & 0x7FFFF) << 5) | (rt & 0x1F)


def encode_indirect_hook_stub(stub_vm: int, data_slot_vm: int, orig_target_vm: int) -> bytes:
    """Build 20-byte fail-safe ARM64 veneer using x16 (IP0):
    adrp x16, slot_page
    ldr  x16, [x16, #slot_off]
    cbz  x16, stub_vm + 16
    br   x16
    b    orig_target_vm
    """
    slot_page = data_slot_vm & ~0xFFF
    slot_off = data_slot_vm & 0xFFF
    return b"".join(
        pack_u32(ins)
        for ins in (
            encode_adrp(stub_vm, 16, slot_page),
            encode_ldr_x_uoff(16, 16, slot_off),
            encode_cbz_x(16, stub_vm + 8, stub_vm + 16),
            0xD61F0200,  # br x16
            encode_b(stub_vm + 16, orig_target_vm),
        )
    )


def decode_cbz_w(pc: int, ins: int) -> Optional[Tuple[int, int]]:
    """Return (rt, target) for CBZ Wt, target."""
    if (ins & 0xFF000000) != 0x34000000:
        return None
    imm19 = sign_extend((ins >> 5) & 0x7FFFF, 19)
    rt = ins & 0x1F
    return rt, pc + (imm19 << 2)


def decode_tbnz_w0_bit0(pc: int, ins: int) -> Optional[int]:
    """Return target if ins is TBNZ W0, #0, target."""
    if (ins & 0xFFF8001F) != 0x37000000:
        return None
    imm14 = sign_extend((ins >> 5) & 0x3FFF, 14)
    return pc + (imm14 << 2)


def decode_str_x_uoff(ins: int) -> Optional[Tuple[int, int, int]]:
    """Return (rt, rn, offset) for STR Xt, [Xn, #uimm] (64-bit unsigned offset)."""
    if (ins & 0xFFC00000) != 0xF9000000:
        return None
    rt = ins & 0x1F
    rn = (ins >> 5) & 0x1F
    imm12 = (ins >> 10) & 0xFFF
    return rt, rn, imm12 * 8


def decode_ldr_x_uoff(ins: int) -> Optional[Tuple[int, int, int]]:
    """Return (rt, rn, offset) for LDR Xt, [Xn, #uimm] (64-bit unsigned offset)."""
    if (ins & 0xFFC00000) != 0xF9400000:
        return None
    rt = ins & 0x1F
    rn = (ins >> 5) & 0x1F
    imm12 = (ins >> 10) & 0xFFF
    return rt, rn, imm12 * 8


def encode_mov_x_zero(rt: int) -> int:
    """Return MOVZ Xt, #0 (alias: MOV Xt, #0) encoding."""
    return 0xD2800000 | (rt & 0x1F)


def encode_str_xzr_uoff(rn: int, offset: int) -> int:
    if offset < 0 or offset % 8 != 0 or (offset // 8) > 0xFFF:
        raise ValueError(f"Invalid STR XZR unsigned offset: {offset:#x}")
    return 0xF9000000 | ((offset // 8) << 10) | ((rn & 0x1F) << 5) | 31


def encode_mov_w0_1_ret() -> bytes:
    # mov w0, #1; ret
    return struct.pack("<II", 0x52800020, 0xD65F03C0)


def encode_is_revokemsg_magic() -> bytes:
    """Exact 16-byte ARM64 sequence loading 'revokems' into x9 in isRevokeMsgType."""
    # mov x9, #0x6572; movk x9, #0x6f76, lsl #16; movk x9, #0x656b, lsl #32; movk x9, #0x736d, lsl #48
    return struct.pack(
        "<IIII",
        0xD28CAE49,
        0xF2ADEEC9,
        0xF2CCAD69,
        0xF2EE6DA9,
    )
