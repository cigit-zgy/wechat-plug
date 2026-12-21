#!/usr/bin/env python3
"""Profile-first + geometric signature locator for WeChat 4.x macOS arm64 anti-revoke sites."""

from __future__ import annotations

import argparse
import json
import plistlib
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from arm64 import (  # noqa: E402
    decode_add_imm64,
    decode_adrp,
    decode_b_or_bl,
    decode_cbz_w,
    decode_ldr_x_uoff,
    decode_str_x_uoff,
    decode_tbnz_w0_bit0,
    encode_b,
    encode_is_revokemsg_magic,
    encode_mov_w0_1_ret,
    encode_mov_x_zero,
    encode_str_xzr_uoff,
    pack_u32,
    unpack_u32,
)
from mach_o import MachOError, MachOSlice, open_arm64_slice  # noqa: E402

DEFAULT_PROFILES_PATH = SCRIPT_DIR.parent / "references" / "revoke_profiles.json"


def read_bundle_info(app_path: Path) -> Dict[str, str]:
    plist_path = app_path / "Contents" / "Info.plist"
    if not plist_path.is_file():
        raise FileNotFoundError(f"Info.plist not found: {plist_path}")
    with plist_path.open("rb") as f:
        info = plistlib.load(f)
    return {
        "short_version": str(info.get("CFBundleShortVersionString", "")),
        "bundle_version": str(info.get("CFBundleVersion", "")),
        "wechat_bundle_version": str(info.get("WeChatBundleVersion", "")),
        "bundle_identifier": str(info.get("CFBundleIdentifier", "")),
    }


def resolve_dylib_path(target: Path) -> Path:
    if target.is_file():
        return target
    candidate = target / "Contents" / "Resources" / "wechat.dylib"
    if candidate.is_file():
        return candidate
    raise FileNotFoundError(f"Could not find Contents/Resources/wechat.dylib under {target}")


def load_profiles(path: Path = DEFAULT_PROFILES_PATH) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def _find_bl_callers(text_vm: int, text_bytes: bytes, target_vm: int) -> List[int]:
    """Fast pure-stdlib scan for BL <target_vm> using aligned upper-byte search."""
    callers: List[int] = []
    mv = memoryview(text_bytes)
    n = len(text_bytes)
    for op_byte in (0x94, 0x95, 0x96, 0x97):
        pat = bytes([op_byte])
        pos = 3
        while True:
            idx = text_bytes.find(pat, pos)
            if idx == -1 or idx >= n:
                break
            if (idx & 3) == 3:
                off = idx - 3
                ins = unpack_u32(mv[off : off + 4].tobytes())
                pc = text_vm + off
                dec = decode_b_or_bl(pc, ins)
                if dec and dec[0] == "BL" and dec[1] == target_vm:
                    callers.append(pc)
            pos = idx + 1
    callers.sort()
    return callers


def _find_adrp_add_xrefs(
    text_vm: int, text_bytes: bytes, target_vm: int, lookahead_ins: int = 8
) -> List[Tuple[int, int, int]]:
    """Return list of (adrp_vm, add_vm, reg) referencing target_vm via ADRP + ADD imm12."""
    target_page = target_vm & ~0xFFF
    target_off = target_vm & 0xFFF
    hits: List[Tuple[int, int, int]] = []
    n = len(text_bytes)

    # First locate exact ADD Xd, Xn, #target_off candidates (much rarer than ADRP).
    # ADD imm12 encoding: imm12 sits in bits 10..21; top byte is 0x91 (when shift=0).
    # Build byte[1..2] mask: bits 10..15 in byte1 (top 6 bits), bits 16..21 in byte2 (low 6 bits).
    # Even simpler: check aligned 4-byte words where top byte == 0x91 and byte2 has the right 6 bits.
    b2_val = (target_off >> 6) & 0x3F
    b1_hi = (target_off & 0x3F) << 2
    pat = bytes([b2_val, 0x91])
    pos = 2
    while True:
        idx = text_bytes.find(pat, pos)
        if idx == -1 or idx + 2 > n:
            break
        if (idx & 3) == 2:
            off = idx - 2
            # Quick check byte1 upper 6 bits before unpacking
            if (text_bytes[off + 1] & 0xFC) == b1_hi:
                add_ins = unpack_u32(text_bytes[off : off + 4])
                add_dec = decode_add_imm64(add_ins)
                if add_dec and add_dec[2] == target_off:
                    _rd, rn, _imm = add_dec
                    add_vm = text_vm + off
                    # Look backward up to lookahead_ins for ADRP Xrn, target_page
                    for back in range(1, lookahead_ins + 1):
                        prev_off = off - back * 4
                        if prev_off < 0:
                            break
                        adrp_ins = unpack_u32(text_bytes[prev_off : prev_off + 4])
                        adrp_dec = decode_adrp(text_vm + prev_off, adrp_ins)
                        if adrp_dec and adrp_dec[0] == rn and adrp_dec[1] == target_page:
                            hits.append((text_vm + prev_off, add_vm, rn))
                            break
        pos = idx + 1
    hits.sort()
    return hits


def scan_revoke_sites(macho: MachOSlice) -> Dict[str, Any]:
    """Locate silent, silent-parse, and keeptip sites purely from binary signatures."""
    text_sec, text_bytes = macho.read_section("__TEXT,__text")
    text_vm = text_sec.addr

    revoke_str_vm = macho.find_cstring(b"revokemsg")
    newmsgid_str_vm = macho.find_cstring(b"newmsgid")
    replacemsg_str_vm = macho.find_cstring(b"replacemsg")
    if not (revoke_str_vm and newmsgid_str_vm and replacemsg_str_vm):
        raise MachOError("Missing required revoke XML strings in __TEXT,__cstring")

    revoke_xrefs = _find_adrp_add_xrefs(text_vm, text_bytes, revoke_str_vm)
    newmsgid_xrefs = _find_adrp_add_xrefs(text_vm, text_bytes, newmsgid_str_vm)
    replacemsg_xrefs = _find_adrp_add_xrefs(text_vm, text_bytes, replacemsg_str_vm)

    # 1. Identify parseRevokeXML cluster: a revokemsg xref followed within 0x600 bytes by
    #    newmsgid, which in turn is followed within 0x100 bytes by replacemsg.
    cluster: Optional[Tuple[int, int, int]] = None
    for _, rev_add, _ in revoke_xrefs:
        for _, nm_cand, _ in newmsgid_xrefs:
            if not (rev_add < nm_cand < rev_add + 0x600):
                continue
            rp_hits = [a for _, a, _ in replacemsg_xrefs if nm_cand < a < nm_cand + 0x100]
            if rp_hits:
                cluster = (rev_add, nm_cand, rp_hits[0])
                break
        if cluster is not None:
            break
    if cluster is None:
        raise MachOError("Failed to locate parseRevokeXML string cluster")

    rev_add, nm_add, rp_add = cluster

    # 1a. Find cbz w0, <parse_fields> right after revokemsg findChild + isEmpty
    parse_branch_vm: Optional[int] = None
    for off_ins in range(4, 32, 4):
        pc = rev_add + off_ins
        rel = pc - text_vm
        ins = unpack_u32(text_bytes[rel : rel + 4])
        dec = decode_cbz_w(pc, ins)
        if dec and dec[0] == 0 and rev_add < dec[1] < nm_add:
            parse_branch_vm = pc
            break
    if parse_branch_vm is None:
        raise MachOError(f"Failed to locate CBZ branch after revokemsg xref at {rev_add:#x}")

    # 1b. Find false-return target by inspecting tbnz w0, #0, <ret_false> after newmsgid isEmpty
    false_ret_vm: Optional[int] = None
    for off_ins in range(4, 36, 4):
        pc = nm_add + off_ins
        rel = pc - text_vm
        ins = unpack_u32(text_bytes[rel : rel + 4])
        target = decode_tbnz_w0_bit0(pc, ins)
        if target is not None and target < rev_add:
            false_ret_vm = target
            break
    if false_ret_vm is None:
        raise MachOError(f"Failed to locate false-return target after newmsgid xref at {nm_add:#x}")

    # 1c. Find str x0, [x19, #offset] storing parsed newmsgid right before replacemsg xref
    keeptip_vm: Optional[int] = None
    keeptip_rn = 19
    keeptip_off = 0
    for pc in range(nm_add + 4, rp_add, 4):
        rel = pc - text_vm
        ins = unpack_u32(text_bytes[rel : rel + 4])
        dec = decode_str_x_uoff(ins)
        if dec and dec[0] == 0 and dec[1] == 19 and dec[2] >= 0x100:
            keeptip_vm = pc
            keeptip_rn = dec[1]
            keeptip_off = dec[2]
            break
    if keeptip_vm is None:
        raise MachOError(f"Failed to locate newmsgid store between {nm_add:#x} and {rp_add:#x}")

    parse_branch_orig = text_bytes[parse_branch_vm - text_vm : parse_branch_vm - text_vm + 4]
    parse_branch_patch = pack_u32(encode_b(parse_branch_vm, false_ret_vm))
    keeptip_orig = text_bytes[keeptip_vm - text_vm : keeptip_vm - text_vm + 4]
    keeptip_patch = pack_u32(encode_str_xzr_uoff(keeptip_rn, keeptip_off))

    modes: Dict[str, Any] = {
        "keeptip-parse": {
            "description": "Legacy comparison mode: zero parsed newmsgid in parseRevokeXML only (bypassed by Path B).",
            "entries": [
                {
                    "vmaddr": hex(keeptip_vm),
                    "expected_hex": keeptip_orig.hex(),
                    "patch_hex": keeptip_patch.hex(),
                    "note": f"str x0, [x{keeptip_rn}, #{keeptip_off:#x}] -> str xzr, [x{keeptip_rn}, #{keeptip_off:#x}]",
                }
            ],
        },
        "silent-parse": {
            "description": "Legacy comparison mode: skip <revokemsg> parsing in parseRevokeXML and jump to false-return epilogue.",
            "entries": [
                {
                    "vmaddr": hex(parse_branch_vm),
                    "expected_hex": parse_branch_orig.hex(),
                    "patch_hex": parse_branch_patch.hex(),
                    "note": f"cbz w0, ... -> b {false_ret_vm:#x}",
                }
            ],
        },
    }

    # 2. Identify canonical isRevokeMsgType directly from the BL right before parse_revokemsg_xref,
    #    confirm it compares the inline "revokemsg" magic constant, then locate handleRevokeMsg.
    magic_seq = encode_is_revokemsg_magic()
    is_revoke_fn_vm: Optional[int] = None
    for back in range(4, 0x40, 4):
        pc = rev_add - back
        rel = pc - text_vm
        if rel < 0:
            break
        ins = unpack_u32(text_bytes[rel : rel + 4])
        dec = decode_b_or_bl(pc, ins)
        if dec and dec[0] == "BL":
            cand = dec[1]
            c_rel = cand - text_vm
            if 0 <= c_rel and c_rel + 0x60 <= len(text_bytes):
                if magic_seq in text_bytes[c_rel : c_rel + 0x60]:
                    is_revoke_fn_vm = cand
                    break

    handle_revoke_vm: Optional[int] = None
    if is_revoke_fn_vm is not None:
        callers = _find_bl_callers(text_vm, text_bytes, is_revoke_fn_vm)
        mov_w0_1 = pack_u32(0x52800020)
        ret_ins = pack_u32(0xD65F03C0)
        for caller_pc in callers:
            rel_base = caller_pc - text_vm
            cbz_ins = unpack_u32(text_bytes[rel_base + 4 : rel_base + 8])
            if not decode_cbz_w(caller_pc + 4, cbz_ins):
                continue
            for step in range(8, 0x44, 4):
                ins = unpack_u32(text_bytes[rel_base + step : rel_base + step + 4])
                dec = decode_b_or_bl(caller_pc + step, ins)
                if dec and dec[0] == "BL":
                    tgt = dec[1]
                    t_rel = tgt - text_vm
                    if 0 <= t_rel and t_rel + 0x70 <= len(text_bytes):
                        window = text_bytes[t_rel : t_rel + 0x70]
                        head = unpack_u32(window[:4])
                        m_pos = window.find(mov_w0_1)
                        r_pos = window.find(ret_ins, m_pos + 4) if m_pos != -1 else -1
                        if (
                            (head & 0xFFC003E0) == 0xA98003E0
                            and m_pos != -1
                            and r_pos != -1
                            and (r_pos - m_pos) <= 0x20
                        ):
                            # Second-order check: handleRevokeMsg wrapper is aligned, calls >=2 helper BLs
                            # (memset/init + inner handler + dtor) before returning w0=1.
                            bl_count = sum(
                                1
                                for off in range(4, r_pos, 4)
                                if (
                                    (dec2 := decode_b_or_bl(tgt + off, unpack_u32(window[off : off + 4])))
                                    is not None
                                    and dec2[0] == "BL"
                                )
                            )
                            if (m_pos & 3) == 0 and (r_pos & 3) == 0 and bl_count >= 2:
                                handle_revoke_vm = tgt
                                break
            if handle_revoke_vm is not None:
                break

    inner_handle_vm: Optional[int] = None
    process_content_vm: Optional[int] = None
    dedup_read_vm: Optional[int] = None
    unified_modes: Dict[str, Any] = {}

    if handle_revoke_vm is not None:
        # 2a. Resolve innerHandleRevokeMsg (called by both handleRevokeMsg and Path B bypass).
        for step in range(4, 0x60, 4):
            pc = handle_revoke_vm + step
            rel = pc - text_vm
            if rel + 4 > len(text_bytes):
                break
            dec = decode_b_or_bl(pc, unpack_u32(text_bytes[rel : rel + 4]))
            if dec and dec[0] == "BL" and 0 < (dec[1] - handle_revoke_vm) < 0x100:
                inner_handle_vm = dec[1]
                break

    if inner_handle_vm is not None:
        i_rel = inner_handle_vm - text_vm
        i_orig = text_bytes[i_rel : i_rel + 8]
        i_patch = encode_mov_w0_1_ret()
        unified_modes["silent"] = {
            "description": "Early-return true from unified innerHandleRevokeMsg choke point (covers XML Path A and bypass Path B; no deletion, no tip).",
            "confidence": "heuristic",
            "entries": [
                {
                    "vmaddr": hex(inner_handle_vm),
                    "expected_hex": i_orig.hex(),
                    "patch_hex": i_patch.hex(),
                    "note": "prologue -> mov w0, #1; ret",
                }
            ],
        }

        # 2b. Resolve processRevokeContent: BL inside inner..+0x88 preceded by `mov x1, x20` (0xAA1403E1).
        for step in range(4, 0x88, 4):
            pc = inner_handle_vm + step
            rel = pc - text_vm
            if rel + 4 > len(text_bytes):
                break
            prev_ins = unpack_u32(text_bytes[rel - 4 : rel])
            dec = decode_b_or_bl(pc, unpack_u32(text_bytes[rel : rel + 4]))
            if prev_ins == 0xAA1403E1 and dec and dec[0] == "BL":
                process_content_vm = dec[1]
                break

    if process_content_vm is not None:
        # 2c. Inside processRevokeContent..+0xc00, collect `ldr x1/x2, [xn, #<keeptip_off>]`
        #     followed within 16 bytes by a BL. Keep the 1st read (dedup) untouched and zero the next 3.
        scan_end = min(process_content_vm + 0xC00, text_vm + len(text_bytes) - 20)
        arg_reads: List[Tuple[int, int, int, bytes]] = []
        for pc in range(process_content_vm, scan_end, 4):
            rel = pc - text_vm
            raw = text_bytes[rel : rel + 4]
            dec = decode_ldr_x_uoff(unpack_u32(raw))
            if dec is None:
                continue
            rt, rn, off = dec
            if off != keeptip_off or rt not in (1, 2):
                continue
            has_bl = any(
                (bdec := decode_b_or_bl(pc + d, unpack_u32(text_bytes[rel + d : rel + d + 4]))) is not None
                and bdec[0] == "BL"
                for d in range(4, 20, 4)
            )
            if has_bl:
                arg_reads.append((pc, rt, rn, raw))

        if len(arg_reads) >= 4:
            dedup_read_vm = arg_reads[0][0]
            # Also locate tipMsg.svrId read: `ldr x8, [xn, #<keeptip_off>]` followed by `str x8, [sp, #uimm]`.
            svrid_assign: Optional[Tuple[int, int, int, bytes]] = None
            for pc in range(arg_reads[2][0] + 4, arg_reads[3][0], 4):
                rel = pc - text_vm
                raw = text_bytes[rel : rel + 4]
                dec = decode_ldr_x_uoff(unpack_u32(raw))
                if dec is None:
                    continue
                rt, rn, off = dec
                if rt == 8 and off == keeptip_off:
                    nxt_dec = decode_str_x_uoff(unpack_u32(text_bytes[rel + 4 : rel + 8]))
                    if nxt_dec and nxt_dec[0] == 8 and nxt_dec[1] == 31:
                        svrid_assign = (pc, rt, rn, raw)
                        break

            kt_specs = [
                ("pending-vec removal", arg_reads[1]),
                ("getMsgBySvrId", arg_reads[2]),
            ]
            if svrid_assign is not None:
                kt_specs.append(("tipMsg.svrId assignment", svrid_assign))
            kt_specs.append(("msg lookup/delete", arg_reads[3]))

            kt_entries = []
            for label, (pc, rt, rn, raw) in kt_specs:
                kt_entries.append(
                    {
                        "vmaddr": hex(pc),
                        "expected_hex": raw.hex(),
                        "patch_hex": pack_u32(encode_mov_x_zero(rt)).hex(),
                        "note": f"{label}: ldr x{rt}, [x{rn}, #{keeptip_off:#x}] -> mov x{rt}, #0",
                    }
                )
            unified_modes["keeptip"] = {
                "description": f"Zero newmsgid reads at pending-remove, getMsgBySvrId, tipMsg.svrId, and lookup/delete inside unified processRevokeContent while keeping dedup ({dedup_read_vm:#x}) intact.",
                "confidence": "heuristic",
                "entries": kt_entries,
            }

    if unified_modes:
        modes = {**unified_modes, **modes}

    return {
        "source": "signature-scan",
        "arch": "arm64",
        "anchors": {
            "revokemsg_str": hex(revoke_str_vm),
            "newmsgid_str": hex(newmsgid_str_vm),
            "replacemsg_str": hex(replacemsg_str_vm),
            "parse_revokemsg_xref": hex(rev_add),
            "parse_newmsgid_xref": hex(nm_add),
            "parse_replacemsg_xref": hex(rp_add),
            "parse_false_ret": hex(false_ret_vm),
            "is_revoke_msg_type": hex(is_revoke_fn_vm) if is_revoke_fn_vm else None,
            "handle_revoke_msg": hex(handle_revoke_vm) if handle_revoke_vm else None,
            "inner_handle_revoke_msg": hex(inner_handle_vm) if inner_handle_vm else None,
            "process_revoke_content": hex(process_content_vm) if process_content_vm else None,
            "dedup_newmsgid_read": hex(dedup_read_vm) if dedup_read_vm else None,
        },
        "modes": modes,
    }


def resolve_profile(
    target: Path,
    profiles_path: Optional[Path] = None,
    force_scan: bool = False,
) -> Dict[str, Any]:
    explicit_profiles = profiles_path is not None
    effective_profiles = profiles_path if profiles_path is not None else DEFAULT_PROFILES_PATH
    if explicit_profiles and not force_scan and not effective_profiles.is_file():
        raise FileNotFoundError(f"Explicit --profiles file not found: {effective_profiles}")

    bundle_info: Dict[str, str] = {}
    if target.is_dir():
        bundle_info = read_bundle_info(target)
    dylib_path = resolve_dylib_path(target)
    macho = open_arm64_slice(dylib_path)

    build = bundle_info.get("bundle_version", "")
    if not force_scan and build and effective_profiles.is_file():
        db = load_profiles(effective_profiles)
        profile = db.get("profiles", {}).get(build)
        if profile is not None:
            out: Dict[str, Any] = {
                "source": "profile",
                "bundle_info": bundle_info,
                "arch": profile.get("arch", "arm64"),
                "modes": profile["modes"],
                "anchors": profile.get("anchors", {}),
            }
            if "rich_tip_hook" in profile:
                out["rich_tip_hook"] = profile["rich_tip_hook"]
            return out

    scanned = scan_revoke_sites(macho)
    scanned["bundle_info"] = bundle_info
    return scanned


def build_profile_draft(scan_result: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    """Convert a signature-scan result into a CFBundleVersion-keyed profile entry."""
    info = scan_result.get("bundle_info") or {}
    build = info.get("bundle_version", "")
    if not build:
        raise MachOError("Cannot build profile draft without CFBundleVersion (pass a .app bundle).")
    entry: Dict[str, Any] = {
        "short_version": info.get("short_version", ""),
        "wechat_bundle_version": info.get("wechat_bundle_version", ""),
        "arch": scan_result.get("arch", "arm64"),
        "binary_relpath": "Contents/Resources/wechat.dylib",
        "anchors": scan_result.get("anchors", {}),
        "modes": scan_result["modes"],
    }
    return build, entry


def save_profile_entry(
    build: str,
    entry: Dict[str, Any],
    profiles_path: Path = DEFAULT_PROFILES_PATH,
) -> None:
    db = load_profiles(profiles_path) if profiles_path.is_file() else {"schema_version": 1, "profiles": {}}
    db.setdefault("profiles", {})[build] = entry
    tmp_path = profiles_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(db, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp_path.replace(profiles_path)


def main() -> int:
    parser = argparse.ArgumentParser(description="Locate WeChat 4.x arm64 anti-revoke patch sites.")
    parser.add_argument("target", help="Path to WeChat.app bundle or Contents/Resources/wechat.dylib")
    parser.add_argument("--profiles", default=str(DEFAULT_PROFILES_PATH), help="Path to revoke_profiles.json")
    parser.add_argument("--scan", action="store_true", help="Ignore profiles and force signature scan")
    args = parser.parse_args()

    result = resolve_profile(Path(args.target), Path(args.profiles), force_scan=args.scan)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
