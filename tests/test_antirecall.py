#!/usr/bin/env python3
"""Unit and integration tests for macOS WeChat 4.x arm64 anti-revoke toolchain."""

from __future__ import annotations

import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import arm64  # noqa: E402
import entitlements  # noqa: E402
import inject_dylib  # noqa: E402
import install_cli  # noqa: E402
import locate_revoke  # noqa: E402
import mach_o  # noqa: E402
import wechat_antirecall as cli  # noqa: E402


def _build_synthetic_macho(code: bytes, cstrings: bytes, base_vm: int = 0x10000, *, fat: bool = True) -> bytes:
    """Build a valid minimal Thin or Fat Mach-O binary containing one 64-bit arm64 slice."""
    text_vm = base_vm
    text_off = 0x1000
    text_size = len(code)
    cstr_off = 0x2000
    cstr_vm = base_vm + (cstr_off - text_off)
    cstr_size = len(cstrings)

    seg_cmd_size = 72 + 2 * 80
    slice_hdr = struct.pack(
        "<IIIIIIII",
        mach_o.MH_MAGIC_64,
        mach_o.CPU_TYPE_ARM64,
        0,
        mach_o.MH_DYLIB,
        1,
        seg_cmd_size,
        0,
        0,
    )
    seg_cmd = struct.pack(
        "<II16sQQQQIIII",
        mach_o.LC_SEGMENT_64,
        seg_cmd_size,
        b"__TEXT\x00",
        base_vm - 0x1000,
        0x4000,
        0,
        0x4000,
        7,
        5,
        2,
        0,
    )
    sec_text = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text\x00",
        b"__TEXT\x00",
        text_vm,
        text_size,
        text_off,
        2,
        0,
        0,
        0x80000400,
        0,
        0,
        0,
    )
    sec_cstr = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__cstring\x00",
        b"__TEXT\x00",
        cstr_vm,
        cstr_size,
        cstr_off,
        0,
        0,
        0,
        2,
        0,
        0,
        0,
    )
    slice_buf = bytearray(0x4000)
    header_bytes = slice_hdr + seg_cmd + sec_text + sec_cstr
    slice_buf[0 : len(header_bytes)] = header_bytes
    slice_buf[text_off : text_off + text_size] = code
    slice_buf[cstr_off : cstr_off + cstr_size] = cstrings

    if not fat:
        return bytes(slice_buf)

    fat_hdr = struct.pack(">II", mach_o.FAT_MAGIC, 1)
    fat_off = 0x1000
    fat_arch = struct.pack(">IIIII", mach_o.CPU_TYPE_ARM64, 0, fat_off, len(slice_buf), 12)
    out = bytearray(fat_off + len(slice_buf))
    out[0 : len(fat_hdr) + len(fat_arch)] = fat_hdr + fat_arch
    out[fat_off : fat_off + len(slice_buf)] = slice_buf
    return bytes(out)


class Arm64CodecTests(unittest.TestCase):
    def test_branch_roundtrip(self) -> None:
        pc = 0x425413C
        target = 0x4254008
        ins = arm64.encode_b(pc, target)
        self.assertEqual(arm64.pack_u32(ins).hex(), "b3ffff17")
        self.assertEqual(arm64.decode_b_or_bl(pc, ins), ("B", target))

    def test_str_xzr_encoding(self) -> None:
        ins = arm64.encode_str_xzr_uoff(19, 0x1C8)
        self.assertEqual(arm64.pack_u32(ins).hex(), "7fe600f9")
        self.assertEqual(arm64.decode_str_x_uoff(ins), (31, 19, 0x1C8))

    def test_mov_w0_1_ret(self) -> None:
        self.assertEqual(arm64.encode_mov_w0_1_ret().hex(), "20008052c0035fd6")

    def test_ldr_x_uoff_and_mov_x_zero(self) -> None:
        self.assertEqual(arm64.decode_ldr_x_uoff(arm64.unpack_u32(bytes.fromhex("c1e640f9"))), (1, 22, 0x1C8))
        self.assertEqual(arm64.decode_ldr_x_uoff(arm64.unpack_u32(bytes.fromhex("22e540f9"))), (2, 9, 0x1C8))
        self.assertIsNone(arm64.decode_ldr_x_uoff(arm64.unpack_u32(bytes.fromhex("60e600f9"))))
        self.assertEqual(arm64.pack_u32(arm64.encode_mov_x_zero(1)).hex(), "010080d2")
        self.assertEqual(arm64.pack_u32(arm64.encode_mov_x_zero(2)).hex(), "020080d2")

    def test_adrp_roundtrip(self) -> None:
        pc = 0x4254120
        page = 0x7402000
        ins = arm64.encode_adrp(pc, 1, page)
        self.assertEqual(arm64.decode_adrp(pc, ins), (1, page))


class MachOParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="test_macho_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp)

    def test_thin_binary_parses(self) -> None:
        p = self.tmp / "thin.dylib"
        p.write_bytes(_build_synthetic_macho(b"\x1f\x20\x03\xd5", b"\x00hi\x00", fat=False))
        m = mach_o.open_arm64_slice(p)
        self.assertEqual(m.info.offset, 0)
        self.assertEqual(m.find_cstring(b"hi"), 0x11001)

    def test_truncated_header_fails_closed(self) -> None:
        p = self.tmp / "bad.dylib"
        p.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x01")
        with self.assertRaises(mach_o.MachOError):
            mach_o.list_slices(p)

    def test_overlapping_segments_rejected(self) -> None:
        p = self.tmp / "thin.dylib"
        p.write_bytes(_build_synthetic_macho(b"\x1f\x20\x03\xd5", b"\x00hi\x00", fat=False))
        m = mach_o.open_arm64_slice(p)
        m.segments.append(mach_o.Segment64("__DUP", 0x10000, 0x1000, 0x1000, 0x1000, 0))
        with self.assertRaises(mach_o.MachOError):
            m.vmaddr_to_slice_offset(0x10000, 4)


class SyntheticMachOPatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="test_wechat_"))
        self.base_vm = 0x10000
        self.cstr_vm = 0x11000
        cstrings = b"\x00revokemsg\x00newmsgid\x00replacemsg\x00"
        add_rev = 0x91000000 | (0x01 << 10) | (1 << 5) | 1
        cbz = 0x34000000 | (((0x10014 - 0x1000C) >> 2) << 5) | 0
        nop = 0xD503201F
        add_nm = 0x91000000 | (0x0B << 10) | (1 << 5) | 1
        tbnz = 0x37000000 | ((((0x10000 - 0x1001C) >> 2) & 0x3FFF) << 5) | 0
        str_nm = 0xF9000000 | ((0x1C8 // 8) << 10) | (19 << 5) | 0
        add_rp = 0x91000000 | (0x14 << 10) | (1 << 5) | 1

        code = b"".join(
            arm64.pack_u32(x)
            for x in [
                0x52800013,  # 0x10000
                arm64.encode_adrp(0x10004, 1, self.cstr_vm),
                add_rev,  # 0x10008
                cbz,  # 0x1000c
                nop,  # 0x10010
                arm64.encode_adrp(0x10014, 1, self.cstr_vm),
                add_nm,  # 0x10018
                tbnz,  # 0x1001c
                str_nm,  # 0x10020
                arm64.encode_adrp(0x10024, 1, self.cstr_vm),
                add_rp,  # 0x10028
            ]
        )
        self.dylib = self.tmp / "wechat.dylib"
        self.dylib.write_bytes(_build_synthetic_macho(code, cstrings, self.base_vm, fat=True))
        self.profile = locate_revoke.scan_revoke_sites(mach_o.open_arm64_slice(self.dylib))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp)

    def test_scan_and_roundtrip(self) -> None:
        self.assertIn("silent-parse", self.profile["modes"])
        self.assertIn("keeptip-parse", self.profile["modes"])
        self.assertEqual(self.profile["modes"]["silent-parse"]["entries"][0]["vmaddr"], "0x1000c")
        self.assertEqual(self.profile["modes"]["keeptip-parse"]["entries"][0]["vmaddr"], "0x10020")
        res = cli.verify_cycle(self.dylib, self.profile, resign=False)
        self.assertTrue(res["byte_exact_without_resign"])

    def test_atomic_apply_edits_byte_mismatch_directly(self) -> None:
        before = self.dylib.read_bytes()
        with self.assertRaises(cli.PatchError):
            cli._atomic_apply_edits(self.dylib, [(0x10020, bytes.fromhex("deadbeef"), bytes.fromhex("7fe600f9"))])
        self.assertEqual(self.dylib.read_bytes(), before)

    def test_duplicate_vmaddr_and_bad_hex_rejected(self) -> None:
        dup = {
            "modes": {
                "keeptip": {
                    "entries": [
                        {"vmaddr": "0x10020", "expected_hex": "60e600f9", "patch_hex": "7fe600f9"},
                        {"vmaddr": "0x10020", "expected_hex": "60e600f9", "patch_hex": "1f2003d5"},
                    ]
                }
            }
        }
        with self.assertRaises(cli.PatchError):
            cli.apply_mode(self.dylib, "keeptip", dup)

        bad_hex = {
            "modes": {
                "keeptip": {
                    "entries": [
                        {"vmaddr": "0x10020", "expected_hex": "ZZZZ", "patch_hex": "7fe600f9"},
                    ]
                }
            }
        }
        with self.assertRaises(cli.PatchError):
            cli.apply_mode(self.dylib, "keeptip", bad_hex)

    def test_resign_failure_auto_rolls_back(self) -> None:
        before = self.dylib.read_bytes()
        with mock.patch.object(
            cli,
            "resign_target",
            side_effect=subprocess.CalledProcessError(1, ["codesign"], stderr="boom"),
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                cli.apply_mode(self.dylib, "keeptip-parse", self.profile, resign=True)
        self.assertEqual(cli.detect_status(self.dylib, self.profile)["overall"], "pristine")
        self.assertEqual(self.dylib.read_bytes(), before)

    def test_refuses_double_patch_and_unknown_restore(self) -> None:
        cli.apply_mode(self.dylib, "keeptip-parse", self.profile)
        self.assertEqual(cli.apply_mode(self.dylib, "keeptip-parse", self.profile)["action"], "noop")
        with self.assertRaises(cli.PatchError):
            cli.apply_mode(self.dylib, "silent-parse", self.profile)
        cli.restore_pristine(self.dylib, self.profile)
        self.assertEqual(cli.detect_status(self.dylib, self.profile)["overall"], "pristine")

        corrupt = {
            "modes": {
                "keeptip": {
                    "entries": [
                        {"vmaddr": "0x10020", "expected_hex": "deadbeef", "patch_hex": "7fe600f9"},
                    ]
                }
            }
        }
        with self.assertRaises(cli.PatchError):
            cli.restore_pristine(self.dylib, corrupt)

    def test_backup_refuses_symlink(self) -> None:
        target = self.tmp / "victim"
        target.write_text("keep")
        bak = self.dylib.with_suffix(self.dylib.suffix + ".bak")
        bak.symlink_to(target)
        with self.assertRaises(cli.PatchError):
            cli._safe_backup(self.dylib)
        self.assertEqual(target.read_text(), "keep")

    def test_explicit_missing_profiles_fails_closed(self) -> None:
        with self.assertRaises(FileNotFoundError):
            locate_revoke.resolve_profile(self.dylib, profiles_path=self.tmp / "nope.json")


class SystemAppGuardTests(unittest.TestCase):
    def test_refuses_system_app_and_case_variants(self) -> None:
        for path_str in (
            "/Applications/WeChat.app",
            "/Applications/wechat.app",
            "/applications/wechat.app",
            "/Applications/WeChat.APP/Contents/Resources/wechat.dylib",
        ):
            with self.subTest(path=path_str):
                with self.assertRaises(cli.PatchError):
                    cli._check_not_system_app(Path(path_str), allow_system_app=False)

    def test_refuses_symlink_to_system_app(self) -> None:
        if not Path("/Applications/WeChat.app").exists():
            self.skipTest("WeChat.app not installed")
        with tempfile.TemporaryDirectory() as td:
            link = Path(td) / "AliasWeChat.app"
            link.symlink_to("/Applications/WeChat.app")
            with self.assertRaises(cli.PatchError):
                cli._check_not_system_app(link, allow_system_app=False)


class EntitlementsAndInstallerTests(unittest.TestCase):
    def test_prune_team_bound_entitlements(self) -> None:
        raw = {
            "com.apple.application-identifier": "TEAM.com.tencent.xinWeChat",
            "com.apple.security.application-groups": ["TEAM.com.tencent.xinWeChat"],
            "com.apple.developer.associated-domains": ["applinks:example.com"],
            "com.apple.security.temporary-exception.mach-lookup.global-name": ["x"],
            "com.apple.security.app-sandbox": True,
            "com.apple.security.inherit": True,
            "com.apple.security.network.client": True,
        }
        kept, removed = entitlements.prune_for_adhoc(raw, strip_sandbox=False)
        self.assertIn("com.apple.security.app-sandbox", kept)
        self.assertIn("com.apple.security.inherit", kept)
        self.assertIn("com.apple.security.network.client", kept)
        self.assertIn("com.apple.application-identifier", removed)
        self.assertIn("com.apple.security.application-groups", removed)
        kept2, removed2 = entitlements.prune_for_adhoc(raw, strip_sandbox=True)
        self.assertNotIn("com.apple.security.app-sandbox", kept2)
        self.assertNotIn("com.apple.security.inherit", kept2)
        self.assertIn("com.apple.security.app-sandbox", removed2)
        self.assertIn("com.apple.security.inherit", removed2)

    def test_discover_nested_targets_deepest_first_with_frameworks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = Path(td) / "Fake.app"
            deep_helper = (
                app
                / "Contents"
                / "MacOS"
                / "Outer.app"
                / "Contents"
                / "Frameworks"
                / "Inner.framework"
                / "Versions"
                / "C"
                / "Helpers"
                / "Sub.app"
            )
            deep_helper.mkdir(parents=True)
            cp = app / "Contents" / "Frameworks" / "crashpad_handler"
            cp.parent.mkdir(parents=True)
            cp.write_bytes(b"")
            plug = app / "Contents" / "PlugIns" / "Share.appex"
            plug.mkdir(parents=True)

            found = entitlements.discover_nested_targets(app)
            rels = [str(p.relative_to(app)) for p in found]
            self.assertIn("Contents/MacOS/Outer.app/Contents/Frameworks/Inner.framework/Versions/C/Helpers/Sub.app", rels)
            self.assertIn("Contents/MacOS/Outer.app/Contents/Frameworks/Inner.framework", rels)
            self.assertIn("Contents/MacOS/Outer.app", rels)
            self.assertIn("Contents/Frameworks/crashpad_handler", rels)
            self.assertIn("Contents/PlugIns/Share.appex", rels)
            # Deepest helper must precede its enclosing framework and outer app.
            self.assertLess(
                rels.index("Contents/MacOS/Outer.app/Contents/Frameworks/Inner.framework/Versions/C/Helpers/Sub.app"),
                rels.index("Contents/MacOS/Outer.app/Contents/Frameworks/Inner.framework"),
            )
            self.assertLess(
                rels.index("Contents/MacOS/Outer.app/Contents/Frameworks/Inner.framework"),
                rels.index("Contents/MacOS/Outer.app"),
            )

    def test_install_and_uninstall_cli_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_dir = Path(td) / "bin"
            script = SCRIPTS_DIR / "wechat_antirecall.py"
            link = install_cli.install(script, bin_dir=bin_dir, name="wechat-keep")
            self.assertTrue(link.is_symlink())
            self.assertEqual(os.path.realpath(link), str(script.resolve()))
            # Idempotent re-install
            link2 = install_cli.install(script, bin_dir=bin_dir, name="wechat-keep")
            self.assertEqual(link2, link)
            self.assertTrue(install_cli.uninstall(bin_dir=bin_dir, name="wechat-keep"))
            self.assertFalse(link.exists())


class RichTipTests(unittest.TestCase):
    def test_stub_encoding_matches_profile_270692(self) -> None:
        prof = locate_revoke.load_profiles()["profiles"]["270692"]
        hook = prof["rich_tip_hook"]
        stub_entry = hook["entries"][0]
        call_entry = hook["entries"][1]
        stub_vm = int(stub_entry["vmaddr"], 0)
        slot_vm = int(hook["data_slot_vmaddr"], 0)
        orig_vm = int(hook["symbols"]["process_revoke_content"], 0)
        call_vm = int(call_entry["vmaddr"], 0)

        self.assertEqual(
            arm64.encode_indirect_hook_stub(stub_vm, slot_vm, orig_vm).hex(),
            stub_entry["patch_hex"],
        )
        self.assertEqual(arm64.pack_u32(arm64.encode_bl(call_vm, orig_vm)).hex(), call_entry["expected_hex"])
        self.assertEqual(arm64.pack_u32(arm64.encode_bl(call_vm, stub_vm)).hex(), call_entry["patch_hex"])

    def test_weak_dylib_inject_remove_byte_exact_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "wechat.dylib"
            orig = _build_synthetic_macho(b"\x1f\x20\x03\xd5", b"\x00hi\x00", fat=True)
            p.write_bytes(orig)
            name = "@rpath/libwechat_keeptip.dylib"

            self.assertFalse(inject_dylib.has_load_dylib(p, name))
            self.assertTrue(inject_dylib.inject_weak_dylib(p, name))
            self.assertTrue(inject_dylib.has_load_dylib(p, name))
            # Idempotent re-inject
            self.assertFalse(inject_dylib.inject_weak_dylib(p, name))
            # Clean removal restores exact original bytes
            self.assertTrue(inject_dylib.remove_weak_dylib(p, name))
            self.assertFalse(inject_dylib.has_load_dylib(p, name))
            self.assertEqual(p.read_bytes(), orig)

    def test_rich_tip_dylib_compiles_and_shim_harness_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            prof = locate_revoke.load_profiles()["profiles"]["270692"]
            hook = prof["rich_tip_hook"]
            dylib_out = td_path / "libwechat_keeptip.dylib"
            cli.compile_rich_tip_dylib(dylib_out, "270692", hook)
            self.assertTrue(dylib_out.is_file())
            self.assertGreater(dylib_out.stat().st_size, 0)

            # Build and execute standalone ARM64 harness exercising formatter + real asm shim (no GUI).
            harness_cpp = td_path / "harness.cpp"
            harness_bin = td_path / "harness"
            harness_cpp.write_text(
                r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>

// Include implementation under test without auto-init constructor.
#define WK_NO_AUTOINIT 1
#define WK_TEST_HOOKS 1
#include "wechat_keeptip.cpp"

static std::string g_seen_replacemsg;
static uint32_t g_mock_msg_type = 1;
static std::string g_mock_msg_content;
static bool g_mock_found = true;
static int g_dtor_calls = 0;

struct RetStruct {
    uint64_t a;
    uint64_t b;
    uint64_t c;
};

static void *mock_dyn_cast(const void *p, const void *, const void *, ptrdiff_t) {
    return const_cast<void *>(p);
}

static std::shared_ptr<void> mock_get_acct() {
    static int dummy = 1;
    return std::shared_ptr<void>(&dummy, [](void *) {});
}

static std::shared_ptr<void> mock_get_svc(void *acct) {
    assert(acct != nullptr);
    static int dummy = 2;
    return std::shared_ptr<void>(&dummy, [](void *) {});
}

static std::shared_ptr<void> mock_get_msg_mgr(void *svc) {
    assert(svc != nullptr);
    static int dummy = 3;
    return std::shared_ptr<void>(&dummy, [](void *) {});
}

struct alignas(16) MockOptMsg {
    uint8_t data[kOptMsgBufSize];
};

static MockOptMsg mock_get_msg_by_svrid(void *mgr, const std::string *session, int64_t svrid) {
    assert(mgr != nullptr);
    assert(session != nullptr && *session == "123456@chatroom");
    assert(svrid == 987654321LL);
    MockOptMsg out;
    std::memset(out.data, 0, kOptMsgBufSize);
    if (g_mock_found) {
        *reinterpret_cast<uint32_t *>(out.data + kMsgTypeOff) = g_mock_msg_type;
        new (out.data + kMsgContentOff) std::string(g_mock_msg_content);
        out.data[kOptMsgHasValueOff] = 1;
    }
    return out;
}

static void mock_msg_dtor(void *buf) {
    g_dtor_calls += 1;
    reinterpret_cast<std::string *>(reinterpret_cast<uint8_t *>(buf) + kMsgContentOff)->~basic_string();
}

static RetStruct mock_orig_process_revoke(void *, void *content_wrapper) {
    uint8_t *rc = *reinterpret_cast<uint8_t **>(reinterpret_cast<uint8_t *>(content_wrapper) + kWrapperContentPtrOff);
    g_seen_replacemsg = *reinterpret_cast<const std::string *>(rc + kRevokeReplaceMsgOff);
    return RetStruct{0x1122334455667788ULL, 0xAABBCCDDEEFF0011ULL, 0x55AA55AA12345678ULL};
}

// Stub offsets using synthetic jump table mapped at g_wechat_slide = 0 isn't needed:
// instead override slide via direct function addresses? We use a tiny inline check via test macros!
int main() {
    // 1. Formatter checks (including XML entity decoding & attribute boundary safety)
    std::string long_text(400, 'A');
    long_text += "\nline2 <tag> & ok 😀";
    assert(wk_format_recalled_summary(1, "12345@chatroom", "wxid_fixture:\n" + long_text) == long_text);
    assert(wk_format_recalled_summary(1, "12345@chatroom", "self plain text") == "self plain text");
    assert(wk_format_recalled_summary(1, "user_dm", "prefix:\nkept") == "prefix:\nkept");
    assert(wk_format_recalled_summary(3, "u", "") == "[图片]");
    assert(wk_format_recalled_summary(34, "u", "<msg><voicemsg voicelength=\"4600\" /></msg>") == "[语音 5\"]");
    assert(wk_format_recalled_summary(34, "u", "<msg><voicemsg data-voicelength=\"9000\" /></msg>") == "[语音]");
    assert(wk_format_recalled_summary(34, "u", "<msg/>") == "[语音]");
    assert(wk_format_recalled_summary(42, "u", "<msg nickname=\"Alice &amp; Bob\" />") == "[名片: Alice & Bob]");
    assert(wk_format_recalled_summary(43, "u", "") == "[视频]");
    assert(wk_format_recalled_summary(47, "u", "") == "[表情]");
    assert(wk_format_recalled_summary(48, "u", "<location label=\"Beijing\" />") == "[位置: Beijing]");
    assert(wk_format_recalled_summary(49, "123@chatroom", "wxid_1:\n<msg><appmsg><type>6</type><title><![CDATA[报告.pdf]]></title></appmsg></msg>") == "[文件: 报告.pdf]");
    assert(wk_format_recalled_summary(49, "u", "<msg><appmsg><type>57</type><title>好主意</title></appmsg></msg>") == "[引用: 好主意]");
    assert(wk_format_recalled_summary(49, "u", "<msg><appmsg><type>5</type><title>A &amp; B</title></appmsg></msg>") == "[链接: A & B]");
    assert(wk_format_recalled_summary(49, "u", "<msg><appmsg><type>51</type></appmsg></msg>") == "[视频号]");
    assert(wk_format_recalled_summary(50, "u", "") == "[音视频通话]");
    assert(wk_format_recalled_summary(10000, "u", "") == "[系统消息]");
    assert(wk_format_recalled_summary(10002, "u", "") == "[系统消息]");
    assert(wk_format_recalled_summary(999, "u", "") == "[消息类型 999]");

    // 2. Full ARM64 shim ABI test (x8 preservation, SSO/long std::string swap & restore)
    alignas(16) uint8_t rc_buf[0x2a0];
    std::memset(rc_buf, 0, sizeof(rc_buf));
    *reinterpret_cast<int64_t *>(rc_buf + kRevokeNewMsgIdOff) = 987654321LL;
    new (rc_buf + kRevokeReplaceMsgOff) std::string("\"FixtureUser\" recalled a message");
    new (rc_buf + kRevokeSessionOff) std::string("123456@chatroom");

    alignas(16) uint8_t wrapper[0x220];
    std::memset(wrapper, 0, sizeof(wrapper));
    *reinterpret_cast<uint8_t **>(wrapper + kWrapperContentPtrOff) = rc_buf;

    // Wire full mock WeChat runtime to verify enrich + orig(x8) + restore end-to-end!
    g_wechat_slide = 1;
    g_test_dyn_cast = reinterpret_cast<void *>(&mock_dyn_cast);
    g_test_get_acct = reinterpret_cast<void *>(&mock_get_acct);
    g_test_get_svc = reinterpret_cast<void *>(&mock_get_svc);
    g_test_get_msg_mgr = reinterpret_cast<void *>(&mock_get_msg_mgr);
    g_test_get_msg_by_svrid = reinterpret_cast<void *>(&mock_get_msg_by_svrid);
    g_test_msg_dtor = reinterpret_cast<void *>(&mock_msg_dtor);
    g_wk_orig_process_revoke = reinterpret_cast<void *>(&mock_orig_process_revoke);

    // Case A: full long text in group chat (strips only wire prefix, no truncation!)
    g_mock_found = true;
    g_mock_msg_type = 1;
    g_mock_msg_content = "wxid_fixture:\n" + long_text;
    g_seen_replacemsg.clear();
    g_dtor_calls = 0;
    RetStruct ret{0, 0, 0};
    wk_call_sret3(reinterpret_cast<void *>(&wk_process_revoke_shim), nullptr, wrapper, 0, &ret);
    assert(ret.a == 0x1122334455667788ULL && ret.b == 0xAABBCCDDEEFF0011ULL && ret.c == 0x55AA55AA12345678ULL);
    assert(g_dtor_calls == 1);
    assert(g_seen_replacemsg == "\"FixtureUser\" recalled a message: " + long_text);
    // Original replacemsg must be restored byte-identically!
    assert(*reinterpret_cast<const std::string *>(rc_buf + kRevokeReplaceMsgOff) == "\"FixtureUser\" recalled a message");

    // Case B: image message
    g_mock_msg_type = 3;
    g_mock_msg_content = "<msg/>";
    g_seen_replacemsg.clear();
    wk_call_sret3(reinterpret_cast<void *>(&wk_process_revoke_shim), nullptr, wrapper, 0, &ret);
    assert(g_dtor_calls == 2);
    assert(g_seen_replacemsg == "\"FixtureUser\" recalled a message: [图片]");
    assert(*reinterpret_cast<const std::string *>(rc_buf + kRevokeReplaceMsgOff) == "\"FixtureUser\" recalled a message");

    // Case C: missing original message (not found in DB) leaves notice untouched
    g_mock_found = false;
    g_seen_replacemsg.clear();
    wk_call_sret3(reinterpret_cast<void *>(&wk_process_revoke_shim), nullptr, wrapper, 0, &ret);
    assert(g_dtor_calls == 2);
    assert(g_seen_replacemsg == "\"FixtureUser\" recalled a message");
    assert(*reinterpret_cast<const std::string *>(rc_buf + kRevokeReplaceMsgOff) == "\"FixtureUser\" recalled a message");

    reinterpret_cast<std::string *>(rc_buf + kRevokeReplaceMsgOff)->~basic_string();
    reinterpret_cast<std::string *>(rc_buf + kRevokeSessionOff)->~basic_string();
    std::puts("HARNESS_OK");
    return 0;
}
''',
                encoding="utf-8",
            )
            subprocess.run(
                [
                    "clang++",
                    "-arch",
                    "arm64",
                    "-std=c++17",
                    "-O2",
                    f"-I{SCRIPTS_DIR / 'rich_tip'}",
                    str(harness_cpp),
                    str(SCRIPTS_DIR / "rich_tip" / "wechat_keeptip_shim.S"),
                    "-o",
                    str(harness_bin),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            run = subprocess.run([str(harness_bin)], check=True, capture_output=True, text=True)
            self.assertIn("HARNESS_OK", run.stdout)

    def test_dyld_add_image_fires_on_dlopen(self) -> None:
        """Verify constructor registers _dyld_register_func_for_add_image and catches dlopen('.../Contents/Resources/wechat.dylib')."""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            fake_app = td_path / "Fake.app"
            res_dir = fake_app / "Contents" / "Resources"
            fw_dir = fake_app / "Contents" / "Frameworks"
            res_dir.mkdir(parents=True)
            fw_dir.mkdir(parents=True)

            # Build tiny fake wechat.dylib exporting a writable 8-byte slot variable.
            fake_src = td_path / "fake_wechat.c"
            fake_dylib = res_dir / "wechat.dylib"
            fake_src.write_text("#include <stdint.h>\nuint64_t g_fake_slot = 0;\n", encoding="utf-8")
            subprocess.run(
                [
                    "clang",
                    "-arch",
                    "arm64",
                    "-dynamiclib",
                    "-headerpad_max_install_names",
                    "-install_name",
                    "@rpath/wechat.dylib",
                    str(fake_src),
                    "-o",
                    str(fake_dylib),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            # Resolve g_fake_slot vmaddr inside fake wechat.dylib so libwechat_keeptip.dylib writes to it.
            nm_out = subprocess.check_output(["nm", "-arch", "arm64", str(fake_dylib)], text=True)
            slot_addr = None
            for line in nm_out.splitlines():
                if line.endswith(" _g_fake_slot"):
                    slot_addr = int(line.split()[0], 16)
                    break
            self.assertIsNotNone(slot_addr)

            # Compile companion dylib with fake host's CFBundleVersion and prologue check disabled (fake stub has no target fn).
            comp_dylib = fw_dir / "libwechat_keeptip.dylib"
            hook = locate_revoke.load_profiles()["profiles"]["270692"]["rich_tip_hook"]
            test_hook = {**hook, "data_slot_vmaddr": hex(slot_addr)}
            cli.compile_rich_tip_dylib(comp_dylib, "270692", test_hook, expect_prologue=0)
            # Inject LC_LOAD_WEAK_DYLIB matching production flow and re-sign ad-hoc.
            self.assertTrue(inject_dylib.inject_weak_dylib(fake_dylib, "@rpath/libwechat_keeptip.dylib"))
            cli.resign_adhoc(comp_dylib, verify=True)
            cli.resign_adhoc(fake_dylib, verify=True)

            # Build host app bundle with binary Info.plist (matching real WeChat.app!) that dlopen()s fake wechat.dylib.
            host_app = fake_app / "Contents" / "MacOS"
            host_app.mkdir(parents=True)
            plist_path = fake_app / "Contents" / "Info.plist"
            plist_bytes = plistlib.dumps(
                {
                    "CFBundleVersion": "270692",
                    "CFBundleIdentifier": "com.example.test",
                    "CFBundleExecutable": "host",
                },
                fmt=plistlib.FMT_BINARY,
            )
            plist_path.write_bytes(plist_bytes)
            host_src = td_path / "host.c"
            host_bin = host_app / "host"
            host_src.write_text(
                '#include <dlfcn.h>\n#include <stdint.h>\n#include <stdio.h>\n'
                'int main(int argc, char **argv) {\n'
                '  void *h = dlopen(argv[1], RTLD_NOW);\n'
                '  if (!h) { fprintf(stderr, "%s\\n", dlerror()); return 2; }\n'
                '  uint64_t *slot = (uint64_t *)dlsym(h, "g_fake_slot");\n'
                '  if (!slot || *slot == 0) { fprintf(stderr, "slot not set\\n"); return 3; }\n'
                '  puts("DLOPEN_HOOK_OK");\n'
                '  return 0;\n'
                '}\n',
                encoding="utf-8",
            )
            subprocess.run(
                [
                    "clang",
                    "-arch",
                    "arm64",
                    "-Wl,-rpath,@executable_path/../Frameworks",
                    str(host_src),
                    "-o",
                    str(host_bin),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            test_home = td_path / "home"
            (test_home / "Library" / "Logs").mkdir(parents=True)
            env = {**os.environ, "HOME": str(test_home)}
            run = subprocess.run([str(host_bin), str(fake_dylib)], check=True, capture_output=True, text=True, env=env)
            self.assertIn("DLOPEN_HOOK_OK", run.stdout)
            log_path = test_home / "Library" / "Logs" / "wechat-keep-tip.log"
            self.assertEqual(os.stat(log_path).st_mode & 0o777, 0o600)
            log_text = log_path.read_text(encoding="utf-8")
            self.assertIn("hook installed: build=270692", log_text)

            # Wrong CFBundleVersion in binary plist must fail closed (slot stays 0 and mismatch logged).
            plist_path.write_bytes(
                plistlib.dumps(
                    {
                        "CFBundleVersion": "999999",
                        "CFBundleIdentifier": "com.example.test",
                        "CFBundleExecutable": "host",
                    },
                    fmt=plistlib.FMT_BINARY,
                )
            )
            log_path.unlink()
            bad_run = subprocess.run([str(host_bin), str(fake_dylib)], capture_output=True, text=True, env=env)
            self.assertEqual(bad_run.returncode, 3)
            self.assertIn("build mismatch: running=999999 expected=270692", log_path.read_text(encoding="utf-8"))

    def test_restore_missing_companion_and_rollback_preserves_companion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = Path(td) / "Fake.app"
            res = app / "Contents" / "Resources"
            fw = app / "Contents" / "Frameworks"
            res.mkdir(parents=True)
            fw.mkdir(parents=True)
            dylib = res / "wechat.dylib"
            comp = fw / "libwechat_keeptip.dylib"
            code = b"".join(
                arm64.pack_u32(x)
                for x in [
                    0x00000000,  # 0x10000 stub (pristine)
                    0xF940E6C1,  # 0x10004 keeptip
                ]
            )
            dylib.write_bytes(_build_synthetic_macho(code, b"\x00hi\x00", base_vm=0x10000, fat=True))
            profile = {
                "modes": {
                    "keeptip": {
                        "entries": [
                            {"vmaddr": "0x10004", "expected_hex": "c1e640f9", "patch_hex": "010080d2"},
                        ]
                    }
                },
                "rich_tip_hook": {
                    "dylib_install_name": "@rpath/libwechat_keeptip.dylib",
                    "dylib_relpath": "Contents/Frameworks/libwechat_keeptip.dylib",
                    "data_slot_vmaddr": "0x12000",
                    "symbols": {k: "0x10000" for k in (
                        "process_revoke_content", "dynamic_cast", "ti_src", "ti_dst",
                        "get_acct", "get_svc", "get_msg_mgr", "get_msg_by_svrid", "msg_dtor",
                    )},
                    "entries": [
                        {"vmaddr": "0x10000", "expected_hex": "00000000", "patch_hex": "1f2003d5"},
                    ],
                },
            }
            # Simulate patched rich-tip state
            cli._atomic_apply_edits(
                dylib,
                [
                    (0x10004, bytes.fromhex("c1e640f9"), bytes.fromhex("010080d2")),
                    (0x10000, bytes.fromhex("00000000"), bytes.fromhex("1f2003d5")),
                ],
            )
            inject_dylib.inject_weak_dylib(dylib, "@rpath/libwechat_keeptip.dylib")
            comp.write_bytes(b"fake-companion")

            # 1. If resign fails during restore, companion dylib must be restored by rollback.
            with mock.patch.object(
                cli,
                "resign_target",
                side_effect=subprocess.CalledProcessError(1, ["codesign"], stderr="boom"),
            ):
                with self.assertRaises(subprocess.CalledProcessError):
                    cli.restore_pristine(app, profile, resign=True)
            self.assertTrue(comp.is_file(), "rollback must preserve companion dylib")
            self.assertEqual(cli.detect_status(dylib, profile, app_target=app)["overall"], "rich-tip")

            # 2. Even if companion dylib was deleted externally, restore must NOT deadlock.
            comp.unlink()
            st = cli.detect_status(dylib, profile, app_target=app)
            self.assertEqual(st["overall"], "rich-tip")
            self.assertFalse(st["rich_tip_companion_present"])
            res_out = cli.restore_pristine(app, profile, resign=False)
            self.assertEqual(res_out["status"]["overall"], "pristine")

    def test_discover_nested_dylibs_and_drop_plugins_and_dmg_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = Path(td) / "App.app"
            deep = app / "Contents" / "Frameworks" / "ld" / "sub.dylib"
            top = app / "Contents" / "Resources" / "main.dylib"
            plug = app / "Contents" / "PlugIns" / "Share.appex"
            deep.parent.mkdir(parents=True)
            top.parent.mkdir(parents=True)
            plug.mkdir(parents=True)
            deep.write_bytes(b"")
            top.write_bytes(b"")

            found = [str(p.relative_to(app)) for p in entitlements.discover_nested_dylibs(app)]
            self.assertEqual(found[0], "Contents/Frameworks/ld/sub.dylib")
            self.assertIn("Contents/Resources/main.dylib", found)

            dropped = cli._drop_duplicate_plugins(app)
            self.assertEqual(dropped, ["Share.appex"])
            self.assertFalse(plug.exists())

            with self.assertRaises(cli.PatchError):
                cli.build_dmg(app, Path(td) / "bad.dmg", app_name="../evil")
            with self.assertRaises(cli.PatchError):
                cli.build_dmg(Path("/Applications/WeChat.app"), Path(td) / "sys.dmg")

    def test_update_localized_display_names_overrides_lproj(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app = Path(td) / "Test.app"
            contents = app / "Contents"
            zh = contents / "Resources" / "zh-Hans.lproj"
            en = contents / "Resources" / "en.lproj"
            zh.mkdir(parents=True)
            en.mkdir(parents=True)
            (contents / "Info.plist").write_bytes(
                plistlib.dumps({"CFBundleDisplayName": "WeChat", "CFBundleName": "WeChat"}, fmt=plistlib.FMT_BINARY)
            )
            (zh / "InfoPlist.strings").write_bytes(
                plistlib.dumps({"CFBundleDisplayName": "微信", "CFBundleName": "微信"}, fmt=plistlib.FMT_BINARY)
            )
            (en / "InfoPlist.strings").write_text('"CFBundleDisplayName" = "WeChat";\n"CFBundleName" = "WeChat";\n', encoding="utf-8")

            updated = cli._update_localized_display_names(app, "wechat-echo")
            self.assertEqual(len(updated), 3)
            for p in (contents / "Info.plist", zh / "InfoPlist.strings", en / "InfoPlist.strings"):
                d = plistlib.loads(p.read_bytes())
                self.assertEqual(d["CFBundleDisplayName"], "wechat-echo")
                self.assertEqual(d["CFBundleName"], "wechat-echo")

    def test_build_plugin_dmg_is_under_1mb_and_verified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "wechat-echo-plugin.dmg"
            res = cli.build_plugin_dmg(out, build_version="270692", verify_mount=True)
            self.assertTrue(out.is_file())
            self.assertTrue(res["mount_verified"])
            self.assertLess(res["size_bytes"], 1024 * 1024, "plugin DMG must be < 1 MB")


class RealWeChatReadOnlyTests(unittest.TestCase):
    WECHAT_APP = Path("/Applications/WeChat.app")

    @unittest.skipUnless(
        Path("/Applications/WeChat.app/Contents/Resources/wechat.dylib").is_file(),
        "Local WeChat.app not installed",
    )
    def test_profile_matches_signature_scan_on_270692(self) -> None:
        info = locate_revoke.read_bundle_info(self.WECHAT_APP)
        if info.get("bundle_version") != "270692":
            self.skipTest(f"Installed build {info.get('bundle_version')} != 270692")
        dylib = self.WECHAT_APP / "Contents" / "Resources" / "wechat.dylib"
        bak = dylib.with_suffix(dylib.suffix + ".bak")
        prof = locate_revoke.resolve_profile(self.WECHAT_APP, force_scan=False)
        st = cli.detect_status(dylib, prof)
        if st["overall"] != "pristine":
            if not bak.is_file():
                self.skipTest("Installed WeChat.app is patched and has no .bak pristine copy")
            # Scan the pristine .bak slice while reusing bundle profile metadata.
            scan = locate_revoke.resolve_profile(bak, force_scan=True)
        else:
            scan = locate_revoke.resolve_profile(self.WECHAT_APP, force_scan=True)
        self.assertEqual(prof["source"], "profile")
        self.assertEqual(scan["source"], "signature-scan")
        self.assertEqual(scan["modes"]["silent"].get("confidence"), "heuristic")
        self.assertEqual(scan["modes"]["keeptip"].get("confidence"), "heuristic")
        for mode in ("silent", "keeptip", "keeptip-parse", "silent-parse"):
            prof_entries = prof["modes"][mode]["entries"]
            scan_entries = scan["modes"][mode]["entries"]
            self.assertEqual(len(prof_entries), len(scan_entries), f"entry count mismatch for {mode}")
            for p_e, s_e in zip(prof_entries, scan_entries):
                self.assertEqual(p_e["vmaddr"], s_e["vmaddr"])
                self.assertEqual(p_e["expected_hex"], s_e["expected_hex"])
                self.assertEqual(p_e["patch_hex"], s_e["patch_hex"])


if __name__ == "__main__":
    unittest.main()
