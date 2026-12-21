#!/usr/bin/env python3
"""Fail-closed CLI patcher (`wechat-keep`) for macOS WeChat 4.x arm64 anti-revoke."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from entitlements import (  # noqa: E402
    discover_nested_dylibs,
    discover_nested_targets,
    dump_entitlements_xml,
    extract_entitlements,
    prune_for_adhoc,
)
from inject_dylib import (  # noqa: E402
    has_load_dylib,
    inject_weak_dylib,
    remove_weak_dylib,
)
from locate_revoke import (  # noqa: E402
    DEFAULT_PROFILES_PATH,
    build_profile_draft,
    read_bundle_info,
    resolve_dylib_path,
    resolve_profile,
    save_profile_entry,
)
from mach_o import MachOError, list_slices, open_arm64_slice  # noqa: E402

SYSTEM_WECHAT_APP = Path("/Applications/WeChat.app")
DEFAULT_SOURCE_APP = Path("/Applications/WeChat.app")
DEFAULT_PATCHED_APP = Path.home() / "Applications" / "WeChat-Patched.app"
DEFAULT_MODE = "keeptip"
MODES = ("rich-tip", "keeptip", "silent", "keeptip-parse", "silent-parse")
RICH_TIP_SRC_DIR = SCRIPT_DIR / "rich_tip"


class PatchError(RuntimeError):
    """Raised when fail-closed safety checks abort a patch or restore."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_entry(entry: Dict[str, Any]) -> Tuple[int, bytes, bytes]:
    try:
        vmaddr = int(entry["vmaddr"], 0)
        expected = bytes.fromhex(entry["expected_hex"])
        patched = bytes.fromhex(entry["patch_hex"])
    except (KeyError, TypeError, ValueError) as exc:
        raise PatchError(f"Malformed patch entry: {exc}") from exc
    if vmaddr < 0 or not expected or len(expected) != len(patched):
        raise PatchError(
            f"Invalid patch entry at {vmaddr:#x}: expected/patch length mismatch or negative vmaddr"
        )
    return vmaddr, expected, patched


def validate_profile(profile: Dict[str, Any]) -> None:
    """Reject malformed profiles or duplicate vmaddr entries before any write."""
    modes = profile.get("modes")
    if not isinstance(modes, dict) or not modes:
        raise PatchError("Profile has no modes defined")
    for mode_name, mode_data in modes.items():
        if not isinstance(mode_data, dict):
            raise PatchError(f"Mode {mode_name!r} must be an object")
        entries = mode_data.get("entries")
        if not isinstance(entries, list) or not entries:
            raise PatchError(f"Mode {mode_name!r} has no patch entries")
        seen: set[int] = set()
        for entry in entries:
            vmaddr, _expected, _patched = _parse_entry(entry)
            if vmaddr in seen:
                raise PatchError(
                    f"Duplicate vmaddr {vmaddr:#x} in mode {mode_name!r}"
                )
            seen.add(vmaddr)


def _norm_path_key(path: Path) -> str:
    return os.path.normcase(os.path.realpath(str(path))).lower()


def _same_inode(a: Path, b: Path) -> bool:
    try:
        sa = os.stat(a)
        sb = os.stat(b)
    except OSError:
        return False
    return sa.st_dev == sb.st_dev and sa.st_ino == sb.st_ino


def _check_not_system_app(target: Path, allow_system_app: bool) -> None:
    """Block edits to /Applications/WeChat.app across case variations, symlinks, and hardlinks."""
    if allow_system_app:
        return

    sys_app_key = _norm_path_key(SYSTEM_WECHAT_APP)
    target_key = _norm_path_key(target)
    if target_key == sys_app_key or target_key.startswith(sys_app_key + os.sep):
        raise PatchError(
            "Refusing to modify /Applications/WeChat.app without --allow-system-app. "
            "Use ~/Applications/WeChat-Patched.app (via `wechat-keep sync`) instead."
        )

    if SYSTEM_WECHAT_APP.exists() and _same_inode(target, SYSTEM_WECHAT_APP):
        raise PatchError("Target resolves to the same inode as /Applications/WeChat.app")

    sys_dylib = SYSTEM_WECHAT_APP / "Contents" / "Resources" / "wechat.dylib"
    if target.exists() and sys_dylib.exists() and _same_inode(target, sys_dylib):
        raise PatchError("Target resolves to the same inode as system wechat.dylib")
    if target.is_dir():
        cand = target / "Contents" / "Resources" / "wechat.dylib"
        if cand.exists() and sys_dylib.exists() and _same_inode(cand, sys_dylib):
            raise PatchError("Bundle contains the same wechat.dylib inode as /Applications/WeChat.app")


def _safe_backup(dylib_path: Path) -> Path:
    bak_path = dylib_path.with_suffix(dylib_path.suffix + ".bak")
    try:
        st = os.lstat(bak_path)
    except FileNotFoundError:
        shutil.copy2(dylib_path, bak_path)
        return bak_path
    if not stat.S_ISREG(st.st_mode):
        raise PatchError(f"Refusing to use non-regular backup file: {bak_path}")
    return bak_path


def validate_rich_tip_hook(profile: Dict[str, Any]) -> Dict[str, Any]:
    hook = profile.get("rich_tip_hook")
    if not isinstance(hook, dict):
        raise PatchError("Profile does not define 'rich_tip_hook' (unverified build for rich-tip).")
    entries = hook.get("entries")
    if not isinstance(entries, list) or not entries:
        raise PatchError("rich_tip_hook has no entries defined")
    seen: set[int] = set()
    for entry in entries:
        vmaddr, _exp, _pat = _parse_entry(entry)
        if vmaddr in seen:
            raise PatchError(f"Duplicate vmaddr {vmaddr:#x} in rich_tip_hook")
        seen.add(vmaddr)
    symbols = hook.get("symbols")
    if not isinstance(symbols, dict):
        raise PatchError("rich_tip_hook is missing 'symbols'")
    required_syms = (
        "process_revoke_content",
        "dynamic_cast",
        "ti_src",
        "ti_dst",
        "get_acct",
        "get_svc",
        "get_msg_mgr",
        "get_msg_by_svrid",
        "msg_dtor",
    )
    for k in required_syms:
        if k not in symbols:
            raise PatchError(f"rich_tip_hook missing required symbol {k!r}")
    for k in ("dylib_install_name", "dylib_relpath", "data_slot_vmaddr"):
        if not hook.get(k):
            raise PatchError(f"rich_tip_hook missing required field {k!r}")
    return hook


def compile_rich_tip_dylib(
    dest_dylib: Path,
    expected_build: str,
    hook: Dict[str, Any],
    *,
    expect_prologue: int = 0xA9BA6FFC,
) -> None:
    """Compile the minimal arm64 companion hook dylib matching this profile's offsets."""
    cpp_src = RICH_TIP_SRC_DIR / "wechat_keeptip.cpp"
    asm_src = RICH_TIP_SRC_DIR / "wechat_keeptip_shim.S"
    if not cpp_src.is_file() or not asm_src.is_file():
        raise PatchError(f"Missing rich-tip source files under {RICH_TIP_SRC_DIR}")
    syms = hook["symbols"]
    defs = {
        "WK_EXPECTED_BUILD": f'"{expected_build}"',
        "WK_EXPECT_PROLOGUE": f"{expect_prologue:#x}u",
        "WK_OFF_DATA_SLOT": f"{int(hook['data_slot_vmaddr'], 0):#x}u",
        "WK_OFF_PROCESS_REVOKE": f"{int(syms['process_revoke_content'], 0):#x}u",
        "WK_OFF_DYNAMIC_CAST": f"{int(syms['dynamic_cast'], 0):#x}u",
        "WK_OFF_TI_SRC": f"{int(syms['ti_src'], 0):#x}u",
        "WK_OFF_TI_DST": f"{int(syms['ti_dst'], 0):#x}u",
        "WK_OFF_GET_ACCT": f"{int(syms['get_acct'], 0):#x}u",
        "WK_OFF_GET_SVC": f"{int(syms['get_svc'], 0):#x}u",
        "WK_OFF_GET_MSG_MGR": f"{int(syms['get_msg_mgr'], 0):#x}u",
        "WK_OFF_GET_MSG_BY_SVRID": f"{int(syms['get_msg_by_svrid'], 0):#x}u",
        "WK_OFF_MSG_DTOR": f"{int(syms['msg_dtor'], 0):#x}u",
    }
    dest_dylib.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "clang++",
        "-arch",
        "arm64",
        "-dynamiclib",
        "-std=c++17",
        "-O2",
        "-Wall",
        "-Wextra",
        "-install_name",
        str(hook["dylib_install_name"]),
        *(f"-D{k}={v}" for k, v in defs.items()),
        str(cpp_src),
        str(asm_src),
        "-o",
        str(dest_dylib),
    ]
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def detect_status(dylib_path: Path, profile: Dict[str, Any], app_target: Optional[Path] = None) -> Dict[str, Any]:
    validate_profile(profile)
    macho = open_arm64_slice(dylib_path)
    mode_states: Dict[str, str] = {}
    for mode_name, mode_data in profile["modes"].items():
        states: List[str] = []
        for entry in mode_data["entries"]:
            vmaddr, expected, patched = _parse_entry(entry)
            cur = macho.read_vm(vmaddr, len(expected))
            if cur == expected:
                states.append("pristine")
            elif cur == patched:
                states.append("patched")
            else:
                states.append("unknown")
        if all(s == "patched" for s in states):
            mode_states[mode_name] = "patched"
        elif all(s == "pristine" for s in states):
            mode_states[mode_name] = "pristine"
        elif "unknown" in states:
            mode_states[mode_name] = "unknown"
        else:
            mode_states[mode_name] = "partial"

    rich_tip_state = "unavailable"
    companion_present: Optional[bool] = None
    hook = profile.get("rich_tip_hook")
    if isinstance(hook, dict) and hook.get("entries"):
        h_states: List[str] = []
        for entry in hook["entries"]:
            vmaddr, expected, patched = _parse_entry(entry)
            cur = macho.read_vm(vmaddr, len(expected))
            if cur == expected:
                h_states.append("pristine")
            elif cur == patched:
                h_states.append("patched")
            else:
                h_states.append("unknown")
        loaded = has_load_dylib(dylib_path, str(hook["dylib_install_name"])) if hook.get("dylib_install_name") else False
        if app_target is not None and app_target.is_dir() and hook.get("dylib_relpath"):
            companion_present = (app_target / str(hook["dylib_relpath"])).is_file()
        # Determine state from binary bytes + load command so a missing companion file never deadlocks restore.
        if all(s == "patched" for s in h_states) and loaded:
            rich_tip_state = "patched"
        elif all(s == "pristine" for s in h_states) and not loaded:
            rich_tip_state = "pristine"
        elif "unknown" in h_states:
            rich_tip_state = "unknown"
        else:
            rich_tip_state = "partial"

    patched_modes = [k for k, v in mode_states.items() if v == "patched"]
    if any(v in ("unknown", "partial") for v in mode_states.values()) or rich_tip_state in ("unknown", "partial"):
        overall = "unknown"
    elif rich_tip_state == "patched" and patched_modes == ["keeptip"]:
        overall = "rich-tip"
    elif rich_tip_state == "patched":
        overall = "mixed:rich-tip+" + "+".join(sorted(patched_modes))
    elif len(patched_modes) == 0:
        overall = "pristine"
    elif len(patched_modes) == 1:
        overall = patched_modes[0]
    else:
        overall = "mixed:" + "+".join(sorted(patched_modes))

    out: Dict[str, Any] = {
        "overall": overall,
        "modes": mode_states,
        "slice_offset": hex(macho.info.offset),
        "slice_size": hex(macho.info.size),
    }
    if rich_tip_state != "unavailable":
        out["rich_tip_hook"] = rich_tip_state
        if companion_present is not None:
            out["rich_tip_companion_present"] = companion_present
    return out


def _atomic_apply_edits(dylib_path: Path, edits: List[Tuple[int, bytes, bytes]]) -> None:
    """Validate every edit against file contents, stage to temp file, then atomically replace."""
    macho = open_arm64_slice(dylib_path)
    resolved_edits: List[Tuple[int, bytes, bytes]] = []
    for vmaddr, expected, new_bytes in edits:
        file_off = macho.vmaddr_to_file_offset(vmaddr, len(expected))
        cur = macho.read_vm(vmaddr, len(expected))
        if cur != expected:
            raise PatchError(
                f"Fail-closed byte mismatch at vmaddr {vmaddr:#x} (file {file_off:#x}): "
                f"got={cur.hex()} expected={expected.hex()}"
            )
        resolved_edits.append((file_off, expected, new_bytes))

    fd, tmp_name = tempfile.mkstemp(prefix=".wechat_patch_", dir=str(dylib_path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.close(fd)
        shutil.copy2(dylib_path, tmp_path)
        with tmp_path.open("r+b") as f:
            for file_off, _expected, new_bytes in resolved_edits:
                f.seek(file_off)
                f.write(new_bytes)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, dylib_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def _rollback_edits(dylib_path: Path, applied_edits: List[Tuple[int, bytes, bytes]]) -> None:
    """Best-effort rollback swapping new_bytes back to expected."""
    reverse_edits = [(vmaddr, new_bytes, expected) for vmaddr, expected, new_bytes in applied_edits]
    _atomic_apply_edits(dylib_path, reverse_edits)


def verify_codesign(path: Path) -> None:
    args = ["codesign", "--verify", "--strict"]
    if path.is_dir():
        args.insert(2, "--deep")
    args.append(str(path))
    subprocess.run(args, check=True, capture_output=True, text=True)


def resign_adhoc(
    path: Path,
    *,
    entitlements_xml: Optional[bytes] = None,
    verify: bool = True,
) -> None:
    cmd = ["codesign", "--force", "--sign", "-", "--timestamp=none"]
    tmp_ent: Optional[Path] = None
    try:
        if entitlements_xml is not None:
            fd, name = tempfile.mkstemp(prefix=".wechat_ent_", suffix=".plist")
            tmp_ent = Path(name)
            os.close(fd)
            tmp_ent.write_bytes(entitlements_xml)
            cmd.extend(["--entitlements", str(tmp_ent)])
        cmd.append(str(path))
        subprocess.run(cmd, check=True, capture_output=True, text=True)
    finally:
        if tmp_ent is not None and tmp_ent.exists():
            tmp_ent.unlink()
    if verify:
        verify_codesign(path)


def _strip_quarantine(path: Path) -> None:
    subprocess.run(["xattr", "-dr", "com.apple.quarantine", str(path)], capture_output=True)


def _drop_duplicate_plugins(app_path: Path) -> List[str]:
    plugins_dir = app_path / "Contents" / "PlugIns"
    if not plugins_dir.is_dir():
        return []
    dropped: List[str] = []
    for child in sorted(plugins_dir.iterdir()):
        if child.suffix == ".appex":
            shutil.rmtree(child)
            dropped.append(child.name)
    return dropped


def resign_target(
    target: Path,
    dylib_path: Path,
    *,
    strip_sandbox: bool = False,
    drop_plugins: bool = True,
    companion_dylib: Optional[Path] = None,
) -> Dict[str, Any]:
    """Re-sign companion dylib, patched dylib, then (if strip_sandbox) drop duplicate PlugIns,
    re-sign nested .dylibs deepest-first, nested helpers/frameworks deepest-first, and top-level .app."""
    if companion_dylib is not None and companion_dylib.is_file():
        resign_adhoc(companion_dylib, verify=True)
    resign_adhoc(dylib_path, verify=True)
    if not target.is_dir():
        return {"dylib_resigned": True, "bundle_resigned": False, "removed_entitlements": [], "helpers_resigned": []}

    _strip_quarantine(target)
    helpers_resigned: List[str] = []
    dylibs_resigned = 0
    plugins_dropped: List[str] = []
    if strip_sandbox:
        # Remove duplicate Share/FileProvider .appex extensions unless explicitly kept.
        if drop_plugins:
            plugins_dropped = _drop_duplicate_plugins(target)

        # Re-sign ALL nested .dylibs first (eliminates mixed TeamIdentifier=5A4RE8SF68 / Hardened Runtime flags).
        skip_paths = {dylib_path.resolve()}
        if companion_dylib is not None and companion_dylib.is_file():
            skip_paths.add(companion_dylib.resolve())
        for dl in discover_nested_dylibs(target):
            if dl.resolve() in skip_paths:
                continue
            resign_adhoc(dl, verify=False)
            dylibs_resigned += 1

        nested = discover_nested_targets(target)
        resigned_dirs: set[Path] = set()
        for item in nested:
            # Re-sign every nested helper/app/xpc/crashpad_handler and any enclosing .framework
            # so TeamIdentifier and sandbox entitlements are uniform across the whole bundle.
            is_framework = item.is_dir() and item.suffix == ".framework"
            try:
                h_raw = extract_entitlements(item)
            except subprocess.CalledProcessError:
                h_raw = {}
            h_pruned, h_removed = prune_for_adhoc(h_raw, strip_sandbox=True)
            has_child = any(item in d.parents for d in resigned_dirs)
            if is_framework and not has_child and not h_removed:
                continue
            h_xml = dump_entitlements_xml(h_pruned) if h_pruned else None
            resign_adhoc(item, entitlements_xml=h_xml, verify=False)
            resigned_dirs.add(item)
            helpers_resigned.append(str(item.relative_to(target)))

        # Verify no nested bundle/helper retains app-sandbox or inherit.
        leaking: List[str] = []
        for item in nested:
            if item.is_dir() and item.suffix == ".framework":
                continue
            try:
                check_ent = extract_entitlements(item)
            except subprocess.CalledProcessError:
                continue
            if check_ent.get("com.apple.security.app-sandbox") or check_ent.get("com.apple.security.inherit"):
                leaking.append(str(item.relative_to(target)))
        if leaking:
            raise PatchError(
                f"Post-resign sandbox leak in nested helpers: {', '.join(leaking)}"
            )

    raw_ent = extract_entitlements(target)
    source_had_sandbox = bool(raw_ent.get("com.apple.security.app-sandbox", False))
    pruned, removed = prune_for_adhoc(raw_ent, strip_sandbox=strip_sandbox)
    ent_xml = dump_entitlements_xml(pruned) if pruned else None
    resign_adhoc(target, entitlements_xml=ent_xml, verify=True)

    # Read back final app-sandbox entitlement to prevent silent mismatch with nested helpers.
    final_ent = extract_entitlements(target)
    final_has_sandbox = bool(final_ent.get("com.apple.security.app-sandbox", False))
    expected_sandbox = False if strip_sandbox else source_had_sandbox
    if final_has_sandbox != expected_sandbox:
        raise PatchError(
            f"Post-resign sandbox mismatch: expected app-sandbox={expected_sandbox}, got {final_has_sandbox}"
        )

    return {
        "dylib_resigned": True,
        "dylibs_resigned_count": dylibs_resigned,
        "plugins_dropped": plugins_dropped,
        "bundle_resigned": True,
        "helpers_resigned": helpers_resigned,
        "removed_entitlements": removed,
        "kept_sandbox": final_has_sandbox,
    }


def clone_app_bundle(source_app: Path, dest_app: Path, *, overwrite: bool = True) -> str:
    """Clone source .app to dest .app using APFS clonefile (cp -cR), falling back to ditto."""
    if not source_app.is_dir():
        raise FileNotFoundError(f"Source app not found: {source_app}")
    _check_not_system_app(dest_app, allow_system_app=False)
    dest_app.parent.mkdir(parents=True, exist_ok=True)
    if dest_app.exists():
        if not overwrite:
            raise PatchError(f"Destination already exists: {dest_app}")
        shutil.rmtree(dest_app)

    cp = subprocess.run(["cp", "-cR", str(source_app), str(dest_app)], capture_output=True, text=True)
    if cp.returncode == 0:
        _strip_quarantine(dest_app)
        return "apfs-clone"
    if dest_app.exists():
        shutil.rmtree(dest_app)
    subprocess.run(["ditto", str(source_app), str(dest_app)], check=True, capture_output=True, text=True)
    _strip_quarantine(dest_app)
    return "ditto"


def apply_mode(
    target: Path,
    mode: str,
    profile: Dict[str, Any],
    *,
    allow_system_app: bool = False,
    resign: bool = False,
    strip_sandbox: bool = False,
    drop_plugins: bool = True,
    backup: bool = False,
) -> Dict[str, Any]:
    _check_not_system_app(target, allow_system_app)
    validate_profile(profile)
    dylib_path = resolve_dylib_path(target)
    is_rich_tip = mode == "rich-tip"
    hook: Optional[Dict[str, Any]] = None
    companion_dylib: Optional[Path] = None
    if is_rich_tip:
        if not target.is_dir():
            raise PatchError("Mode 'rich-tip' requires a .app bundle target (needs Contents/Frameworks/).")
        if "keeptip" not in profile["modes"]:
            raise PatchError("Mode 'rich-tip' requires base 'keeptip' mode entries in profile.")
        hook = validate_rich_tip_hook(profile)
        companion_dylib = target / str(hook["dylib_relpath"])
    elif mode not in profile["modes"]:
        available = ", ".join(sorted(profile["modes"].keys()))
        raise PatchError(f"Unknown mode {mode!r}. Available: rich-tip, {available}")

    status = detect_status(dylib_path, profile, app_target=target)
    if status["overall"] == mode:
        return {"action": "noop", "mode": mode, "status": status}
    if status["overall"] != "pristine":
        raise PatchError(
            f"Refusing to patch from non-pristine state {status['overall']!r}. Run 'restore' first."
        )

    if backup:
        _safe_backup(dylib_path)

    if is_rich_tip and hook is not None:
        edits = [_parse_entry(e) for e in profile["modes"]["keeptip"]["entries"]]
        edits.extend(_parse_entry(e) for e in hook["entries"])
    else:
        edits = [_parse_entry(e) for e in profile["modes"][mode]["entries"]]
    _atomic_apply_edits(dylib_path, edits)

    injected = False
    compiled_dylib = False
    resign_info: Optional[Dict[str, Any]] = None
    try:
        if is_rich_tip and hook is not None and companion_dylib is not None:
            expected_build = str((profile.get("bundle_info") or {}).get("bundle_version") or "").strip()
            if not expected_build:
                raise PatchError("Mode 'rich-tip' requires CFBundleVersion in profile bundle_info (fail-closed).")
            prebuilt = SCRIPT_DIR.parent / "libwechat_keeptip.dylib"
            if prebuilt.is_file() and not shutil.which("clang++"):
                companion_dylib.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(prebuilt, companion_dylib)
            else:
                compile_rich_tip_dylib(companion_dylib, expected_build, hook)
            compiled_dylib = True
            injected = inject_weak_dylib(dylib_path, str(hook["dylib_install_name"]))
        if resign:
            resign_info = resign_target(
                target,
                dylib_path,
                strip_sandbox=strip_sandbox,
                drop_plugins=drop_plugins,
                companion_dylib=companion_dylib,
            )
        new_status = detect_status(dylib_path, profile, app_target=target)
        if new_status["overall"] != mode:
            raise PatchError(
                f"Post-patch verification failed: expected {mode}, got {new_status['overall']}"
            )
    except Exception as exc:
        try:
            if injected and hook is not None:
                try:
                    remove_weak_dylib(dylib_path, str(hook["dylib_install_name"]))
                except Exception:
                    pass
            if compiled_dylib and companion_dylib is not None and companion_dylib.exists():
                try:
                    companion_dylib.unlink()
                except Exception:
                    pass
            _rollback_edits(dylib_path, edits)
            if resign:
                try:
                    resign_target(target, dylib_path, strip_sandbox=strip_sandbox)
                except Exception:
                    pass
        except Exception as rb_exc:
            raise PatchError(f"{exc}; automatic rollback also failed: {rb_exc}") from exc
        raise

    return {
        "action": "patched",
        "mode": mode,
        "resigned": resign,
        "resign_info": resign_info,
        "status": new_status,
    }


def restore_pristine(
    target: Path,
    profile: Dict[str, Any],
    *,
    allow_system_app: bool = False,
    resign: bool = False,
    strip_sandbox: bool = False,
) -> Dict[str, Any]:
    _check_not_system_app(target, allow_system_app)
    validate_profile(profile)
    dylib_path = resolve_dylib_path(target)
    status = detect_status(dylib_path, profile, app_target=target)
    if status["overall"] == "pristine":
        return {"action": "noop", "status": status}

    edits: List[Tuple[int, bytes, bytes]] = []
    for mode_name, state in status["modes"].items():
        if state == "patched":
            for entry in profile["modes"][mode_name]["entries"]:
                vmaddr, expected, patched = _parse_entry(entry)
                edits.append((vmaddr, patched, expected))
        elif state in ("unknown", "partial"):
            raise PatchError(
                f"Cannot safely restore: mode {mode_name!r} is in state {state!r}"
            )

    hook = profile.get("rich_tip_hook")
    hook_state = status.get("rich_tip_hook")
    removed_load_cmd = False
    companion_dylib: Optional[Path] = None
    if isinstance(hook, dict) and hook_state == "patched":
        for entry in hook["entries"]:
            vmaddr, expected, patched = _parse_entry(entry)
            edits.append((vmaddr, patched, expected))
        if target.is_dir() and hook.get("dylib_relpath"):
            companion_dylib = target / str(hook["dylib_relpath"])
    elif hook_state in ("unknown", "partial"):
        raise PatchError(f"Cannot safely restore: rich_tip_hook is in state {hook_state!r}")

    if not edits and not (isinstance(hook, dict) and hook_state == "patched"):
        raise PatchError(f"No reversible patches found (state={status['overall']!r})")

    if isinstance(hook, dict) and hook_state == "patched":
        removed_load_cmd = remove_weak_dylib(dylib_path, str(hook["dylib_install_name"]))

    companion_bak: Optional[Path] = None
    _atomic_apply_edits(dylib_path, edits)
    resign_info: Optional[Dict[str, Any]] = None
    try:
        # Defer deletion via atomic rename until re-sign + post-verify succeed so rollback is lossless.
        if companion_dylib is not None and companion_dylib.exists():
            fd, bak_name = tempfile.mkstemp(prefix=".wk_restore_bak_", dir=str(companion_dylib.parent))
            os.close(fd)
            companion_bak = Path(bak_name)
            companion_bak.unlink()
            os.replace(companion_dylib, companion_bak)
        if resign:
            resign_info = resign_target(target, dylib_path, strip_sandbox=strip_sandbox)
        new_status = detect_status(dylib_path, profile, app_target=target)
        if new_status["overall"] != "pristine":
            raise PatchError(f"Post-restore verification failed: got {new_status['overall']}")
        if companion_bak is not None and companion_bak.exists():
            companion_bak.unlink()
            companion_bak = None
    except Exception as exc:
        try:
            if companion_bak is not None and companion_bak.exists() and companion_dylib is not None:
                os.replace(companion_bak, companion_dylib)
            _rollback_edits(dylib_path, edits)
            if removed_load_cmd and isinstance(hook, dict):
                inject_weak_dylib(dylib_path, str(hook["dylib_install_name"]))
        except Exception as rb_exc:
            raise PatchError(f"{exc}; automatic rollback also failed: {rb_exc}") from exc
        raise

    return {
        "action": "restored",
        "resigned": resign,
        "resign_info": resign_info,
        "status": new_status,
    }


def verify_cycle(
    source_target: Path,
    profile: Dict[str, Any],
    *,
    work_dir: Optional[Path] = None,
    resign: bool = True,
) -> Dict[str, Any]:
    """Run pristine -> mode -> pristine roundtrip for every mode on an isolated dylib copy."""
    validate_profile(profile)
    src_dylib = resolve_dylib_path(source_target)
    orig_macho = open_arm64_slice(src_dylib)
    orig_status = detect_status(src_dylib, profile)
    if orig_status["overall"] != "pristine":
        raise PatchError(f"Source binary must be pristine for verify-cycle (got {orig_status['overall']})")

    tracked_regions = []
    for mode_data in profile["modes"].values():
        for entry in mode_data["entries"]:
            vmaddr, expected, _ = _parse_entry(entry)
            tracked_regions.append((vmaddr, expected))

    temp_root = Path(tempfile.mkdtemp(prefix="wechat_verify_")) if work_dir is None else work_dir
    temp_root.mkdir(parents=True, exist_ok=True)
    copy_dylib = temp_root / "wechat.dylib"
    try:
        shutil.copy2(src_dylib, copy_dylib)
        pre_hash = sha256_file(copy_dylib) if not resign else None
        results: List[Dict[str, Any]] = []
        for mode_name in profile["modes"]:
            p_res = apply_mode(copy_dylib, mode_name, profile, resign=resign)
            r_res = restore_pristine(copy_dylib, profile, resign=resign)
            results.append(
                {
                    "mode": mode_name,
                    "patched": p_res["status"]["overall"],
                    "restored": r_res["status"]["overall"],
                }
            )

        after_macho = open_arm64_slice(copy_dylib)
        for vmaddr, expected in tracked_regions:
            got = after_macho.read_vm(vmaddr, len(expected))
            if got != expected:
                raise PatchError(f"Roundtrip mismatch at {vmaddr:#x}: got={got.hex()} expected={expected.hex()}")

        post_hash = sha256_file(copy_dylib) if not resign else None
        return {
            "source_arch": orig_macho.info.arch_name,
            "modes_verified": results,
            "resign_verified": resign,
            "byte_exact_without_resign": (pre_hash == post_hash) if not resign else None,
        }
    finally:
        if work_dir is None and temp_root.exists():
            shutil.rmtree(temp_root)


def _update_localized_display_names(app_path: Path, display_name: str) -> List[str]:
    """Update CFBundleDisplayName/CFBundleName in Info.plist and all *.lproj/InfoPlist.strings
    so Finder, Launchpad, and Dock never show the shadowed vendor name."""
    updated: List[str] = []
    plist_path = app_path / "Contents" / "Info.plist"
    with plist_path.open("rb") as f:
        plist_data = plistlib.load(f)
    plist_data["CFBundleDisplayName"] = display_name
    plist_data["CFBundleName"] = display_name
    with plist_path.open("wb") as f:
        plistlib.dump(plist_data, f)
    updated.append("Contents/Info.plist")

    res_dir = app_path / "Contents" / "Resources"
    if res_dir.is_dir():
        for strings_path in sorted(res_dir.glob("*.lproj/InfoPlist.strings")):
            raw_xml = subprocess.check_output(
                ["plutil", "-convert", "xml1", "-o", "-", str(strings_path)],
            )
            data = plistlib.loads(raw_xml)
            if isinstance(data, dict):
                data["CFBundleDisplayName"] = display_name
                data["CFBundleName"] = display_name
                strings_path.write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_BINARY))
                updated.append(str(strings_path.relative_to(app_path)))
    return updated


def build_dmg(
    source_app: Path,
    out_dmg: Path,
    *,
    app_name: Optional[str] = None,
    vol_name: Optional[str] = None,
    verify_mount: bool = True,
) -> Dict[str, Any]:
    """Package a patched .app bundle into a drag-to-install compressed macOS .dmg."""
    if not source_app.is_dir():
        raise FileNotFoundError(f"Source app not found: {source_app}")
    _check_not_system_app(source_app, allow_system_app=False)
    clean_name = (app_name or source_app.stem).strip()
    if not clean_name or "/" in clean_name or clean_name in (".", ".."):
        raise PatchError(f"Invalid app name for DMG: {clean_name!r}")
    volume = (vol_name or clean_name).strip()
    out_dmg.parent.mkdir(parents=True, exist_ok=True)

    tmp_root = Path(tempfile.mkdtemp(prefix="wechat_dmg_"))
    keep_tmp_for_mount = False
    tmp_dmg = out_dmg.with_name(f".tmp.{out_dmg.stem}.dmg")
    try:
        stage = tmp_root / "stage"
        stage.mkdir()
        staged_app = stage / f"{clean_name}.app"
        cp = subprocess.run(["cp", "-cR", str(source_app), str(staged_app)], capture_output=True, text=True)
        if cp.returncode != 0:
            if staged_app.exists():
                shutil.rmtree(staged_app)
            subprocess.run(["ditto", str(source_app), str(staged_app)], check=True, capture_output=True, text=True)

        # If a new display name was requested, update Info.plist + localized InfoPlist.strings and re-seal top-level bundle.
        if app_name is not None and app_name != source_app.stem:
            _update_localized_display_names(staged_app, clean_name)
            ent_raw = extract_entitlements(staged_app)
            ent_xml = dump_entitlements_xml(ent_raw) if ent_raw else None
            resign_adhoc(staged_app, entitlements_xml=ent_xml, verify=True)

        _strip_quarantine(staged_app)
        (stage / "Applications").symlink_to("/Applications")

        if tmp_dmg.exists():
            tmp_dmg.unlink()
        subprocess.run(
            [
                "hdiutil",
                "create",
                "-volname",
                volume,
                "-srcfolder",
                str(stage),
                "-ov",
                "-format",
                "UDZO",
                str(tmp_dmg),
            ],
            check=True,
            capture_output=True,
            text=True,
        )

        verified = False
        if verify_mount:
            mnt = tmp_root / "mnt"
            mnt.mkdir()
            subprocess.run(
                ["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", str(mnt), str(tmp_dmg)],
                check=True,
                capture_output=True,
                text=True,
            )
            detach_ok = False
            try:
                verify_codesign(mnt / f"{clean_name}.app")
                verified = True
            finally:
                det = subprocess.run(["hdiutil", "detach", str(mnt)], capture_output=True, text=True)
                if det.returncode != 0:
                    det = subprocess.run(["hdiutil", "detach", "-force", str(mnt)], capture_output=True, text=True)
                detach_ok = det.returncode == 0
                if not detach_ok:
                    keep_tmp_for_mount = True
                    raise PatchError(f"Failed to detach DMG mountpoint {mnt}: {det.stderr.strip()}")

        os.replace(tmp_dmg, out_dmg)
    except Exception:
        if tmp_dmg.exists():
            tmp_dmg.unlink()
        raise
    finally:
        if not keep_tmp_for_mount and tmp_root.exists():
            shutil.rmtree(tmp_root)

    return {
        "dmg": str(out_dmg),
        "size_bytes": out_dmg.stat().st_size,
        "app_name": f"{clean_name}.app",
        "volume_name": volume,
        "mount_verified": verified,
    }


def build_plugin_dmg(
    out_dmg: Path,
    *,
    build_version: str = "270692",
    vol_name: str = "wechat-plug",
    verify_mount: bool = True,
) -> Dict[str, Any]:
    """Package ONLY the tiny anti-revoke plugin (<1 MB): scripts, profiles, prebuilt arm64 dylib,
    and one-click install/uninstall command scripts targeting local /Applications/WeChat.app."""
    profiles_path = SCRIPT_DIR.parent / "references" / "revoke_profiles.json"
    if not profiles_path.is_file():
        raise FileNotFoundError(f"Profiles not found: {profiles_path}")
    db = json.loads(profiles_path.read_text(encoding="utf-8"))
    prof = (db.get("profiles") or {}).get(build_version)
    if not isinstance(prof, dict) or "rich_tip_hook" not in prof:
        raise PatchError(f"Profile {build_version!r} missing rich_tip_hook")
    hook = prof["rich_tip_hook"]

    out_dmg.parent.mkdir(parents=True, exist_ok=True)
    tmp_root = Path(tempfile.mkdtemp(prefix="wechat_plugdmg_"))
    keep_tmp_for_mount = False
    tmp_dmg = out_dmg.with_name(f".tmp.{out_dmg.stem}.dmg")
    try:
        stage = tmp_root / "stage"
        payload = stage / "payload"
        (payload / "scripts" / "rich_tip").mkdir(parents=True)
        (payload / "references").mkdir(parents=True)

        for name in (
            "arm64.py",
            "entitlements.py",
            "inject_dylib.py",
            "locate_revoke.py",
            "mach_o.py",
            "wechat_antirecall.py",
        ):
            shutil.copy2(SCRIPT_DIR / name, payload / "scripts" / name)
        for name in ("wechat_keeptip.cpp", "wechat_keeptip_shim.S"):
            shutil.copy2(RICH_TIP_SRC_DIR / name, payload / "scripts" / "rich_tip" / name)
        shutil.copy2(profiles_path, payload / "references" / "revoke_profiles.json")

        # Precompile arm64 companion dylib so plugin DMG works even on Macs without Xcode CLT.
        prebuilt_dylib = payload / "libwechat_keeptip.dylib"
        compile_rich_tip_dylib(prebuilt_dylib, build_version, hook)
        resign_adhoc(prebuilt_dylib, verify=True)

        install_sh = stage / "安装.command"
        install_sh.write_text(
            "#!/bin/bash\n"
            "set -euo pipefail\n"
            'HERE="$(cd "$(dirname "$0")" && pwd)"\n'
            'APP="/Applications/WeChat.app"\n'
            'if [ ! -d "$APP" ]; then\n'
            '  echo "未找到 $APP，请先安装微信。"\n'
            "  exit 1\n"
            "fi\n"
            'if pgrep -f "$APP/Contents/MacOS/WeChat" >/dev/null 2>&1; then\n'
            '  echo "正在退出运行中的微信..."\n'
            '  pkill -TERM -f "$APP/Contents/MacOS/WeChat" || true\n'
            "  sleep 2\n"
            "fi\n"
            'echo "正在原地注入 wechat-plug 防撤回插件（自动保存 wechat.dylib.bak 备份）..."\n'
            'python3 "$HERE/payload/scripts/wechat_antirecall.py" patch "$APP" \\\n'
            "  --mode rich-tip --resign --strip-sandbox --keep-plugins --backup --allow-system-app\n"
            'echo "注入完成！正在启动微信..."\n'
            'nohup "$APP/Contents/MacOS/WeChat" >/dev/null 2>&1 &\n'
            'echo "完成，可关闭此窗口。"\n',
            encoding="utf-8",
        )
        os.chmod(install_sh, 0o755)

        uninstall_sh = stage / "卸载还原.command"
        uninstall_sh.write_text(
            "#!/bin/bash\n"
            "set -euo pipefail\n"
            'HERE="$(cd "$(dirname "$0")" && pwd)"\n'
            'APP="/Applications/WeChat.app"\n'
            'if pgrep -f "$APP/Contents/MacOS/WeChat" >/dev/null 2>&1; then\n'
            '  echo "正在退出运行中的微信..."\n'
            '  pkill -TERM -f "$APP/Contents/MacOS/WeChat" || true\n'
            "  sleep 2\n"
            "fi\n"
            'python3 "$HERE/payload/scripts/wechat_antirecall.py" restore "$APP" \\\n'
            "  --resign --strip-sandbox --allow-system-app\n"
            'echo "已还原为原始补丁前字节并移除伴生库。"\n'
            'echo "如需恢复腾讯官方签名，覆盖安装一次官方 WeChat.dmg 即可（聊天记录不会丢失）。"\n',
            encoding="utf-8",
        )
        os.chmod(uninstall_sh, 0o755)

        readme = stage / "README.txt"
        readme.write_text(
            "wechat-plug 轻量防撤回插件安装包（< 1 MB）\n"
            f"适配微信构建号：CFBundleVersion {build_version}（Apple Silicon / arm64）\n"
            "\n"
            "使用方式：\n"
            "1. 双击「安装.command」（如系统拦截请右键 -> 打开）。\n"
            "2. 如需还原，双击「卸载还原.command」。\n"
            "3. 诊断日志位于 ~/Library/Logs/wechat-keep-tip.log（仅记录元数据，不含聊天正文）。\n"
            "4. 若微信升级，本插件会按构建号 fail-closed 自动禁用，不会崩溃。\n",
            encoding="utf-8",
        )

        if tmp_dmg.exists():
            tmp_dmg.unlink()
        subprocess.run(
            [
                "hdiutil",
                "create",
                "-volname",
                vol_name,
                "-srcfolder",
                str(stage),
                "-ov",
                "-format",
                "UDZO",
                str(tmp_dmg),
            ],
            check=True,
            capture_output=True,
            text=True,
        )

        verified = False
        if verify_mount:
            mnt = tmp_root / "mnt"
            mnt.mkdir()
            subprocess.run(
                ["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", str(mnt), str(tmp_dmg)],
                check=True,
                capture_output=True,
                text=True,
            )
            try:
                assert (mnt / "安装.command").is_file()
                assert (mnt / "卸载还原.command").is_file()
                assert (mnt / "payload" / "libwechat_keeptip.dylib").is_file()
                verify_codesign(mnt / "payload" / "libwechat_keeptip.dylib")
                verified = True
            finally:
                det = subprocess.run(["hdiutil", "detach", str(mnt)], capture_output=True, text=True)
                if det.returncode != 0:
                    det = subprocess.run(["hdiutil", "detach", "-force", str(mnt)], capture_output=True, text=True)
                if det.returncode != 0:
                    keep_tmp_for_mount = True
                    raise PatchError(f"Failed to detach plugin DMG mountpoint {mnt}: {det.stderr.strip()}")

        os.replace(tmp_dmg, out_dmg)
    except Exception:
        if tmp_dmg.exists():
            tmp_dmg.unlink()
        raise
    finally:
        if not keep_tmp_for_mount and tmp_root.exists():
            shutil.rmtree(tmp_root)

    return {
        "dmg": str(out_dmg),
        "size_bytes": out_dmg.stat().st_size,
        "build_version": build_version,
        "volume_name": vol_name,
        "mount_verified": verified,
    }


def cmd_inspect(target: Path) -> Dict[str, Any]:
    bundle_info = read_bundle_info(target) if target.is_dir() else {}
    dylib = resolve_dylib_path(target)
    slices = [
        {"arch": s.arch_name, "offset": hex(s.offset), "size": hex(s.size)}
        for s in list_slices(dylib)
    ]
    cs = subprocess.run(
        ["codesign", "-dv", str(target if target.is_dir() else dylib)],
        capture_output=True,
        text=True,
    )
    cs_lines = [
        line
        for line in cs.stderr.splitlines()
        if line.startswith(("Identifier=", "TeamIdentifier=", "CodeDirectory", "Format="))
    ]
    return {
        "bundle_info": bundle_info,
        "dylib_size_bytes": dylib.stat().st_size,
        "slices": slices,
        "codesign_summary": cs_lines,
    }


def _resolve_profiles_arg(raw: Optional[str]) -> Optional[Path]:
    return Path(raw) if raw is not None else None


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="wechat-keep",
        description="WeChat 4.x macOS arm64 fail-closed anti-revoke CLI (default: keeptip on standalone copy)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser, default_target: Optional[Path] = None) -> None:
        if default_target is not None:
            p.add_argument("target", nargs="?", default=str(default_target), help=f"Default: {default_target}")
        else:
            p.add_argument("target", help="WeChat.app bundle or Contents/Resources/wechat.dylib")
        p.add_argument("--profiles", default=None, help="Explicit path to revoke_profiles.json")
        p.add_argument("--scan", action="store_true", help="Force signature scan instead of profile lookup")

    p_ins = sub.add_parser("inspect", help="Inspect bundle version, slices, and codesign summary")
    p_ins.add_argument("target", nargs="?", default=str(DEFAULT_SOURCE_APP))

    p_loc = sub.add_parser("locate", help="Resolve anti-revoke patch sites")
    add_common(p_loc, DEFAULT_SOURCE_APP)

    p_st = sub.add_parser("status", help="Detect current patch status (defaults to patched copy if present)")
    add_common(p_st, DEFAULT_PATCHED_APP)

    p_sync = sub.add_parser("sync", help="Clone /Applications/WeChat.app to standalone copy, patch, and ad-hoc resign")
    p_sync.add_argument("--source", default=str(DEFAULT_SOURCE_APP))
    p_sync.add_argument("--dest", default=str(DEFAULT_PATCHED_APP))
    p_sync.add_argument("--mode", default=DEFAULT_MODE, choices=list(MODES))
    p_sync.add_argument(
        "--keep-sandbox",
        action="store_true",
        help="Keep app-sandbox (default strips app-sandbox + inherit across helpers so ad-hoc copy launches)",
    )
    p_sync.add_argument(
        "--keep-plugins",
        action="store_true",
        help="Keep duplicate Share/FileProvider .appex extensions in the standalone copy",
    )
    p_sync.add_argument("--strip-sandbox", action="store_true", help="Deprecated alias (already default on sync)")
    p_sync.add_argument("--profiles", default=None)
    p_sync.add_argument("--scan", action="store_true")

    p_pat = sub.add_parser("patch", help="Apply an anti-revoke patch mode (fail-closed)")
    add_common(p_pat, DEFAULT_PATCHED_APP)
    p_pat.add_argument("--mode", default=DEFAULT_MODE, choices=list(MODES))
    p_pat.add_argument("--resign", action="store_true", help="Ad-hoc re-sign dylib and enclosing .app bundle")
    p_pat.add_argument("--strip-sandbox", action="store_true", help="Remove app-sandbox when re-signing .app")
    p_pat.add_argument("--keep-plugins", action="store_true", help="Keep Contents/PlugIns/*.appex extensions (recommended for in-place /Applications/WeChat.app)")
    p_pat.add_argument("--backup", action="store_true", help="Save .bak copy before first edit")
    p_pat.add_argument("--allow-system-app", action="store_true", help="Explicitly allow editing /Applications/WeChat.app")

    p_res = sub.add_parser("restore", help="Restore patched dylib back to pristine bytes")
    add_common(p_res, DEFAULT_PATCHED_APP)
    p_res.add_argument("--resign", action="store_true", help="Ad-hoc re-sign dylib and enclosing .app bundle")
    p_res.add_argument("--strip-sandbox", action="store_true")
    p_res.add_argument("--allow-system-app", action="store_true")

    p_vc = sub.add_parser("verify-cycle", help="Test full roundtrip on an isolated copy (never touches source)")
    add_common(p_vc, DEFAULT_SOURCE_APP)
    p_vc.add_argument("--no-resign", action="store_true", help="Skip ad-hoc re-sign and assert full SHA-256 identity")

    p_dp = sub.add_parser("draft-profile", help="Scan a WeChat build and emit/save a CFBundleVersion profile draft")
    p_dp.add_argument("target", nargs="?", default=str(DEFAULT_SOURCE_APP))
    p_dp.add_argument("--profiles", default=None)
    p_dp.add_argument("--out", default=None, help="Write draft JSON to this file")
    p_dp.add_argument("--confirm-save", action="store_true", help="Merge draft into revoke_profiles.json")

    p_dmg = sub.add_parser("dmg", help="Package a patched .app copy into a drag-to-install .dmg")
    p_dmg.add_argument("--source", default=str(DEFAULT_PATCHED_APP))
    p_dmg.add_argument("--out", default=str(Path.home() / "Downloads" / "WeChat-Patched.dmg"))
    p_dmg.add_argument("--name", default=None, help="Optional single-word app name inside the DMG")
    p_dmg.add_argument("--no-verify-mount", action="store_true", help="Skip read-only mount + codesign verify")

    p_pdmg = sub.add_parser("plugin-dmg", help="Package ONLY the tiny (<1 MB) anti-revoke plugin + installer scripts into a .dmg")
    p_pdmg.add_argument("--out", default=str(Path.home() / "Desktop" / "wechat-plug-v1.0.0.dmg"))
    p_pdmg.add_argument("--build", default="270692")
    p_pdmg.add_argument("--no-verify-mount", action="store_true")

    args = parser.parse_args(argv)

    try:
        if args.command == "inspect":
            out = cmd_inspect(Path(args.target))
        elif args.command == "locate":
            out = resolve_profile(Path(args.target), _resolve_profiles_arg(args.profiles), force_scan=args.scan)
        elif args.command == "status":
            target = Path(args.target)
            if not target.exists():
                raise FileNotFoundError(f"Target not found: {target} (run `wechat-keep sync` first)")
            profile = resolve_profile(target, _resolve_profiles_arg(args.profiles), force_scan=args.scan)
            out = detect_status(resolve_dylib_path(target), profile, app_target=target)
        elif args.command == "sync":
            source_app = Path(args.source)
            dest_app = Path(args.dest)
            method = clone_app_bundle(source_app, dest_app, overwrite=True)
            profile = resolve_profile(dest_app, _resolve_profiles_arg(args.profiles), force_scan=args.scan)
            strip_sb = not args.keep_sandbox
            res = apply_mode(
                dest_app,
                args.mode,
                profile,
                allow_system_app=False,
                resign=True,
                strip_sandbox=strip_sb,
                drop_plugins=not args.keep_plugins,
                backup=True,
            )
            out = {"clone_method": method, "dest": str(dest_app), "source_profile": profile.get("source"), **res}
        elif args.command == "patch":
            target = Path(args.target)
            profile = resolve_profile(target, _resolve_profiles_arg(args.profiles), force_scan=args.scan)
            out = apply_mode(
                target,
                args.mode,
                profile,
                allow_system_app=args.allow_system_app,
                resign=args.resign,
                strip_sandbox=args.strip_sandbox,
                drop_plugins=not args.keep_plugins,
                backup=args.backup,
            )
        elif args.command == "restore":
            target = Path(args.target)
            profile = resolve_profile(target, _resolve_profiles_arg(args.profiles), force_scan=args.scan)
            out = restore_pristine(
                target,
                profile,
                allow_system_app=args.allow_system_app,
                resign=args.resign,
                strip_sandbox=args.strip_sandbox,
            )
        elif args.command == "verify-cycle":
            target = Path(args.target)
            profile = resolve_profile(target, _resolve_profiles_arg(args.profiles), force_scan=args.scan)
            out = verify_cycle(target, profile, resign=not args.no_resign)
        elif args.command == "draft-profile":
            target = Path(args.target)
            scan = resolve_profile(target, _resolve_profiles_arg(args.profiles), force_scan=True)
            build, entry = build_profile_draft(scan)
            payload = {"build": build, "entry": entry}
            if args.out:
                out_path = Path(args.out)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            if args.confirm_save:
                dest_profiles = _resolve_profiles_arg(args.profiles) or DEFAULT_PROFILES_PATH
                save_profile_entry(build, entry, dest_profiles)
                payload["saved_to"] = str(dest_profiles)
            out = payload
        elif args.command == "dmg":
            out = build_dmg(
                Path(args.source),
                Path(args.out),
                app_name=args.name,
                verify_mount=not args.no_verify_mount,
            )
        elif args.command == "plugin-dmg":
            out = build_plugin_dmg(
                Path(args.out),
                build_version=args.build,
                verify_mount=not args.no_verify_mount,
            )
        else:
            raise PatchError(f"Unsupported command: {args.command}")
    except (
        PatchError,
        MachOError,
        OSError,
        KeyError,
        ValueError,
        json.JSONDecodeError,
        plistlib.InvalidFileException,
        shutil.Error,
        subprocess.CalledProcessError,
    ) as exc:
        err: Dict[str, Any] = {"error": str(exc)}
        if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
            err["stderr"] = exc.stderr.strip()
        print(json.dumps(err, indent=2, ensure_ascii=False), file=sys.stderr)
        return 1

    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
