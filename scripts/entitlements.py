#!/usr/bin/env python3
"""Extract and prune macOS entitlements for ad-hoc re-signed WeChat copies."""

from __future__ import annotations

import plistlib
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Tuple

TEAM_BOUND_EXACT_KEYS = frozenset(
    {
        "com.apple.application-identifier",
        "com.apple.security.application-groups",
        "keychain-access-groups",
        "com.apple.developer.associated-domains",
        "com.apple.developer.team-identifier",
    }
)

TEAM_BOUND_PREFIXES = (
    "com.apple.developer.",
    "com.apple.security.temporary-exception.mach-lookup.",
)


SANDBOX_KEYS = frozenset(
    {
        "com.apple.security.app-sandbox",
        "com.apple.security.inherit",
    }
)

NESTED_BUNDLE_SUFFIXES = (".app", ".appex", ".xpc")


def discover_nested_targets(app_path: Path) -> List[Path]:
    """Discover all nested bundles (.app/.appex/.xpc), crashpad_handler, and enclosing frameworks, deepest-first."""
    targets: set[Path] = set()
    root_resolved = app_path.resolve()
    for p in app_path.rglob("*"):
        if p.is_symlink():
            continue
        if p.is_dir() and p.suffix in NESTED_BUNDLE_SUFFIXES:
            targets.add(p)
        elif p.is_file() and p.name == "crashpad_handler":
            targets.add(p)

    # Also include any enclosing .framework whose descendant was selected so seals remain valid.
    frameworks: set[Path] = set()
    for t in targets:
        cur = t.parent
        while cur != app_path and cur.resolve() != root_resolved and cur != cur.parent:
            if cur.is_dir() and cur.suffix == ".framework" and not cur.is_symlink():
                frameworks.add(cur)
            cur = cur.parent

    combined = targets | frameworks
    return sorted(combined, key=lambda p: (len(p.parts), str(p)), reverse=True)


def discover_nested_dylibs(app_path: Path) -> List[Path]:
    """Discover all non-symlink .dylib files inside an .app bundle, deepest-first."""
    dylibs = [
        p
        for p in app_path.rglob("*.dylib")
        if p.is_file() and not p.is_symlink()
    ]
    return sorted(dylibs, key=lambda p: (len(p.parts), str(p)), reverse=True)


def extract_entitlements(app_path: Path) -> Dict[str, Any]:
    """Read embedded entitlements XML from an app bundle (empty dict if none)."""
    proc = subprocess.run(
        ["codesign", "-d", "--entitlements", "-", "--xml", str(app_path)],
        capture_output=True,
        check=True,
    )
    raw = proc.stdout.strip()
    if not raw:
        return {}
    data = plistlib.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Extracted entitlements plist is not a dictionary")
    return data


def prune_for_adhoc(
    entitlements: Dict[str, Any],
    *,
    strip_sandbox: bool = False,
) -> Tuple[Dict[str, Any], List[str]]:
    """Return (pruned_entitlements, removed_keys) safe for ad-hoc re-signing."""
    kept: Dict[str, Any] = {}
    removed: List[str] = []
    for key, value in entitlements.items():
        if key in TEAM_BOUND_EXACT_KEYS or key.startswith(TEAM_BOUND_PREFIXES):
            removed.append(key)
            continue
        if strip_sandbox and key in SANDBOX_KEYS:
            removed.append(key)
            continue
        kept[key] = value
    return kept, sorted(removed)


def dump_entitlements_xml(entitlements: Dict[str, Any]) -> bytes:
    return plistlib.dumps(entitlements, fmt=plistlib.FMT_XML, sort_keys=True)
