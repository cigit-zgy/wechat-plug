# Patched Copy Launch Debug Log (2026-12-21)

- Target: `~/Applications/WeChat-Patched.app` (WeChat `4.2.1.100` / `CFBundleVersion: 270692`)
- Symptom: Patched ad-hoc copy failed to stay running / open after `wechat-keep sync`.

## Root Causes Verified Directly

1. **`com.apple.quarantine` inherited by cloned bundle**: `cp -cR` preserved quarantine xattr on the ad-hoc re-signed copy.
2. **App Sandbox + missing `application-groups` breaks helper IPC**:
   - When parent `.app` lacked `app-sandbox` while helpers kept Tencent's `app-sandbox` + `inherit`: `crashpad_handler` crashed inside `libsystem_secinit` with `EXC_BREAKPOINT: "Process is not in an inherited sandbox."`
   - When parent `.app` kept `app-sandbox` (without team-bound `application-groups`): `crashpad_handler` failed `bootstrap_check_in` (`5A4RE8SF68.com.tencent.xinWeChat.crashpad.child_port_handshake...`) with `Permission denied (1100)` and crashed, causing `WeChat` to exit after ~2s.

## Fix & Verification

- Cleared `com.apple.quarantine` during `clone_app_bundle`.
- Made `wechat-keep sync` default to stripping `com.apple.security.app-sandbox` and `com.apple.security.inherit` across the top-level `.app` **and** all 4 nested helpers (`crashpad_handler`, `XPlayer.app`, `WeChatHelper.app`, `WeChatAppEx.app`), innermost first, followed by `codesign --verify --deep --strict`.
- Added read-back assertion in `resign_target` to fail closed if `app-sandbox` state mismatches the requested policy.
- Empirical launch test on patched copy (4s background run, zero foreground grab):
  - `WeChat` (250 MB RSS), `crashpad_handler`, and `WeChatAppEx` all remained alive.
  - Crash report count before/after: **7 → 7** (0 new crashes).
  - `codesign --verify --deep --strict`: passed.

## Follow-Up Fix: Deep Nested Helpers (`WeChatAppEx Helper*` & `.appex`)

- Additional crash evidence discovered after user reported launch failure:
  - 13 crash reports from `WeChatAppEx Helper` and `WeChatAppEx Helper (GPU)` under `WeChatAppEx.app/Contents/Frameworks/WeChatAppEx Framework.framework/Versions/C/Helpers/` — all failing with `EXC_BREAKPOINT: "Process is not in an inherited sandbox."`.
  - Both `Contents/PlugIns/WeChatFileProviderExtension.appex` and `Contents/PlugIns/WeChatMacShare.appex` also retained `app-sandbox`, `application-groups`, and `TeamIdentifier=5A4RE8SF68`.
- Replaced hardcoded 4-helper list with recursive deepest-first discovery (`discover_nested_targets`), automatically re-signing all nested `.app`/`.appex`/`.xpc`/`crashpad_handler` targets plus enclosing `.framework`s (12 nested targets total on build `270692`), with a post-resign leak check asserting zero nested bundles retain `app-sandbox` or `inherit`.
- Multi-round verification on rebuilt `~/Applications/WeChat-Patched.app`:
  - Unit & regression suite: **20/20 passed** (1.738s).
  - Round 1 (15s continuous run): 5/5 processes alive at `t=5s/10s/15s` (`WeChat`, `crashpad_handler`, `WeChatAppEx`, 2x `WeChatAppEx Helper`), RSS ~256 MB, **0 new crash reports**.
  - Round 2 (10s cold restart): 5/5 processes alive at `t=5s/10s`, RSS ~257 MB, **0 new crash reports**.
  - Round 3 audit: **0** `com.apple.quarantine` attributes anywhere in bundle, `codesign --verify --deep --strict` **PASS**, system `/Applications/WeChat.app` still **`pristine`**, patched copy status **`keeptip`**.
