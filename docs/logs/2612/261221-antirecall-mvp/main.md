# 261221 Anti-Recall MVP Verification Log

- Date: 2026-12-21T13:29+08:00
- Target build: WeChat `4.2.1` (`WeChatBundleVersion: 4.2.1.100`, `CFBundleVersion: 270692`, `arm64`)
- Scope: Read-only analysis on `/Applications/WeChat.app` + isolated temp-copy roundtrip tests.

## 1. Unit & Read-Only Consistency Tests

Command: `python3 -m unittest discover -s tests -v`

- `Arm64CodecTests` (4/4): `ok`
- `SyntheticMachOPatchTests` (3/3): `ok`
- `SystemAppGuardTests` (1/1): `ok`
- `RealWeChatReadOnlyTests.test_profile_matches_signature_scan_on_270692`: `ok`
- Total: **9/9 passed** in 1.747s.

## 2. Profile vs. Signature Scan Agreement (`270692`, `arm64`)

| Mode | `vmaddr` | Original bytes | Patched bytes | Match |
| --- | --- | --- | --- | --- |
| `silent` | `0x2a3b760` | `fc6fbda9f44f01a9` | `20008052c0035fd6` | exact |
| `silent-parse` | `0x425413c` | `00180034` | `b3ffff17` | exact |
| `keeptip` | `0x42544e8` | `60e600f9` | `7fe600f9` | exact |

## 3. Isolated Copy Roundtrip Verification

- `verify-cycle --no-resign`:
  - `silent`: `silent` -> `pristine`
  - `silent-parse`: `silent-parse` -> `pristine`
  - `keeptip`: `keeptip` -> `pristine`
  - Full SHA-256 identity after cycle: **`true`**
- `verify-cycle` (with ad-hoc `codesign --force --sign - --timestamp=none` and `codesign --verify --strict`):
  - All 3 modes passed patch, ad-hoc resign, strict verify, restore, ad-hoc resign, strict verify.
- System `/Applications/WeChat.app` status before and after: **`pristine`**.
