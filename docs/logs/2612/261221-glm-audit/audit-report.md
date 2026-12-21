# GLM Flash Adversarial Audit & Remediation Report (2026-12-21)

- Reviewer tier: `GLM Flash` (value tier, `high` reasoning, strictly read-only)
- Audited base: v0.1 MVP commit
- Verdict: `PASS WITH FINDINGS` (1 P0, 2 P1, 4 P2, 9 P3)

## Findings & Remediation Status

| ID | Severity | Issue | Remediation in v0.2 |
| --- | --- | --- | --- |
| F-01 | P0 | APFS case-insensitive bypass on system app guard | Fixed: `_check_not_system_app` compares case-folded realpath AND `(st_dev, st_ino)` inode against both `.app` and `wechat.dylib`. Verified by `test_refuses_system_app_and_case_variants` + `test_refuses_symlink_to_system_app`. |
| F-02 | P1 | No auto-rollback when `codesign` fails after `os.replace` | Fixed: `apply_mode` and `restore_pristine` wrap re-sign in `try/except` and roll back exact bytes before re-raising. Verified by `test_resign_failure_auto_rolls_back`. |
| F-03 | P1 | Post-verify failure leaves unrecoverable `unknown` state; duplicate `vmaddr` allowed | Fixed: `validate_profile` rejects malformed entries and duplicate `vmaddr` up front; post-verify failure triggers rollback. Verified by `test_duplicate_vmaddr_and_bad_hex_rejected`. |
| F-04 | P2 | `handleRevokeMsg` scan heuristic too loose | Tightened: requires aligned `mov w0, #1`/`ret` and `>= 2` internal `BL` calls; marked `"confidence": "heuristic"`. Verified on real `270692` binary. |
| F-05 | P2 | `BatchRevokeMsg` / offline sync / self-revoke paths unevidenced | Documented explicitly as scope boundary in `references/architecture.md` and `README.md`. |
| F-06 | P2 | Re-signing only inner dylib leaves enclosing `.app` seal stale | Fixed: `resign_target` re-signs `wechat.dylib` and enclosing `.app` with pruned entitlements (`scripts/entitlements.py`) and runs `codesign --verify --deep --strict`. |
| F-07 | P2 | `test_fail_closed_mismatch` stopped at `detect_status` before `_atomic_apply_edits` | Fixed: added `test_atomic_apply_edits_byte_mismatch_directly`. |
| F-08 | P3 | Unused `MachOSlice` import | Fixed: removed. |
| F-09 | P3 | `_parse_entry` raw exceptions bypass JSON error handler | Fixed: wrapped into `PatchError`. |
| F-10 | P3 | Explicit missing `--profiles` silently fell back to scan | Fixed: raises `FileNotFoundError`. Verified by `test_explicit_missing_profiles_fails_closed`. |
| F-11 | P3 | `.bak` symlink silently skipped or followed | Fixed: `_safe_backup` uses `lstat` and rejects non-regular files. Verified by `test_backup_refuses_symlink`. |
| F-12 | P3 | `main()` missed `OSError`/`JSONDecodeError`/`InvalidFileException`/`shutil.Error` | Fixed: broadened error tuple in JSON handler. |
| F-13 | P3 | Overlapping file-backed segments silently accepted; no `MH_DYLIB` constant | Fixed: `vmaddr_to_slice_offset` raises `MachOError` on overlap; added `MH_DYLIB`. Verified by `test_overlapping_segments_rejected`. |
| F-14 | P3 | Architecture call-edge doc line off (`0x2a3b7d8` vs `BL @0x2a3b840`) | Fixed in `references/architecture.md`. |
| F-15 | P3 | `.gitignore` ignored `00_archive/` while tracking `00_archive/README.md` | Fixed: `00_archive/*` + `!00_archive/README.md`. |
| F-16 | P3 | Profile `note` strings differ cosmetically from scan output | Noted as informational metadata (machine comparisons validate `vmaddr`/`expected_hex`/`patch_hex`). |

## Post-Fix Verification

- `python3 -m unittest discover -s tests -v`: **19/19 passed** (1.760s)
- `draft-profile --out tmp/draft.json`: matched `270692` (`4.2.1.100`) cleanly, `silent` flagged `heuristic`
- `verify-cycle --no-resign`: `byte_exact_without_resign: true` across all 3 modes
- Still pending (not testable read-only): full `.app` copy launch with `app-sandbox` kept vs `--strip-sandbox`, and live message-recall testing.
