# 统一收口点防撤回修复记录（2026-12-21）

## 现象与根因

- 实机反馈：旧版 `keeptip`（仅改写 `SysMsgContent::ParseXML` 的 `0x42544e8`）在**免打扰群聊、对方撤回**场景失效，原消息仍被删除并替换为「`XXX recalled a message`」。
- 二进制取证（WeChat `4.2.1.100` / `CFBundleVersion: 270692`，`arm64` 切片）：
  - **路径 A（XML）**：`0x42544e8`（`str x0, [x19, #0x1c8]`）→ `handleRevokeMsg`（`0x2a3b760`）→ `0x2a3b7a0: bl 0x2a3b7d8`。
  - **路径 B（直入绕过）**：`0x2d0c798..0x2d0ce00` 在 `0x2d0cc60` 直接写入 `newmsgid`（`str x22, [x0, #0x1c8]`），并在 `0x2d0cdd8` 直接调用 `0x2a3b7d8`，同时绕过旧 `keeptip`（`0x42544e8`）与旧 `silent`（`0x2a3b760`）。
- 统一收口点：
  - `innerHandleRevokeMsg`（`0x2a3b7d8`）：两个调用方（`0x2a3b7a0`、`0x2d0cdd8`）均忽略返回值 `w0`。
  - `processRevokeContent`（`0x2d15f4c`，唯一调用方 `0x2a3b840`）：
    - `0x2d16230`：`ldr x2, [x22, #0x1c8]` → `BL 0x2d0b908`（`(session, newmsgid)` 去重，**保留不动**）
    - `0x2d162fc`：`ldr x1, [x22, #0x1c8]` → `BL 0x2bb2bdc`（待处理列表移除，`dup.2d v0, x1`，纯整型）
    - `0x2d16540`：`ldr x2, [x9, #0x1c8]` → `BL 0x2a15550`（`getMsgBySvrId`，`mov x23, x2`，纯整型）
    - `0x2d16a1c`：`ldr x8, [x22, #0x1c8]`（写入 `tipMsg.svrId`，**保留不动**）
    - `0x2d16a90`：`ldr x1, [x22, #0x1c8]` → `BL 0x2a2c4f4`（消息查找删除，`mov x19, x1`，纯整型）

## 修改内容

- `references/revoke_profiles.json`：
  - `silent` 迁至 `0x2a3b7d8`（`f657bda9f44f01a9` → `20008052c0035fd6`）。
  - `keeptip` 迁至 `0x2d15f4c` 内三处读取点（`0x2d162fc: c1e640f9 -> 010080d2`、`0x2d16540: 22e540f9 -> 020080d2`、`0x2d16a90: c1e640f9 -> 010080d2`）。
  - 原 `0x42544e8` 保留为 `keeptip-parse`，原 `0x425413c` 保留为 `silent-parse`，作为对比模式。
  - `anchors` 新增 `inner_handle_revoke_msg`、`process_revoke_content`、`dedup_newmsgid_read`。
- `scripts/arm64.py`：新增 `decode_ldr_x_uoff` 与 `encode_mov_x_zero`。
- `scripts/locate_revoke.py`：特征扫描器支持自动定位统一收口点及三处清零点，不再将旧 `parseRevokeXML` 单点静默标记为 `keeptip`（fail-closed）。
- `scripts/wechat_antirecall.py`：`MODES` 增加 `keeptip-parse`。
- `tests/test_antirecall.py`：新增 `ldr`/清零编解码单测；真实二进制测试改为对 4 种模式全部 `entries` 做全量 parity 断言。
- `references/architecture.md` & `README.md`：更新双路径与统一收口点说明及状态枚举。

## 验证结果（纯只读 + 隔离副本，未启动 GUI）

- `python3 -m unittest discover -s tests -v`：**21/21 通过（1.832s）**，4 种模式 `profile` 与 `--scan` 全部字节级一致。
- `python3 scripts/wechat_antirecall.py verify-cycle /Applications/WeChat.app --no-resign`：4 种模式全部完成 `pristine -> patched -> pristine`，`byte_exact_without_resign: true`。
- `python3 scripts/wechat_antirecall.py verify-cycle /Applications/WeChat.app`：4 种模式带 ad-hoc 重签名与 `codesign --verify --strict` 往返全部通过。
- 未改动 `/Applications/WeChat.app`，未中断用户当前运行中的旧版 `WeChat-Patched.app`。

## 待用户实机验证

- 退出当前运行的 `WeChat-Patched.app` 后执行 `wechat-keep sync`（默认 `keeptip`）或 `wechat-keep sync --mode silent`。
- 在免打扰群聊复测对方撤回（连续撤回 2 条以上以同时验证去重保留）。
