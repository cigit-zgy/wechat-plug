# 图片撤回提示 `tipMsg.svrId` 冲突修复与原地注入切换（2026-12-21）

## 实机证据

- 实机截图确认文本撤回已完美显示原提示 + 完整原文（`revoke enriched: msg_type=1 ... summary_len=18`）。
- 实机元数据日志证明图片撤回同样进入了统一收口点并完成了摘要拼接：
  - `revoke enter: newmsgid=<redacted>`
  - `revoke enriched: msg_type=3 newmsgid=<redacted> summary_len=8`（`[图片]` = 8 字节）
- 对比 `fzlzjerry/wechat-antirecall`（`Docs/wechat-4.2.md` & `Sources/WeChatAntiRecallRuntime/Runtime.mm`）：
  - 其静态提示补丁 `str xzr, [x19, #0x1c8]` 会把 `tipMsg.svrId` 一起置为 `0`，避免与保留的原消息 `svrId` 冲突。
  - 我们的 `keeptip` 此前清零了 `0x2d162fc`、`0x2d16540`、`0x2d16a90`，但遗漏了 **`0x2d16a1c`**（`ldr x8, [x22, #0x1c8]; str x8, [sp, #0x6e0]`），导致生成的 `10000` 撤回提示带着原图片消息的 `svrId` 进入 `save_tip_msg @ 0x2a3bf20`。
  - 同时借鉴其 `case 50`（`[音视频通话]`）与 `case 10002`（`[系统消息]`）占位符，并保留我们更强的 `getMsgBySvrId` 全量历史消息查询（不受重启清空内存缓存限制）。

## 改动内容

- `references/revoke_profiles.json`：`keeptip` 新增第 4 个补丁点 `0x2d16a1c`（`c8e640f9` → `080080d2`，`mov x8, #0`），同时保留 `0x2d16230` 去重读取不动。
- `scripts/locate_revoke.py`：自动定位 `0x2d16a1c`（`ldr x8, [xn, #<keeptip_off>]` 后紧跟 `str x8, [sp, #uimm]`）。
- `scripts/rich_tip/wechat_keeptip.cpp`：补齐 `case 50`（`[音视频通话]`）与 `case 10002`（`[系统消息]`）。
- `scripts/wechat_antirecall.py`：`patch` 子命令新增 `--keep-plugins` 开关，供原地注入 `/Applications/WeChat.app` 时保留其自身 `PlugIns/*.appex`。
- `references/architecture.md` & `tests/test_antirecall.py`：更新调用链注释与单测（4 种模式全量条目 `profile` vs `--scan` 一致）。

## 验证计划

- `python3 -m unittest discover -s tests -v`（28/28 通过）
- `verify-cycle /Applications/WeChat.app --no-resign`（4 种模式字节级 SHA-256 往返一致）
- `preflight.py --require-worklog`（PASS）
- 按用户明确指令：清理旧副本（`/Applications/Keep.app`、`~/Applications/wechat-echo.app`、`~/Desktop/wechat-echo.dmg`），对 `/Applications/WeChat.app` 执行原地 `rich-tip` 注入（自动保存 `wechat.dylib.bak`）并验签启动。
