# `rich-tip` 增强撤回提示实现与验证记录（2026-12-21）

## 需求确认

- 实机已确认统一收口点 `keeptip` 在免打扰群对方撤回时生效，但仅展示 `"FixtureUser" recalled a message`（已脱敏原截图昵称），无法一眼看出撤回了哪条消息。
- 用户拍板三项设计：
  1. 方案 A：注入轻量伴生动态库（保留 `keeptip` / `silent` 纯静态模式可回退）。
  2. 保留微信原撤回提示前缀不改写，在其后直接追加原文（`orig_prefix + ": " + 内容`）。
  3. 文本显示**完整全文（不截断）**，非文本显示媒体类型摘要（图片/语音/视频/文件/引用/表情/位置/名片/链接/小程序/视频号等）。

## 实现架构（零运行时 W^X / 零 `vm_protect`）

- 逆向确认 `WeChat 4.2.1.100`（`270692`，`arm64`）关键事实：
  - `wechat.dylib` 直接链接标准 `/usr/lib/libc++.1.dylib` 与 `/usr/lib/libSystem.B.dylib`（24 字节 SSO `std::string` 与标准 `std::shared_ptr` ABI）。
  - `RevokeMsgContent` 字段：`+0x1c8` = `newmsgid`、`+0x1d0` = `replacemsg`、`+0x1e8` = `session`、`+0x288` = `revoketime`（`processRevokeContent` 内无对 `replacemsg` 的写入，仅由 `toSysMsgXML @ 0x42605d0` 读取并交由 pugixml 自动转义）。
  - `Message` 大小 `0x260`，`optional<Message>` 缓冲 `0x268`：`+0x0c` = `msgType`、`+0x10` = `subType`、`+0x118` = `content`、`+0x260` = `has_value`；析构函数 `0x41feb30`。
  - `__TEXT` 洞：`0x6814608`（`__stub_helper` -> `__objc_stubs` 间 24B 全零，距 `0x2a3b840` 约 61.8 MB）；`__DATA` 尾可写零槽：`0x8db8200`（`__bss` 结束于 `0x8db81f8`）；header slack：`73,992 B`。
- 静态层改动：
  - 复用 `keeptip` 三处清零点（`0x2d162fc`、`0x2d16540`、`0x2d16a90`），保留 `0x2d16230` 去重读取。
  - 在 `0x6814608` 写入 20B fail-safe 跳板（`adrp x16; ldr x16, [x16, #0x200]; cbz x16, +8; br x16; b 0x2d15f4c`），并将 `0x2a3b840: bl 0x2d15f4c` 改写为 `bl 0x6814608`。
  - 向 `wechat.dylib`（`arm64` 切片）写入 `LC_LOAD_WEAK_DYLIB` `@rpath/libwechat_keeptip.dylib`（支持 `restore` 干净移除并紧凑回写 header）。
- 伴生库 `Contents/Frameworks/libwechat_keeptip.dylib`（`scripts/rich_tip/`）：
  - 启动校验 `CFBundleVersion == 270692`，不匹配则 fail-closed 不挂钩，退回纯静态 `keeptip`。
  - ARM64 汇编 shim `wk_process_revoke_shim` 完整保留 `x0`/`x1`/`x8`/`x19`/`x29`/`x30`。
  - 调用微信自带 `__dynamic_cast`、`get_acct`/`get_svc`/`get_msg_mgr`、`get_msg_by_svrid`、`Message::~Message`，用 `std::shared_ptr<void>::reset()` 释放引用计数。
  - 群聊（`@chatroom`）仅剥离内部传输头 `^[^\n:]{1,64}:\n`，正文原样完整保留。
  - 调用原 `processRevokeContent` 后立即把 `RevokeMsgContent::replacemsg` 字节级还原并释放临时串，避免跨生命周期/跨分配器悬垂。
  - 诊断日志 `~/Library/Logs/wechat-keep-tip.log` 仅记录元数据（构建号、消息类型、命中/未命中、长度），**绝不记录聊天正文**。

## 验证结果（纯 CLI / 隔离临时副本，未启动任何 GUI）

- `python3 -m unittest discover -s tests -v`：**24/24 通过（2.687s）**：
  - 20B 跳板与 `bl` 编码同 `revoke_profiles.json` 完全一致。
  - `inject_weak_dylib` / `remove_weak_dylib` 合成 Fat Mach-O 往返字节级 SHA-256 一致。
  - `libwechat_keeptip.dylib` 编译零警告（`clang++ -arch arm64 -std=c++17 -O2 -Wall -Wextra`）。
  - 独立 ARM64 C++ 实跑 harness 验证：`wk_format_recalled_summary` 全部消息类型、400+ 字全文零截断、群前缀剥离、私聊保留、`wk_process_revoke_shim` 24B `x8` 间接返回完整性、长文本/图片/查无此消息三种路径、以及 `replacemsg` 还原。
- 隔离临时 APFS 克隆 `.app` 端到端验证：
  - `sync --mode rich-tip` → `status` 返回 `"overall": "rich-tip"`、`otool -L` 确认 `@rpath/libwechat_keeptip.dylib (weak)`、`codesign --verify --deep --strict` 通过。
  - `restore --resign --strip-sandbox` → `status` 返回 `"overall": "pristine"`、伴生 dylib 与弱加载命令全部清除、`codesign --verify --deep --strict` 通过。
- 默认模式暂保持 `keeptip`（待用户实机完成 `rich-tip` 首次验证后再评估切换默认值）；未改动 `/Applications/WeChat.app` 或运行中的 `WeChat-Patched.app`。

## 待用户实机验证

- 退出当前运行中的微信副本后执行：`wechat-keep sync --mode rich-tip`。
- 在免打扰群聊复测撤回文字、长文本、图片、文件/引用等消息；如需排查未生效可查看 `~/Library/Logs/wechat-keep-tip.log`（仅含元数据，不含正文）。
