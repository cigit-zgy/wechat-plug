# macOS WeChat 4.x 防撤回架构与逆向证据

## 1. 借鉴来源

| 参考项目 | 吸收的设计要点 |
| --- | --- |
| `sunnyyoung/WeChatTweak` | 版本配置与代码解耦，发版仅更新 profile |
| `fzlzjerry/wechat-antirecall` | Mach-O 静态补丁 fail-closed 原始字节校验、多模式分层 |
| `Verlintas/ExtraWeChat` | 按 `CFBundleVersion` 索引（不按短版本号）、几何特征回退扫描、副本 `pristine -> patched -> pristine` 闭环验证 |
| `X1a0He/X1a0HeWeChatPlugin` | 面向 WeChat 4.x Apple Silicon 架构的维护边界 |

## 2. 本机目标结构（WeChat `4.2.1.100` / `CFBundleVersion: 270692`）

- 架构：Universal（`x86_64` + `arm64`），核心载荷位于 `Contents/Resources/wechat.dylib`（`Contents/Frameworks/wechat.dylib` 仅为 82 KB 壳库）。
- 签名：`Hardened Runtime` + `App Sandbox`（`com.apple.security.app-sandbox = true`）。
- 防撤回调用链（`arm64` 切片内 vmaddr，含双路径与统一收口点）：

```text
路径 A（XML 解析入口）
  SysMsgContent::ParseXML (0x4253f58)
    ├─ 0x425410c: isRevokeMsgType (0x3f03378)
    ├─ 0x4254120: findChild("revokemsg")
    ├─ 0x425413c: cbz w0, 0x425443c         <-- silent-parse 旧锚点（-> b 0x4254008）
    ├─ 0x4254458: tbz w0, #0x0, 0x42545d4   // <revoketime> 本地已落库提示消息路径
    ├─ 0x42544e8: str x0, [x19, #0x1c8]     <-- keeptip-parse 旧锚点（-> str xzr, [x19, #0x1c8]）
    └─ msg dispatcher (0x3c9ce48) -> handleRevokeMsg (0x2a3b760)
         └─ 0x2a3b7a0: bl 0x2a3b7d8

路径 B（绕过 ParseXML 与 handleRevokeMsg 的直入路径，如免打扰群撤回）
  0x2d0c798..0x2d0ce00
    ├─ 0x2d0cc60: str x22, [x0, #0x1c8]     // 直接写入 newmsgid，绕过 0x42544e8
    └─ 0x2d0cdd8: bl 0x2a3b7d8              // 直接调用内层处理，绕过 0x2a3b760

统一收口点（同时覆盖路径 A 与路径 B）
  innerHandleRevokeMsg (0x2a3b7d8)          <-- silent 锚点（-> mov w0, #1; ret）
    └─ 0x2a3b840: bl 0x2d15f4c (processRevokeContent)
         ├─ 0x2d16230: ldr x2, [x22, #0x1c8] -> BL 0x2d0b908  // (session, newmsgid) 去重，保留不动
         ├─ 0x2d162fc: ldr x1, [x22, #0x1c8] -> BL 0x2bb2bdc  <-- keeptip #1（-> mov x1, #0，跳过待处理列表移除）
         ├─ 0x2d16540: ldr x2, [x9,  #0x1c8] -> BL 0x2a15550  <-- keeptip #2（-> mov x2, #0，getMsgBySvrId 返回空 -> 生成独立 10000 提示）
         ├─ 0x2d16a1c: ldr x8, [x22, #0x1c8] -> str [sp,#0x6e0] <-- keeptip #3（-> mov x8, #0，防 tipMsg.svrId 与保留的原图片/消息冲突）
         └─ 0x2d16a90: ldr x1, [x22, #0x1c8] -> BL 0x2a2c4f4    <-- keeptip #4（-> mov x1, #0，跳过原消息查找删除）
```

## 3. 四种补丁模式取舍

| 模式 | 修改点 | 行为 | 风险 / 说明 |
| --- | --- | --- | --- |
| `rich-tip`（增强提示，伴生 dylib） | `keeptip` 三处 + `0x6814608` 20B 跳板 + `0x2a3b840` `bl` + `LC_LOAD_WEAK_DYLIB` `@rpath/libwechat_keeptip.dylib` | 保留原消息，并在微信原撤回提示末尾直接追加**完整原文**（不截断、不改写；仅剥离群聊内部 `wxid:\n` 前缀）或媒体类型摘要（`[图片]`/`[语音 5"]`/`[视频]`/`[文件: ...]`/`[引用: ...]`等） | 零运行时 `vm_protect`/W^X 修改（写入 `__DATA` 尾槽 `0x8db8200`）；若 dylib 未加载或构建号不匹配则 fail-closed 自动回退至纯 `keeptip` |
| `keeptip`（默认，统一收口点） | `processRevokeContent` (`0x2d162fc`, `0x2d16540`, `0x2d16a90`) → `mov x1/x2, #0` | 同时拦住路径 A 与路径 B：保留原消息并显示撤回提示；保留 `0x2d16230` 去重读取，同一群聊第 2/3/N 次撤回仍正常显示提示 | 3 个被调用方均仅把 `x1`/`x2` 作为 64 位整数消息号使用，无指针解引用 |
| `silent`（推荐静默） | `innerHandleRevokeMsg` (`0x2a3b7d8`) → `mov w0, #1; ret` | 在统一收口点早退：同时拦住路径 A 与路径 B，不删原消息、不插提示、不触发 XML 回退 | 两个调用方（`0x2a3b7a0`、`0x2d0cdd8`）均忽略返回值 `w0`；历史 `<revoketime>` 提示仍正常渲染 |
| `keeptip-parse`（旧对比模式） | `ParseXML` (`0x42544e8`) → `str xzr, [x19, #0x1c8]` | 仅置零 XML 解析路径上的 `newmsgid` | **会被路径 B（`0x2d0c798`）绕过**，实机测试已确认免打扰群对方撤回仍被删；仅作对比保留 |
| `silent-parse`（旧对比模式） | `ParseXML` (`0x425413c`) → `b 0x4254008` | 跳过 `<revokemsg>` 解析并返回 `false` | 同样会被路径 B 绕过，且可能触发调用方回退展示未解析内容；仅作对比保留 |

## 4. 覆盖边界与未验证路径

- 当前 `keeptip` 与 `silent` 已统一覆盖路径 A（`handleRevokeMsg`）与路径 B（`0x2d0c798` → `0x2d0cdd8`）；`BatchRevokeMsg`、多端同步以及自己撤回的实机行为待用户退出旧版副本并重新 `wechat-keep sync` 后实测确认。
- 扫描器产出的 `silent` 与 `keeptip` 模式均会标记 `"confidence": "heuristic"`，建议经反汇编核验后再 `--confirm-save` 写入 `revoke_profiles.json`。

## 5. 签名与沙盒边界

- 本工具默认**拒绝**直接修改 `/Applications/WeChat.app`（同时校验规范化小写路径与 `(st_dev, st_ino)` inode，防大小写变体、软链与硬链绕过）。
- `wechat-keep sync` 默认先 ad-hoc 重签 `Contents/Resources/wechat.dylib`，再使用 `scripts/entitlements.py` 递归由内到外裁剪团队绑定受限项与 `app-sandbox`/`inherit`（含深层 `.app`/`.appex`/`.xpc`/`crashpad_handler` 与外层 `.framework`），最后重签顶层 `.app` 并执行 `codesign --verify --deep --strict` 与沙盒残留校验；任一步失败会自动回滚字节。
- 如需保留沙盒做对照测试，可显式传 `--keep-sandbox`（macOS 27.3 ad-hoc 场景实测会触发子进程崩溃）。
