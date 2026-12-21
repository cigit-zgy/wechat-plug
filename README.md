# wechat-plug

面向 **macOS 微信 4.x（Apple Silicon / `arm64`）** 的轻量防撤回插件与 fail-closed CLI 工具链。

- **插件安装包不到 100 KB**（预编译 `arm64` 伴生库 + 纯 Python 标准库注入器，无需安装 Xcode）。
- **增强撤回提示（`rich-tip`）**：保留原消息，并在微信原撤回提示末尾直接追加**完整原文（不截断、不改写）**或媒体类型摘要（`[图片]`、`[语音 Xs]`、`[视频]`、`[文件: ...]`、`[引用: ...]`、`[链接: ...]`、`[音视频通话]` 等）。
- **统一双路径收口**：同时覆盖 XML 解析路径与直入绕过路径（如免打扰群聊对方撤回），清零 `tipMsg.svrId` 防止与保留的原图片/消息冲突，并保留去重读取。
- **零运行时内存保护修改**：使用 `__TEXT` 静态 20B 跳板 + `__DATA` 可写尾槽 + `LC_LOAD_WEAK_DYLIB`，不调用 `vm_protect`；构建号不匹配或入口指令不符时自动 fail-closed 禁用。
- **隐私安全**：诊断日志 `~/Library/Logs/wechat-keep-tip.log`（权限 `0600`）仅记录元数据，绝不记录聊天正文。

> ⚠️ 修改客户端二进制属于非官方行为，请自行评估账号风控与版本升级失效风险；参考借鉴了 `sunnyyoung/WeChatTweak`、`fzlzjerry/wechat-antirecall`、`Verlintas/ExtraWeChat` 与 `X1a0He/X1a0HeWeChatPlugin` 的工程思路。

## 支持版本

| 微信版本 | `CFBundleVersion` | 架构 | 实机状态 |
| --- | --- | --- | --- |
| `4.2.1.100` | `270692` | `arm64` | 文本撤回原文与图片撤回 `[图片]` 提示已实机验证 |

## 快速安装（推荐：Release 轻量插件包）

1. 从 [Releases](https://github.com/cigit-zgy/wechat-plug/releases) 下载 **`wechat-plug-v1.0.0.dmg`**（`< 1 MB`）。
2. 双击打开镜像，双击运行 **`安装.command`**（如系统拦截请右键 → 打开）：
   - 自动退出运行中的微信
   - 自动备份 `/Applications/WeChat.app/Contents/Resources/wechat.dylib.bak`
   - 原地注入 `rich-tip`、保留原版 `PlugIns/*.appex`、递归 ad-hoc 重签并校验
   - 直接启动微信
3. 如需还原，双击 **`卸载还原.command`**（如需恢复腾讯官方签名，覆盖安装官方 `WeChat.dmg` 即可，聊天记录无损）。

> 已知现象：在部分 macOS 版本下，原地 ad-hoc 重签后的 `/Applications/WeChat.app` 若通过 `open`（访达/启动台）启动可能会静默退出；使用 `安装.command` 或直接运行 `/Applications/WeChat.app/Contents/MacOS/WeChat` 可稳定启动。

## 命令行用法

```bash
# 安装全局短命令 ~/.local/bin/wechat-keep（卸载加 --uninstall）
python3 scripts/install_cli.py

# 查看状态（pristine / rich-tip / keeptip / silent / keeptip-parse / silent-parse / unknown）
wechat-keep status /Applications/WeChat.app

# 默认安全模式：克隆至独立副本 ~/Applications/WeChat-Patched.app 并打纯静态 keeptip 补丁
wechat-keep sync

# 独立副本启用增强提示模式（完整原文 + 媒体摘要）
wechat-keep sync --mode rich-tip

# 原地注入 /Applications/WeChat.app（自动保存 wechat.dylib.bak）
wechat-keep patch /Applications/WeChat.app --mode rich-tip --resign --strip-sandbox --keep-plugins --backup --allow-system-app

# 构建 < 1 MB 轻量插件安装包
wechat-keep plugin-dmg --out ~/Desktop/wechat-plug-v1.0.0.dmg

# 升级到新构建号时生成配置草稿
wechat-keep draft-profile --out tmp/profile-draft.json
wechat-keep draft-profile --confirm-save

# 在临时副本验证可逆闭环（不触碰源包）
wechat-keep verify-cycle /Applications/WeChat.app

# 运行单元测试
python3 -m unittest discover -s tests -v
```

## 补丁模式

| 模式 | 机制 | 行为 |
| --- | --- | --- |
| `rich-tip` | `keeptip` + 20B 静态跳板 + 伴生库 | 保留原消息，原提示末尾追加完整原文或媒体摘要 |
| `keeptip` | 纯静态 4 字节补丁（4 处清零） | 保留原消息并显示微信原撤回提示 |
| `silent` | 纯静态 8 字节补丁（统一收口点早退） | 保留原消息，完全不显示撤回提示 |
| `keeptip-parse` / `silent-parse` | 旧 XML 解析层单点 | 仅作对照保留（会被直入路径绕过） |

## 目录结构

- `scripts/`：纯 Python 标准库 Mach-O 解析、ARM64 编解码、权限裁剪、弱加载注入、几何特征扫描与 CLI（`scripts/rich_tip/` 为伴生库 C++/ASM 源码）
- `references/`：`revoke_profiles.json`（按 `CFBundleVersion` 索引）、`architecture.md`（调用链与逆向证据）、`design.md`
- `tests/`：合成 Mach-O、fail-closed 回滚、`bplist00` + `dlopen` 实跑、ARM64 `x8` 汇编 shim harness、插件 DMG 体积与挂载验签测试
- `docs/`：开发日志与审计记录
