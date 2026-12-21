# 轻量插件安装包 `wechat-echo-plugin.dmg` 与图片撤回实机确认（2026-12-21）

## 实机验收确认

- 文本撤回原文（`msg_type=1`）与图片撤回提示（`msg_type=3`）均已通过用户实机验收：
  - `[16:12:38] revoke enter: newmsgid=<redacted>`
  - `[16:12:38] revoke enriched: msg_type=3 newmsgid=<redacted> summary_len=8`
  - 用户确认：`可以了。你处理`。

## 新增能力：`wechat-keep plugin-dmg`

- 问题：完整 `.app` 打包出来的 `wechat-echo.dmg` 约 811 MB（99.99% 为微信原本体），不利于长期保存备份。
- 方案：新增 `build_plugin_dmg` 与 `plugin-dmg` 子命令，仅打包：
  - `payload/libwechat_keeptip.dylib`（预编译 `arm64` 伴生库并 ad-hoc 验签，目标机无 Xcode CLT 也可安装）
  - `payload/scripts/` 与 `payload/references/revoke_profiles.json`
  - `安装.command`（原地注入 `/Applications/WeChat.app` + 自动 `wechat.dylib.bak` 备份 + 保留原版 `PlugIns` + 41 dylib 全量重签 + 直接启动微信）
  - `卸载还原.command`（恢复原始补丁前字节并清除伴生库）
  - `README.txt`
- 安全约束：构建至 `.tmp.<stem>.dmg` 并在只读挂载下校验 `安装.command`、`卸载还原.command` 与伴生库签名后原子替换；卸载失败强制 `-force` 重试且不递归清理挂载点。
- `apply_mode` 同步支持在无 `clang++` 时直接复用 `payload/libwechat_keeptip.dylib`。

## 验证结果

- `python3 -m unittest discover -s tests -v`：**29/29 通过**（含 `test_build_plugin_dmg_is_under_1mb_and_verified` 断言 `< 1 MB` 与只读挂载验签）。
- `preflight.py --require-worklog`：PASS（0 违规）。
- 正式产物：`~/Desktop/wechat-echo-plugin.dmg`（< 1 MB，可直接长期保存备份）。
