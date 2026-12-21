# wechat-keep v0.2 设计规格（CLI 优先阶段）

## 1. 已拍板设计决策

| 编号 | 维度 | 已选方案 | 设计影响 |
| --- | --- | --- | --- |
| D1 | 默认模式 | `keeptip` | 保留原消息并显示「撤回了一条消息」提示；`--mode silent` 仍显式可选 |
| D2 | 默认目标 | 独立副本 `~/Applications/WeChat-Patched.app` | 默认从不改动 `/Applications/WeChat.app`；用 `sync` 一键同步新版本副本 |
| D3 | 签名与沙盒 | Ad-hoc 重签 + 自动裁剪团队绑定受限 entitlements | 剔除 `application-identifier`、`application-groups`、`keychain-access-groups` 等团队绑定项；`app-sandbox` 可选保留或剥离 |
| D4 | 功能范围 | 纯防撤回（暂不加多开/禁更新/禁日志） | 收敛改动面与故障半径，先把撤回拦截与升级适配打磨稳健 |
| D5 | 调用形态 | `~/.local/bin/wechat-keep` 轻量软链 | 终端任意目录一行命令调用；后续 `.dmg` 直接复用同一内核 |
| D6 | 升级适配 | 自动特征扫描 + 生成草稿 profile 供确认保存 | 遇到未收录 `CFBundleVersion` 时输出草稿并校验字节，不静默盲写 |

## 2. 日常使用流程

```mermaid
flowchart LR
    A["微信官方升级或首次使用"] --> B["wechat-keep sync"]
    B --> C["APFS 克隆 WeChat.app<br/>到 ~/Applications/WeChat-Patched.app"]
    C --> D{"CFBundleVersion<br/>已收录?"}
    D -- "是" --> E["Fail-Closed 字节校验<br/>应用 keeptip 补丁"]
    D -- "否" --> F["特征扫描 + 生成草稿 profile<br/>确认后写入配置"]
    F --> E
    E --> G["ad-hoc 重签 dylib<br/>+ 裁剪 entitlements 重签 .app"]
    G --> H["codesign --verify --deep --strict<br/>校验通过即可启动"]
```

## 3. 演进路线

1. **v0.2（当前阶段）**：`wechat-keep` 全局命令、`sync` 副本流、entitlements 裁剪、`draft-profile` 升级辅助，吸收 GLM 独立审计修复项。
2. **v0.3（实机闭环）**：在 `~/Applications/WeChat-Patched.app` 完成真实登录态下 `keeptip` / `silent` 收发与撤回验证，确认 `app-sandbox` 最终默认值。
3. **v1.0（桌面封装）**：基于稳定 CLI 内核封装 SwiftUI 极简 GUI 并打包 `.dmg`。
