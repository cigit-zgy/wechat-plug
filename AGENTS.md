# wechat — 项目专属约定

<!-- skill-zgy-layout: v1 -->

## 根目录授权例外

（无）

## 项目安全红线

- **绝不默认修改系统微信**：所有定位、验证与回归测试一律对 `/Applications/WeChat.app` **只读**或在 `tmp/` 副本上执行；严禁默认传 `--allow-system-app`。
- **按 `CFBundleVersion` 索引**：`references/revoke_profiles.json` 必须以 `CFBundleVersion` 为键，禁止只用短版本号（如 `4.2.1`）复用偏移。
- **Fail-Closed**：补丁写入前必须完全匹配预期原始字节，任何不匹配或未知状态直接拒绝写入，禁吞错或静默降级。
- **纯标准库**：`scripts/` 保持零第三方依赖，可在任意 macOS Python 3.9+ 环境直接运行。
