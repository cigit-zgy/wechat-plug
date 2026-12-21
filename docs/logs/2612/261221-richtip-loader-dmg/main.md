# `rich-tip` 加载修复、全量重签、DMG 打包与 GLM 审计修复记录（2026-12-21）

## 触发问题

1. 实机日志证实 `rich-tip` 伴生库已加载但未挂钩：`wechat.dylib image not found (fail-closed)`（因 `libwxld.dylib` 通过 `dlopen` 加载 `wechat.dylib`，构造函数执行早于 `dyld` 完成镜像表提交）。
2. 用户反馈撤回图片时未出现撤回提示（待修复挂钩后通过元数据日志确认是否进入 `0x2d15f4c`）。
3. 用户反馈双击 `WeChat-Patched.app` 仍闪退，要求彻底修复、打包 `.dmg`，并提供三个单字备选名称。
4. 用户要求写完后调用 GLM 进行对抗审计。

## 改动内容

- **dyld 加载与版本门禁**（`scripts/rich_tip/wechat_keeptip.cpp`）：
  - 改用 `_dyld_register_func_for_add_image(wk_on_image_added)` 捕获 `dlopen` 加载的 `Contents/Resources/wechat.dylib`。
  - 增加纯 C 有界 `bplist00` + XML 双格式 `Info.plist` 解析（规避构造函数内 `CFBundleGetValueForInfoDictionaryKey` 触发 `Foundation` 递归崩溃，也修复 GLM 审计 P0 阻断：真实 `WeChat.app/Contents/Info.plist` 为 `bplist00`）。
  - 增加 `processRevokeContent` 入口 4 字节 prologue 校验（`0xa9ba6ffc`，fail-closed）。
  - 所有早期退出分支均输出明确元数据日志；日志文件创建权限收紧为 `0600`（记录 `build`、`slide`、`newmsgid`、`msg_type`、`found`、`summary_len`，绝不记录聊天正文）。
  - XML 属性提取增加空白边界校验并解码基础实体（`&amp;`/`&lt;`/`&gt;`/`&quot;`/`&apos;`），`msgType == 1` 文本正文仍保持原样全文零截断。
- **全量统一重签与去重复扩展**（`scripts/entitlements.py`、`scripts/wechat_antirecall.py`）：
  - 新增 `discover_nested_dylibs`：在 `sync`（默认 `strip_sandbox=True`）时递归由内到外重签全部嵌套 `.dylib`（含 `libwxld.dylib` 等 41 个），消除 `TeamIdentifier=5A4RE8SF68` / `flags=0x10000(runtime)` 与主程序 `adhoc` 混签。
  - 默认移除独立副本内与系统微信重复的 `Contents/PlugIns/*.appex`（新增 `--keep-plugins` 开关可保留），不改动源 `/Applications/WeChat.app`。
  - 仅清理 `com.apple.quarantine`，保留 `vk_swiftshader_icd.json` 等非 Mach-O 文件封签所需的 `com.apple.cs.*` xattrs。
- **恢复死锁修复与原子 DMG 打包**（`scripts/wechat_antirecall.py`、`scripts/inject_dylib.py`、`.gitignore`）：
  - 修复 GLM 审计 P1：`detect_status` 按补丁字节与 `LC_LOAD_WEAK_DYLIB` 判定状态（单独输出 `rich_tip_companion_present`）；`restore_pristine` 改用临时重命名延迟删除伴生库，失败回滚无损复原。
  - 新增 `wechat-keep dmg`：暂存至 `.dmg.tmp`，校验 `hdiutil attach -nobrowse -readonly` + `codesign --verify --deep --strict` 后再原子 `os.replace`；卸载失败重试 `-force`，仍失败则报错并保留挂载点不递归清理。
  - `scripts/inject_dylib.py` 增加 `lstat` 常规文件/软链拒止与 `fsync`。
  - 去除 `apply_mode` 内硬编码 `"270692"` 回退；`.gitignore` 增加 `__pycache__/` 与 `*.pyc`。
  - 脱敏 `tests/test_antirecall.py` 与旧日志中的第三方昵称/ID（改为 `FixtureUser` / `wxid_fixture`）。

## GLM 旗舰只读对抗审计结论与处理

- 初审判定：`BLOCK`（1 P0 / 1 P1 / 4 P2 / 4 P3）。
- 全部阻断项（`F-01` 二进制 plist 门禁静默失败、`F-02` 伴生库缺失恢复死锁）与 `F-04`/`F-05`/`F-06`/`F-08`/`F-09`/`F-10` 均已在本轮修复；`F-03` 已补 `--keep-plugins` 开关、单测与 README 文档说明（源系统微信扩展从未改动）。
- 审计方同时核实了 9 项底层机制（`0x2a3b840` 调用约定、`getMsgBySvrId`、`msg_dtor`、`replacemsg` 只读、`0x6814608` 跳板洞、`0x8db8200` 可写尾槽、`0x12108` header slack、弱加载压缩、重签顺序）均成立。

## 验证结果（纯 CLI / 隔离副本，未启动 GUI）

- `python3 -m unittest discover -s tests -v`：**27/27 通过（3.501s）**（含二进制 `bplist00` `dlopen` 实测、错误构建号 fail-closed、`0600` 日志权限、恢复缺失伴生库与回滚保留伴生库、嵌套 dylib 发现、插件移除、DMG 守卫、XML 实体解码与属性边界）。
- 对真实 `/Applications/WeChat.app/Contents/Info.plist` 只读实跑 `wk_bplist_get_string`：`ok=1 ver=270692 raw_len=2326 magic=bplist00`。
- 隔离 APFS 克隆实测（修复前同轮重签验证）：41 个嵌套 dylib 全量 ad-hoc 重签、残留 `TeamIdentifier=5A4RE8SF68` / `(runtime)` 为 `[]`、重复 `.appex` 为 `[]`、`codesign --verify --deep --strict` 通过、`dmg`（851 MB）只读挂载验签通过。
- 待合并后构建正式 `~/Downloads/WeChat-Patched.dmg`（不改动 `/Applications/WeChat.app` 或用户正在运行的副本）。
