# EDP 多格式读写助手：交接与协作说明

## 项目位置与目标

- 项目根目录：`.`
- 当前已交付版本：**1.3.0**（`CFBundleVersion = 12`；完整实现、真盘实测与核验数据见 `docs/项目开发与维护日志.md` 末尾 `2026-12-07` 章节）
- macOS 原生应用，用于登录 EDP 加密 U 盘并通过访达/WebDAV 及应用界面访问文件；支持 NTFS、FAT 系列和 exFAT。
- 版本交付包位于 `outputs/`。版本号相同不表示二进制内容相同；重新构建后必须以 `outputs/多格式完整安装包-SHA256.txt` 和包内文件为准。

## 目录地图

- `work/ntfs-adapter/`：主要应用源码、C/Swift 辅助组件、Python 后端及 uv 项目配置。
- `work/installer-multifs/`：完整离线安装包构建脚本 `build_installer.py` 及其应用模板。
- `work/installer-speed/`：存放安装说明模板 `guide.txt`；打包期间生成的临时 staging 目录在构建完成后可清理（保留 `guide.txt`）。
- `work/ntfs-3g-2026.9.28/`：NTFS-3G 上游源码及本地修改/构建文件。
- `work/ntfs-tests/`、`work/multifs-tests/`：测试镜像、样本和恢复基准。镜像可能是稀疏的大文件；不要移动到不支持稀疏文件的介质，也不要删除或覆盖其中数据。
- `work/recovery-20261106/`：恢复过程资料与旧应用快照，按恢复材料保留。
- `work/releases-archive/`：旧版本安装包归档（含 `0.5.0`～`1.1.0`）。
- `work/benchmarks/`：不同版本的隔离与实盘性能基准脚本和报告（含 `v100_vs_v101_largefile_report.json`、`v101_vs_v110_real_usb_report.json`、`v110_vs_v120_real_usb_report.json`）。
- `work/screenshots/`：界面外观检查截图。模拟界面截图不代表实物 U 盘端到端验收。
- `work/reverse/`、`work/edp150-ntfs/`、`work/fatfs/`、`work/auto-open-tests/`：逆向分析、旧版研究、FAT 文件系统及自动启动相关资料（历史重复临时副本已在 v1.0.1 开发前清理）。
- `outputs/`：当前 **1.2.0** 的 PKG、DMG、ZIP、应用包、SHA256 校验清单和安装说明。
- `docs/项目开发与维护日志.md`：按时间记录变更、测试证据、已知问题和未完成验收项。
- `docs/项目路径与主要内容.md`：项目概览。若目录发生变动，请同步更新。

## Python 与构建

Python 依赖由 `work/ntfs-adapter/pyproject.toml` 和 `uv.lock` 管理，使用该目录内的 `.venv`。不要用系统 Python 的 pip 修改项目依赖。

```sh
cd "./work/ntfs-adapter"
uv sync
./build_ntfs.sh
./build_fat.sh
swiftc -O -warnings-as-errors EngineServer.swift -o edp-engine-server
swiftc -O BrowserApp.swift PasswordStore.swift AutoOpen.swift \
  -framework AppKit -framework DiskArbitration -framework LocalAuthentication -framework NetFS -framework Security \
  -o EDPNTFSReader
```

完整安装包构建：

```sh
cd "./work/installer-multifs"
uv --project ../ntfs-adapter run python build_installer.py
```

构建脚本依赖本机构建机上的特权访问组件 `/usr/local/libexec/edpedisk-helper` 与 `/usr/local/libexec/edpedisk-helper-v4-core`。构建时会把两者纳入安装包并校验 core SHA256；如果目标文件缺失或摘要不匹配，构建应失败。将 PKG 解包后，确认 core 位于 `Payload/usr/local/libexec/edpedisk-helper-v4-core`，安装后脚本检查其摘要并设置 root:wheel 与 0755。跨 Mac 只凭构建成功仍不算实机验收，需另外验证安装后的组件 ownership、权限和 USB 识别。

## 数据安全与验收边界

- 不要在真实 U 盘上做恢复、日志重置或写入测试。NTFS 日志回放和有损重置须先在隔离镜像上验证。
- 有损重置会丢弃未回放的日志记录；不得将“重置”描述为“重放/无损恢复”。任何有损步骤都需要明确警告和用户显式确认。
- NTFS 回放实现仍有日志中记录的独立验收问题。此前测试脚本通过、镜像读写成功或界面显示可写，不能单独证明真实设备安全。
- 实际测试应核对目标源码版本、安装包内源码/二进制、SHA256、日志回放前后状态、文件校验及失败回滚结果，并准确记录哪些步骤只经过模拟。
- 退出登录只卸载当前会话关联的 Finder 卷和目标“启动区”分区；不要强制卸载或弹出整盘。
- 不要把口令、密钥或 U 盘文件内容写入源码、日志、截图或交接文档。

## 维护习惯

- 先读 `docs/项目开发与维护日志.md` 的最近部分，了解上一轮变更、包构建时间、未解决问题和风险。
- 保留现有源码、恢复材料、旧包和测试镜像；清理生成目录前确认其可重建且不含唯一诊断或恢复资料。
- 完成修改后更新日志和本文件中的目录/命令说明；重建包时更新 SHA256 清单。
- 在结论中区分源码检查、隔离镜像测试、安装包核验和跨 Mac 实机验证，不要混为一谈。
