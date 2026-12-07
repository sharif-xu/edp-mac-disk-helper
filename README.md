# EDP 多格式读写助手 (macOS)

> **当前版本**：`v1.3.0`（`Build 12`） · **运行环境**：macOS（Apple Silicon）

专为 **EDP 硬件加密 U 盘**打造的 macOS 原生多格式读写助手，支持 **NTFS、FAT12 / FAT16 / FAT32、exFAT** 分区，写入后保持与**内网 Windows 10/11** 100% 位级兼容。

---

## 核心特性（v1.3.0）

- **高速三阶段流式写入（`commit_stream` + `edp-disk-helper-v5.1`）**
  - 采用自研 C 特权扇区助手（`ioctl` + 16 MiB `readbin` / 8 MiB `writebin`）与多核并行加解密引擎。
  - 空闲簇数据块边加密边写入、免除多余本地中转拷贝；元数据块写前紧凑备份并 `fsync`；刷盘前触发状态提示，完成后 **100% 读回 SHA256 校验**。
- **文件夹零压缩自动打包（`ZIP_STORED`）**
  - 默认开启「文件夹打包为 ZIP 导入」，拖入或导入文件夹时自动流式打包为 Windows 原生兼容的 UTF-8 标准 `.zip`（零压缩开销），将零散小文件转为单文件连续写入（实测提速 **2.2×+**），自动过滤 `.DS_Store`、`._*` 等 macOS 隐藏文件。
- **非空文件夹单事务递归删除**
  - 支持直接删除非空多级文件夹，后端按后序遍历在单次原子事务内完成删除，并在弹窗中明确提示永久删除风险。
- **可选访达挂载（WebDAV 按需启动）**
  - 默认关闭连接时自动挂载访达，登录与退出更快、无访达后台占用冲突；需要时可随时点击顶部「在访达中打开」按需挂载。
- **断电与拔盘安全防护**
  - 内置本地恢复清单与 `$LogFile` 日志检测/重放机制；监听 `DiskArbitration` 热拔插，退出登录时仅安全卸载当前会话关联的访达卷与「启动区」。

---

## 架构分层

```text
AppKit 桌面端 (BrowserApp.swift / PasswordStore.swift / AutoOpen.swift)
        │  JSON-RPC (stdin/stdout)
        ▼
Python 事务与文件系统层 (backend.py / writer.py / transactions.py / import_zip.py / service.py)
        │  ctypes + 内存 Overlay + 事务日志
        ▼
Swift 加密引擎 (EngineServer.swift / EdpEngine.dylib)
        │  二进制管道 (readbin / writebin)
        ▼
C 特权扇区助手 (edp_disk_helper.c -> local.edp.ntfs.helper)
```

---

## 目录结构

```text
EDP多格式读写助手/
├── README.md                          # 项目说明（本文件）
├── AGENTS.md                          # 协作规范与安全红线
├── docs/                              # 开发维护日志与目录说明
├── work/
│   ├── ntfs-adapter/                  # 核心源码（Swift / Python / C）与测试套件
│   ├── installer-multifs/             # 离线安装包构建脚本 (build_installer.py)
│   ├── installer-speed/               # 安装说明模板 (guide.txt)
│   └── benchmarks/                    # 历代版本隔离与真盘性能对比报告
└── outputs/                           # 本地构建产物（.pkg / .dmg / .zip，已忽略）
```

> 本地构建与测试所需的第三方源码/镜像/专有引擎（`work/ntfs-3g-2026.9.28/`、`work/fatfs/`、`work/reverse/EdpEngine.dylib`、`work/ntfs-tests/`、`work/multifs-tests/`）均已通过 `.gitignore` 排除，不会提交到远程仓库。

---

## 本地构建与测试

### 1. 编译原生组件与安装 Python 依赖

```sh
cd work/ntfs-adapter
uv sync --locked
./build_ntfs.sh
./build_fat.sh

clang -O2 -Wall -Wextra \
  -framework CoreFoundation -framework DiskArbitration -framework IOKit \
  edp_disk_helper.c -o edp-disk-helper

swiftc -O -warnings-as-errors \
  -framework IOKit -framework DiskArbitration -framework CryptoKit \
  EngineServer.swift -o edp-engine-server

swiftc -O -framework AppKit -framework NetFS -framework DiskArbitration \
  -framework LocalAuthentication -framework Security \
  BrowserApp.swift AutoOpen.swift PasswordStore.swift -o EDPNTFSReader
```

### 2. 运行全套隔离测试（8 项）

```sh
cd work/ntfs-adapter
for t in test_writes.py test_dirty_and_logfile.py test_multifs.py \
         test_batch.py test_real_journal_recovery.py test_commit_stream.py \
         test_import_and_webdav.py; do
  .venv/bin/python "$t" || exit "$?"
done
swift test_startup_unmount.swift
```

### 3. 构建离线安装包

```sh
cd work/installer-multifs
uv --project ../ntfs-adapter run --locked python build_installer.py
```

---

## 真盘实测性能对比（`/dev/disk6` NTFS 交换区）

| 测试场景 | v1.2.0 | v1.3.0 | 提升说明 |
| :--- | :---: | :---: | :--- |
| **17 文件 48.5 MiB 文件夹导入** | 21.69 s | **9.73 s** | 默认 `ZIP_STORED` 零压缩打包，提速 **2.23×** |
| **非空多级文件夹删除** | 不支持 | **1.41 s** | 单事务原子递归删除 |
| **64 MiB 顺序读回** | 1.19 s | **1.28 s（49.9 MB/s）** | 并行解密 + 二进制直读 |
| **64 MiB 单文件写入 + 100% 校验** | 5.89 s | **9.60 s（三阶段平滑）** | 无多余本地中转落盘，刷盘实时提示 |

---

## 数据安全红线

- 严禁在真实生产 U 盘上直接执行日志重置或未隔离的恢复实验；所有开发验证须先在隔离镜像上完成。
- 严禁将分区口令、密钥或用户文件列表写入源码、日志或版本库。
- 严禁绕过 MBR /「启动区」保护范围校验及 `edp-disk-helper` 权限检查。
