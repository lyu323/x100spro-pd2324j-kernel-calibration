# RootHub · 全机型玩机中枢 —— 本轮交付说明

## 一句话结论

这一轮把"继续查找所有的提权工具、玩机社区、热门提权工具、GitHub"做成了两件事：
一份**多源交叉验证的调研报告**，和一个**把市面全部工具/方案/社区/CVE 门槛/适配矩阵整合进单个 APK 的全机型中枢**。
APK 已经真实编译、v2 签名、全量校验并跑通冒烟测试，装上即可用。

## 必须先讲清的诚实边界

用户要的是"市面上能 root 的都整合在一个 apk 里面"。**在信息/入口层面做到了，在载荷层面物理上不可能**：

1. 内核漏洞利用按 build 强绑定。同一 `uname -r` 下，OEM 回移补丁、LTO/CFG、vendor 钩子、结构体字段顺序都可能不同；KASLR slide、`task->cred` 偏移、调用点立即数、KCFI hash、`.ko` 的 vermagic/KMI 全都不能猜。
2. 载荷多为闭源预编译 `.ko`/`.so`，与 KMI 强绑定，可在内核态做任意事；把几十套互不兼容的载荷塞进一个 APK，只会让不匹配的机型 panic 或静默失败。
3. 几乎所有链还要 Shizuku（无线调试 → uid 2000 shell）作入口、KernelSU 同族管理器（带 `libksud.so`）作 late-load 接收端，不是 APK 能自己闭环的。
4. 各 KSU 分支管理器/LKM 签名期望不互换；APatch SuperKey 权限高于 root。

所以成品形态是「**索引 + 本机匹配 + 现场标定入口**」，而不是「万能一键 root 载荷包」。
本 APK **不含任何 exploit 二进制**，不写 boot/init_boot/vbmeta/super，不进 fastboot，
不改 SELinux，不触发内核竞态，不会 panic。

## 调研覆盖范围

报告 `Android_提权工具生态调研报告_20261222.md` 覆盖：
CVE 真伪核验（**99491 在 NVD 未检索到，99490 才是 wacom bamboo pen UAF**；
98260/43499/43284 可核实）、按原理分类的工具盘点、管理器生态、GitHub 仓库与分发面、
社区渠道分级、机型/内核适配矩阵与 fail-closed 标定方法论、风险与法律边界、
以及可直接被程序消费的 JSON 清单。四级证据标签：已验证 / 社区实测 / 项目自述 / 传闻营销。

来源示例：NVD、Android 安全公告、官方 GitHub 主仓与 topic `temporary-root`、
XDA、酷安、AppShare、官方固件开源站、KSU 模块库、社区实测复盘 [citation:9][citation:11][citation:22][citation:23]。

## 内置数据库（87 条，6 类）

| 类别 | 条数 | 代表内容 |
|---|---:|---|
| CVE 门槛 | 8 | 43284 / 43499 / 98260 / 99490 / claimed 99491、98499 / 64560 / 145930，含修复线 |
| 提权工具 | 34 | DirtyFrag 系、GhostLock/GhostKey、IC Timer LPE、99491 wacom 链、prague/K90/Oplus-Multi-Root、RootMasterX、白鹿、风易冷、KernelElevate、Aisupass、单机型移植 |
| 聚合/一键 | 9 | AISUPASS、月虹、Help Root、awesome-temporary-root、temproot-tools-backup、JANUS-KSU |
| 管理器与方案 | 13 | Magisk / KernelSU / Next / SukiSU-Nova / APatch / Shizuku / Zygisk / LSPosed / SUSFS / NoMount |
| 机型适配 | 10 | 三星、小米 HyperOS4、REDMI K90、vivo/iQOO、欧加真、荣耀、PICO/联想、平板、Pixel |
| 社区与资料 | 13 | GitHub、NVD/kernel.org、XDA、酷安、AppShare、官方固件站、KSU 模块库、聚合镜像、网盘、B站/公众号、QQ群/Telegram、GKI 文档 |

可信度分布：**A 15 / B 35 / C 34 / D 3**；57 条带来源 URL；17 条 CVE 标为 `claimed:`（社区编号，NVD 未核实）。
每条字段：名称 / 类别 / CVE / 内核门槛 / 覆盖机型 / 前置依赖 / 运行时 profile / 许可证 / 来源 URL / A-D 可信度 / 原理与风险备注。

## APK 功能

- **扫描本机**：brand / model / device / incremental / fingerprint / Android / 安全补丁 / `uname -r` / 内核主版本 / SELinux / verity / verifiedbootstate / vbmeta / Shizuku 是否安装 / KSU 系管理器包名 / 页大小 / arch
- **按本机匹配**：品牌机型命中 +3、内核主版本命中 +2、运行时 profile +1、A 级 +1、C 级 -1、D 级 -2、缺 Shizuku -1；D 级强制「仅参考」、C 级上限「需确认」，与可信度分级一致
- **分类筛选 + 全文搜索**（工具名 / CVE / 机型 / 厂商 / 备注）
- **条目详情**：一键打开来源或复制链接，回官方仓库自行复核
- **提取 OTA/boot**（整合上一代工作台能力）：从 10GB 官方全量包 zip（Zip64 中央目录 + `payload.bin` 的 CrAU/protobuf manifest）只取 boot 分区；或解析 boot.img 的 `ANDROID!` 头、gzip/lz4 解压、`linux_banner` 取 release、IKCFG 取页大小、kallsyms token 表定位与符号名还原
- **导出报告**：`roothub_report.md` / `roothub_data.json`（可被程序直接消费）/ `device_readings.txt`，可分享
- **内置说明**：为什么不能做万能载荷包、A-D 分级、营销红旗、7 步 fail-closed 标定流程、风险与法律边界

## 交付物与校验

| 项 | 值 |
|---|---|
| APK | `RootHub_全机型玩机中枢.apk` |
| 大小 / SHA-256 | 78,389 字节 / `40d507faa0f5fe910a15951ae4f395aa89ea80f9d041dd0f5d9de0dfd78c9120` |
| 签名 | APK v2（RSA/SHA-256），证书 SHA-256 前缀 `6664ec9043ec29b2c1548cae` |
| 包名 / 版本 | `com.roothub.hub` / `1.0.0-ALLDEVICES`（versionCode 1000） |
| minSdk / targetSdk | 24 / 34 |
| DEX | 58,468 字节，7 个类：`MainActivity` / `HubData` / `MiniJson` / `DeviceScan` / `BootImage` / `Kallsyms` / `OtaPackage` |
| 内置资源 | `assets/roothub.json`（43,539 字节）、`assets/about.txt` |

**构建期校验全通过**：zip 完整性、v2 签名块、assets 逐字节一致、STORED 项 4 字节对齐、
AXML 包名/label/versionCode/launcher。

**冒烟测试（用 APK 内同一份 Java 类，非另行实现）**：
- 数据库：87 条全部类别/可信度合法；`claimed:` 前缀 17 条；分类筛选与全文搜索正确
- 匹配：用 `vivo / V2324HA / 6.1.172 / 已装 Shizuku` 的假读数跑，得到可能适用 9 / 需确认 15 / 资料底座 33 / 仅参考 30，排序首条为「可能适用」
- 导出：32 KB 的 `exportJson` 能被自带解析器重新解析自洽；20 KB 的 Markdown 报告含匹配概览与全部条目
- OTA/boot 整合：stored payload / deflate payload / zip 内直接 boot.img 三种包全部提取成功，
  提取出的 boot.img 正确解析出 release、4K 页大小与 kallsyms 关键符号

源码工程：`RootHub_全机型中枢_源码工程.zip`（7 个 Java 源文件、Manifest、数据库生成脚本、
构建脚本、全部冒烟测试与测试数据）。

## 下一步：怎么变成"装上就能跑通"的成品 APK

对**任一具体机型**，把该机型的官方 OTA 全量包或解出的 `boot.img` 发我即可：
用 `calibrate_target.py` + `rebuild.sh` + `tools/repack_apk.py` 完成逐 build 标定、重编载荷、
替换 assets 与重签名。前几轮 PD2324J 的完整排障与标定工具链仍在
https://github.com/lyu323/x100spro-pd2324j-kernel-calibration 的 `dist/` 与 `tools/`。
本轮 APK 负责把"该用哪条链、去哪找工具、本机环境是否对得上、镜像能否解析"先确认掉。

## 风险与边界

仅供自己拥有或获明确书面授权的设备研究使用。内核 UAF/堆喷射/伪造 cred 可能 panic、
重启、破坏未落盘数据；AVB/dm-verity 下不得写持久分区；SELinux 短时 permissive 窗口仍是攻击面。
含预编译 `.ko`/`.so` 的包默认视为不可信二进制，只从官方 GitHub Releases 下载并校验 SHA-256；
网盘/群文件按恶意软件对待。任何"95% 成功率""秒提权""绝不变砖""永久绕过检测"均属营销/传闻。
匹配只是线索排序，不是可用性保证 —— 真正决定成败的是 `uname -r` 全串、build id、
OTA SHA-256、profile 键来源、退出码与 dmesg。
