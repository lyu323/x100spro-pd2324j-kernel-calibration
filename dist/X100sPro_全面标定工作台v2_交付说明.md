# X100s Pro 全面标定工作台 v2 —— 本轮交付说明

## 这一轮做了什么

用户要「x100spro 全面制作一个新的」。所以**重新开了一个工程**（新包名、新版本号、新文件名），
把前六轮 X100s Pro 的全部结论与上一轮全机型生态调研中跟本机相关的部分，
重做成一个**专属、更深、可交互**的 APK：

`X100sPro_全面标定工作台_v2.apk` · `com.x100spro.full` · `2.0.0-X100SPRO`（versionCode 2000）

与旧物的区别：

| | 旧 v1.1 现场标定工作台 | RootHub 全机型中枢 | **本轮 v2** |
|---|---|---|---|
| 定位 | 单机型解析入口 | 87 条全生态索引 | **单机型全面工作台** |
| 数据 | 2 个内置文档 | 87 条通用条目 | **50 条本机专属条目 + 7 常量 + 14 符号 + 7 组待定量** |
| 交互 | 读数/解析/导出 | 匹配/筛选/详情 | **看板勾选 + 三份内置文档 + 4 份报告导出** |
| 范围 | X100s Pro | 全机型 | **只深挖 X100s Pro** |

## 整合进来的全部内容

**50 条专属索引（7 类）**
- 链路判定 6：99491 wacom 链、98260、43499、43284、99490、当前 verdict
- 静态资产 13：wacom-x100s-17.3.5.8、symbols-17.3.5.8.txt（113778 行）、
  x100s-post.dex、w4n、insmodp、modwalk、rdtest、susfs_insmod、
  susfs_guard_lkm、nomount.ko、ksh.sh、load-susfs.sh、local_hal_server.sh，
  逐项带字节数、作用、是否必须替换
- 标定路径 5：月虹 UHIDRoot、Help Root、风易冷、离线完整标定、99490 研究备选
- 管理器与前置 4：Shizuku、KSU 系、kernelsu.ko 修补、SUSFS/NoMount
- 明确不适用 8：逐条写明为什么（别再试）
- 交叉参考 7、社区与资料 7

**结构化事实**：7 个编译期常量（含 `TIMER_SITE_LOW21=0x1a1758`、
`TIMER_SITE_STATIC=0xffffffc0081a1758 = do_timer_create+0xa8`、`TIMER_ALLOC=0x108`、
`TIMER_BURST=512`）、14 个 `SYM_* → kallsyms 符号名` 映射、7 组必须由
反汇编/BTF/实测确认的待定量（与 `calibrate_target.py` 的 MANUAL 一一对应）。

**功能**
- 扫描本机：model / device / incremental / fingerprint / Android / 安全补丁 /
  `uname -r` / SELinux / verity / verifiedbootstate / vbmstate / Shizuku /
  KSU 管理器 / 页大小 / arch
- 环境判定：复刻原始日志的 `verdict=blocked`、`reason=…`、`warning=…`、
  `calibration=required`，并输出 `kernel_string_same_as_asset`、
  `firmware_same_as_asset`、`shizuku_ready`、`ksu_manager`
- **标定看板**（本轮新增的交互）：7 组待定量可逐组勾选，本机持久化，
  看板明确写出「N/7 组已确认」，未全确认前显示「禁止重编译与执行载荷」
- 提取 OTA/boot：从 10GB 官方全量包 zip（Zip64 中央目录 +
  `payload.bin` 的 CrAU/protobuf manifest）只取 boot 分区；或解析 boot.img 的
  `ANDROID!` 头、gzip/lz4 解压、`linux_banner` 取 release、IKCFG 取页大小、
  kallsyms token 表定位与符号名还原，并给出「与本机 uname -r 逐字比对」与
  「与静态资产内核串比对」两个结论
- 分类 chips + 全文搜索（可搜 `0x1a1758` 这类常量）+ 条目详情一键打开官方来源
- 导出 4 份：`x100spro_report.md`、`x100spro_profile.json`（fail-closed 草稿，
  可被程序消费）、`calibration_dashboard.txt`、`device_readings.txt`
- 三份内置文档：`about.txt`（总说明/可信度/fail-closed 七步/风险边界）、
  `playbook.txt`（从 blocked 到可用 root 的 6 步行动手册）、
  `ruled_out.txt`（明确不适用清单）

## 诚实边界（不变）

**这不是装上就 root 的 APK，仍不含任何 exploit 二进制。**
核心事实前六轮已经查死：静态资产按 `x100s-17.3.5.8 / V2359A / PD2309 / 261204204332`
编译，本机是 `V2324HA / PD2324 / 261119162915 / 17.3.6.11`，
`uname -r` 同为 `6.1.172-android14-11-maybe-dirty` 但内核镜像不同，
调用点 low21 不匹配 → 512 个 timer 全部落空 → leak 失败。
重启、重试、换 KSU 管理器都改不了编译期常量。

另外两个限制也没解除：**官方 OTA 全量包在本环境仍下载不到**
（该域名一律 `403 policy_default_denied`，网页抓取通道同样失败，
沙盒可用空间也不足 10GB），所以必须由用户在手机上下载后用本 APK 解出 boot 分区；
以及**没有本机 boot.img 就没有符号表、偏移、BTF 布局、KMI 校验**，
物理上产不出可用载荷。任何声称"装上就 root"的包在这台机器上都会卡在
`calibration=required`。

编号纪律：NVD 可核实的是 **CVE-2026-99490**（wacom bamboo pen UAF）；
社区常称的 **99491 在 NVD 未检索到**，本库一律以 `claimed:` 或「社区常称」标注，
两者严格分开。可信度 A/B/C/D 四级，营销红旗（95% 成功率、秒提权、绝不变砖、
永久绕过检测、收费一键包）按 D 级处理。

## 交付物与校验

| 项 | 值 |
|---|---|
| APK | `X100sPro_全面标定工作台_v2.apk` |
| 大小 / SHA-256 | 81,907 字节 / `a8f73e4af0172b9742e530207c2313e043b43c04f002805965c632f6d93bc739` |
| 签名 | APK v2（RSA/SHA-256），证书 SHA-256 前缀 `6664ec9043ec29b2c1548cae` |
| 包名 / 版本 | `com.x100spro.full` / `2.0.0-X100SPRO`（versionCode 2000） |
| minSdk / targetSdk | 24 / 34 |
| DEX | 61,216 字节，7 个类：`MainActivity` / `XData` / `XDevice` / `MiniJson` / `BootImage` / `Kallsyms` / `OtaPackage` |
| 内置资源 | `x100spro.json`(28,295 B)、`about.txt`、`playbook.txt`、`ruled_out.txt` |

**构建期校验全通过**：zip 完整性、v2 签名块、4 个 assets 逐字节一致、
STORED 项 4 字节对齐、AXML 包名/label/versionCode/launcher。

**冒烟测试（用 APK 内同一份 Java 类）**：
- 数据库 50 条全部类别/可信度合法；7 常量 / 14 符号 / 7 组待定量 / 7 类全部解析正确；
  `asset` 筛选得 13 条；搜 `0x1a1758` 命中
- 判定复刻：用 `V2324HA / PD2324 / 261119162915 / 6.1.172…` 假读数，
  正确得到 `kernel_string_same_as_asset=true` 且 `firmware_same_as_asset=false`
- 看板：0/7 → 3/7 → 7/7 三态文案与门禁正确
- 导出：7.3 KB 的 `exportJson` 能被自带解析器重新解析、`fail_closed=true`、
  50 条 items + 7 组 manual；11.7 KB 的 Markdown 报告含诚实边界/待定量/条目总览
- OTA/boot 整合：stored payload / deflate payload / zip 内直接 boot.img 三种包
  全部提取成功，解析出正确 release、4K 页大小与 kallsyms 关键符号

源码工程：`X100sPro_全面工作台_源码工程.zip`（7 个 Java 源文件、Manifest、
数据库生成脚本、构建脚本、4 个 assets、冒烟测试与测试数据）。

APK、源码与说明已同步到
https://github.com/lyu323/x100spro-pd2324j-kernel-calibration 的 `dist/`。

## 下一步

在手机上装 v2 → 点「提取 OTA/boot」选那个 10092 MB 的全量包 →
把导出的 `boot.img`（或 `boot.xz`）与 `x100spro_profile.json` 发我。
我就用 `calibrate_target.py` + `rebuild.sh` + `tools/repack_apk.py`
跑完整标定、重编载荷、替换 assets 与重签名，产出**带可用载荷、装上就跑通**的成品。
在此之前，v2 负责把该查的、该确认的、该排除的全部摊开，并把 7 组待定量管起来。
