# X100S Pro / PD2324J 内核现场标定工具包

针对 **`leak 未拿到 KASLR slide` / `timer call site not found (timers=512)`** 的根因修复工具集。

**目标机**：vivo X100S Pro · `V2324HA` / `PD2324`（MT6989）
**固件**：`PD2324J_A_17.3.6.11.W10.V000L1` · incremental `261119162915`
**内核**：`6.1.172-android14-11-maybe-dirty`

> 本仓库**不是**新的一键 Root APK，而是把 GitHub 上散落的"同内核串不同固件"移植/标定工具
> 收拢成一条可执行流程。APK 的修复（fail-closed 闸门）在
> [`lyu323/x100spro-pd2324j-one-tap-root`](https://github.com/lyu323/x100spro-pd2324j-one-tap-root) v1.1.0。

---

## 一、为什么重启一百次也没用（先把结论说死）

上一版 App 的日志：

```
[result] READY (environment)
[!] tracefs: no kmem records in 2 rounds (rss=0 kmem=0)
[!] tracefs: cannot enable kmem events
--- retry ---
[!] tracefs: timer call site not found (timers=512)
[FAIL] leak 未拿到 KASLR slide（可重启后再试）
```

`wacom-x100s-17.3.5.8` 是**静态链接、编译期写入常量**的 aarch64 二进制。
它的源码在上游 `src/`，本仓库 `reference/src/` 已镜像：

```c
/* src/target.h（17.3.5.8 构建） */
#define TIMER_SITE_LOW21   0x1a1758ULL
#define TIMER_SITE_STATIC  0xffffffc0081a1758ULL
#define TIMER_ALLOC        0x108ULL
#define TIMER_BURST        512
```

```c
/* src/trace.c:359 calibrate_slide() */
if (!is_kernel_ptr(s) || (s & 0x1fffffULL) != TIMER_SITE_LOW21) continue;
if (u64le(raw, i + 16) != TIMER_ALLOC || u64le(raw, i + 24) != TIMER_ALLOC) continue;
site = s; ... return site - TIMER_SITE_STATIC;
```

它靠 **"posix timer 分配时 kmem_cache_alloc 记录的调用点低 21 位"** 反推 KASLR slide：

- `TIMER_SITE_STATIC` 恰好 = `do_timer_create + 0xa8`（已用 17.3.5.8 符号表核对：
  `do_timer_create=0xffffffc0081a16b0` + 0xa8 = `0xffffffc0081a1758`）
- `TIMER_ALLOC 0x108` 是 `posix_timers_cache` 对象大小
- `TIMER_BURST 512` 对应日志里的 `timers=512`

本机 17.3.6.11 是**另一份内核镜像**：`uname -r` 逐字相同，但 `.text` 布局、
`do_timer_create` 内调用点、113778 个符号地址全部不同 → 512 个 timer 记录没有一条
低 21 位等于 `0x1a1758` → 必然失败。

**这是编译期常量与固件不匹配，不是竞态、不是 tracefs 没打开、不是 Shizuku 权限、
不是 KSU 管理器版本。重启、重试、清痕迹、换管理器都不会改变结果。**
`[FAIL] ...（可重启后再试）` 是上游对**同固件偶发竞态**写的提示，用在本场景是误导。

### 旁证

| 来源 | 结论 |
|---|---|
| `fynks/awesome-temporary-root` `docs/devices/vivo.md`（2026-12-22 刷新） | "The X100s ... rows are **single-build ports with their own offset tables**. Match the whole `uname -r`" |
| `kzktor/ic-timer-lpe` `docs/0.11-changes.md` | "**PD2324 与 iQOO 12 的 `uname -r` 完全相同但 66 个地址全不同**"，内置表要 `uname -r` + 机型 + `ro.build.display.id` 三项同时匹配 |
| `Rachamchen/CVE-2026-99491-iQOO12-10.5-port` README | 同内核串换固件导致 "编译进二进制的常量对不上了"，`.text` 后移 `0x80`，13 个补丁站点 |
| 本机日志 | `model=V2324HA / device=PD2324 / firmware=261119162915`，而资产来自 `V2359A / PD2309 / 261204204332` |

---

## 二、GitHub 上找到的工具与开源项目

| 项目 | 拿来做什么 | 本仓库位置 |
|---|---|---|
| [`YOUIMARK/cve-2026-99491-vivo-x100s-temproot`](https://github.com/YOUIMARK/cve-2026-99491-vivo-x100s-temproot) | 完整 C 源码 `src/*.c` + `target.h`、`docs/BUILD.md`（NDK 重编译命令）、`scripts/make_ko.py` | `reference/src/`、`reference/BUILD.md`、`tools/make_ko.py` |
| [`Rachamchen/CVE-2026-99491-iQOO12-10.5-port`](https://github.com/Rachamchen/CVE-2026-99491-iQOO12-10.5-port) | **同内核串不同固件**移植范例：`dump_payload.py` 解 OTA、`derive_symbols.py` 生成新符号表、`scan_deltas.py`/`patch_w4n.py` 推导并打补丁、`repack_apk.py` 重打包 | `tools/` |
| [`kzktor/ic-timer-lpe`](https://github.com/kzktor/ic-timer-lpe) | `kallsyms_py.py` / `parse_offsets.py` / `core/ic_syms.c`：从 boot.img、ARM64 Image、vmlinux、System.map 现场解析完整 kallsyms；App 有「解析偏移」页 | `tools/`、`reference/ic_syms.c` |
| [`Subtle-profound/ExtractKit`](https://github.com/Subtle-profound/ExtractKit) | `tools/symtool.py`：一次解析新内核完整 kallsyms + BTF，生成 99491/99235/53361 profile、kaslr、ksyms | `tools/symtool.py` |
| [`XingChenRS/CyberMeowfiaNS`](https://github.com/XingChenRS/CyberMeowfiaNS) | `examples/pd2324-6.1-reference` 里 **PD2324 / MT6989 / 6.1.145** 的 `target.h`，本机结构偏移的起点 | `reference/PD2324-6.1.145-target.h` |
| [`Upphittare/vivo-pd2324-ghostlock-notes`](https://github.com/Upphittare/vivo-pd2324-ghostlock-notes) | 同机型 `PD2324M / V2324HA` 的 107906 个 kallsyms 符号提取记录与 GhostLock profile | `reference/PD2324-6.1.25-multicast.conf` |
| [`VinSon326/CVE-2026-98260-iQOO12`](https://github.com/VinSon326/CVE-2026-98260-iQOO12)、[`Denisboi/CVE-2026-99491-PD2403-port`](https://github.com/Denisboi/CVE-2026-99491-PD2403-port) | 6.1.172 同内核串的其他 vendor build 移植参考 | 见 `docs/根因与证据.md` |

**核查结论：GitHub 上目前没有针对 `17.3.6.11` / `261119162915` / `PD2324J` 的现成标定产物或移植。**
代码搜索 `"261119162915"`、`"PD2324J_A_17.3.6.11"` 命中 0；仓库搜索 `PD2324` 只有 3 个
（本 App 仓库、TWRP device tree、GhostLock 探索记录）。
所以**不能靠"再换一个 APK"绕过去**，只能现场标定。

---

## ★ 更新（跨平台调研）：月虹提权助手 UHIDRoot 有手机端现成标定

按「去酷安、去月虹找」又查了一轮，**找到了比手工 NDK 重编译更省事的路径**：
[`qq2070006042-create/yuehong-privilege-assistant`](https://github.com/qq2070006042-create/yuehong-privilege-assistant)
（689★，应用 ID `roro.stellar.yuehong`）的 **UHIDRoot 模式（CVE-2026-99491）**：

- `UhidRootStrategy.forRuntime("6.1.172-android14-11-maybe-dirty", "PD2324")` → **`REALCRED`**，
  `compatibilityError` 返回 `null`（不拒绝本机）
- `UhidRootPreparation` / `UhidRootCalibrator` / `calib/WacomCalib.kt`：
  **在手机上**从 `boot.img` 或官方 OTA 链接解析 `KallsymsFinder` + `Btf`，生成 105 键
  99491 profile.json；`UhidRootConfigValidator` 严格校验完整 `uname -r` / arch / page_size
- `UhidRootRunner`：`--mode=real_cred --profile profile.json`，运行时读配置，不需要重编译二进制
- 前置：**Stellar 自激活权限通道**（应用内无线调试），没有就停止不回退；vivo 受限时官网给了
  vivo/iQOO 有线模式备选

**但月虹整个仓库对 `PD2324` / `V2324HA` / `17.3.6.11` / `261119162915` / `6.1.172` 是 0 命中**：
119 条 Stellar 载荷、GhostLock/GhostKey/UHIDRoot 内置 profile 全都不含本机，
GitHub 0 个 Release、公开源码不含正式成品。所以**仍然必须拿本机 OTA/boot.img 现场标定**，
月虹只是把这件事产品化了。完整证据与操作见 `docs/月虹与酷安跨平台调研.md`。

## ★★ 第三轮更新：其他平台 + 其他提权工具

又扩到酷安客户端采集备份、Gitee、腾讯文档/频道、网盘、3DM/XDA/吾爱破解、
微信/B站/知乎/微博/什么值得买、GitCode/Kitploit/GitHubHelp 等，盘了 20+ 个工具。
**结论仍是本机精确固件 0 命中**，但多了两条不用自己编译的现实路径：

1. **Help Root**（`80290457/helproot`，v1.6.74，1295 份配置库 / 16 品牌）：
   App 内「**申请适配**」提交机型+内核信息，或「**OTA 配置提取**」贴官方全量包链接提交服务器
   解析 —— 把标定外包给每天扩充的配置库，最省事
2. **风易冷「解析偏移秒提权工具包」**（酷安 12-19，夸克 `pan.quark.cn/s/5328ba56058a`）：
   唯一同时点名 **X100 系 + 6.1.172 + 全量包直接解析偏移** 的工具；同作者「风易冷提权 v2.0.0」
   （3DM 收录）兼容 X100 系列、98260+43499 双漏洞

研究型备选：[`mlc727/CVE-2026-99490`](https://github.com/mlc727/CVE-2026-99490) 是另一条
**不含硬编码偏移、运行时传 profile** 的 vivo 系链（wacom shared->pen UAF），
但要从 boot.img 推 323 条符号 + 两道门并改 harness 源码重编，门槛高于月虹 UHIDRoot。

最有价值的新资源是
[`nmsglmg/temproot-tools-backup`](https://github.com/nmsglmg/temproot-tools-backup)：
酷安客户端采集的公开动态结构化备份（31 工具 × 内核速查表、456 KB 可筛选速查表、
384 条适配编年史、uhidroot 官方适配表、20+ 成品 APK），这是"去酷安找"能拿到的最完整一份。

完整矩阵、同内核串线索（iQOO Neo10 V2425A / T6xc17 / KernelElevate 17.3.6.17）、
不适用工具清单与平台小结见 `docs/其他平台与其他提权工具调研.md`。

## ★★★ 第四轮：可安装运行的「现场标定工作台」APK

`dist/PD2324J_现场标定工作台.apk`（`com.pd2324j.calib`，v1.0.0-PD2324J）：
装上就能跑，手机端完成设备读数、环境判定（复刻 verdict/calibration）、
导入本机 boot.img 后的 ANDROID! 头解析 / gzip·lz4 解压 / linux_banner 取 release /
内嵌 .config 取页大小 / kallsyms token 表定位与符号名还原，
导出 fail-closed 的 `profile_draft.json` 与 `calibration_report.txt`。
**不含任何 exploit 载荷、不产出偏移地址** —— 没有本机镜像就不可能产出可用偏移。
源码工程与冒烟测试结果见 `docs/PD2324J_现场标定工作台_交付说明.md`；
拿到同版本 boot.img/OTA 全量包后才能打带可用载荷、装上就跑通的 APK。

## ★★★★ 第五轮：官方 OTA 全量包链接与 APK 升级

用户给出 `sysuptxdl.vivo.com.cn/.../20261119...zip`（AppShare 记录为
`PD2324_A_17.3.6.11.W10.V000L1`，10092 MB）。**下载不可行**：执行环境出口策略对该域名
一律 `403 policy_default_denied`（非链接失效），网页抓取通道同样失败；
且沙盒可用空间仅 409 MB，装不下 10 GB 包。因此仍无法凭链接直接产出带载荷成品。

工作台 APK 已升级到 v1.1：新增「提取 OTA 包」，在手机端用 seek 只读
Zip64 中央目录与 `payload.bin` 的 CrAU + protobuf manifest，仅把 boot 分区
解出成几十 MB 文件（支持 stored / deflate / zip 内直接 boot.img，三条路径均冒烟通过）。
用户手机点一下得到 `boot.img` 发回，即可用 `calibrate_target.py` + `rebuild.sh` +
`tools/repack_apk.py` 产出带可用载荷的 APK。详见 `docs/PD2324J_现场标定工作台_交付说明.md`。

## ★★★★★ 第六轮：全机型 RootHub 中枢 + 生态调研报告

用户要求不再局限 X100 单机型，整合市面上全部提权工具、玩机社区、热门工具与 GitHub。
交付 `dist/RootHub_全机型玩机中枢.apk`（`com.roothub.hub`）：内置 87 条 / 6 类索引
（CVE 门槛 8 / 提权工具 34 / 聚合 9 / 管理器 13 / 机型适配 10 / 社区资料 13），
A/B/C/D 四级可信度，含 `claimed:` 前缀区分 NVD 未核实的社区 CVE 编号；
支持本机扫描、按品牌/内核/依赖匹配排序（D 级强制仅参考）、分类筛选与全文搜索、
详情跳转官方来源、导出报告，并整合上一代的 10GB OTA 提取与 boot.img/kallsyms 解析入口。
**不是万能一键 root 载荷包**：载荷按 build 强绑定、多为闭源预编译 .ko/.so，
需 Shizuku 与 KSU 管理器接收端，物理上无法整合进单个 APK；详见
`dist/RootHub_全机型中枢_交付说明.md` 与 `dist/Android_提权工具生态调研报告_20261222.md`。
源码工程 `dist/RootHub_全机型中枢_源码工程.zip`；构建期校验与三组冒烟测试全部通过。

## ★★★★★★ 第七轮：X100s Pro 专属全面工作台 v2

用户要求「x100spro 全面制作一个新的」，故重开工程：`dist/X100sPro_全面标定工作台_v2.apk`
（`com.x100spro.full`，v2.0.0-X100SPRO）。把前六轮本机结论 + 第六轮生态调研中
相关部分整合成 **50 条专属索引**（链路 6 / 静态资产 13 / 标定路径 5 / 管理器 4 /
明确不适用 8 / 交叉 7 / 社区 7），外加 7 个编译期常量、14 个 SYM_* 映射、
7 组待定量、3 份内置文档（总说明 / 行动手册 / 不适用清单）。
新增交互：标定看板可逐组勾选 7 组 TODO 并本机持久化，未全确认前显示禁止重编译；
导出 4 份报告（`x100spro_profile.json` 为 fail-closed 草稿）。
整合上一代 OTA 提取与 boot/kallsyms 解析并给出双 release 比对。
**仍不含任何 exploit 二进制、仍 verdict=blocked / calibration=required**：
缺的是本机 boot.img，官方 OTA 在本环境仍不可下载。
详见 `dist/X100sPro_全面标定工作台v2_交付说明.md`；源码
`dist/X100sPro_全面工作台_源码工程.zip`；构建期校验与冒烟测试全部通过。

## 三、这条流程能自动做到哪一步

已用 17.3.5.8 的 `symbols-17.3.5.8.txt`（113778 行）逐项核对：
`src/target.h` 的 **14 个 `SYM_*` 常量全部就是 kallsyms 符号地址**，且
`TIMER_SITE_STATIC == do_timer_create + 0xa8` 精确成立。

因此 `calibrate_target.py` 从本机符号表能**100% 精确**产出这 14 项、
并给出 `TIMER_SITE_*` 候选；剩下的 `TIMER_ALLOC`、结构偏移、KCFI hash、
BOUNDS 等**不在符号表里**，脚本会明确列成 TODO，**不猜**。

自测（用 17.3.5.8 自己的符号表跑）：14/14 符号与旧 `target.h` 完全一致，
候选 `0xffffffc0081a1758` / low21 `0x1a1758` 与旧常量一致 → 映射关系可信。

---

## 四、操作步骤

### 0. 准备本机的 `boot.img` 或官方 OTA 全量包

必须与**当前系统逐字对应**：`PD2324J_A_17.3.6.11.W10.V000L1` / incremental `261119162915`。
从 vivo 官方 OTA 渠道取，不要用别的机型/别的版本的包。
`tools/dump_payload.py` 能解 AOSP `payload.bin`（含 REPLACE_ZSTD，需 `pip install zstandard`）：

```bash
python3 tools/dump_payload.py payload.bin --list
python3 tools/dump_payload.py payload.bin --extract boot --out boot.img
```

### 1. 从 boot.img 生成本机符号表

三选一（越靠前越省事）：

```bash
# A) 完整 kallsyms 解析（推荐，能拿全部 11 万符号）
python3 tools/kallsyms_py.py boot.img -o symbols-17.3.6.11.txt

# B) 若拿到的是 raw ARM64 Image / vmlinux / System.map
python3 tools/symtool.py Image -o OUT        # ExtractKit，同时出 BTF/ksyms/ko_syms

# C) 同内核线、符号数一致时的快速改址（Rachamchen 的 derive_symbols.py）
python3 tools/derive_symbols.py boot.img --old-symbols work/symbols_old.txt -o work/symbols_new.txt
```

产物格式必须是每行 `<hex addr> <type> <name>`（与 `symbols-17.3.5.8.txt` 一致，
`tools/make_ko.py` 与 `calibrate_target.py` 都按这个格式读）。

### 2. 生成 `target.h` 草稿与标定报告

```bash
python3 calibrate_target.py symbols-17.3.6.11.txt \
    --out target-17.3.6.11.h --report CALIBRATION_REPORT.md
```

脚本会打印 14/14 符号命中、`_text` 基址、`TIMER_SITE` 候选，并列出 **7 组需要反汇编/BTF
确认的量**。报告里逐项写了怎么确认。

### 3. 确认 TODO 项

- `TIMER_SITE_STATIC/LOW21`：反汇编 `do_timer_create`，找 `bl kmem_cache_alloc` 的指令地址
  （17.3.5.8 是 +0xa8）
- `TIMER_ALLOC`：从 `posix_timers_cache` 的 `object_size` 或调用点立即数确认（旧值 0x108）
- `IDEV_* / IH_* / UHID_* / TS_* / CRED_*`：用镜像内嵌 BTF（`tools/dump_btf.py`、
  `tools/symtool.py`）或反汇编；`reference/PD2324-6.1.145-target.h` 是同 SoC 同 KMI 的起点，
  **但不能照抄**
- `KCFI_*`：目标函数前 4 字节的 CFI hash
- `CRED_SITE_* / TASK_SITE_* / BOUNDS`：由分配路径与符号边界推导

### 4. 重编译 wacom 并按 slide 生成 KO

```bash
# 用新 target.h 覆盖 reference/src/target.h，按 reference/BUILD.md：
clang -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -I. \
  -Wall -Wextra -Werror -Wl,--gc-sections -Wl,-s -Wl,--build-id=none -Wl,-z,norelro \
  main.c util.c uaf.c trace.c cred.c ksu.c vr.c selinux.c \
  -o wacom-pd2324j-17.3.6.11

# make_ko.py 本来就读传入的符号表，不用改：
python3 tools/make_ko.py <base_kernelsu.ko> symbols-17.3.6.11.txt <slide_hex> kernelsu.ko
```

### 5. 重打包 APK

- 用新 `wacom` 与 `symbols-17.3.6.11.txt` 替换 `assets/99491/` 对应文件
- 同步 `Toolkit.ASSETS` 里两条记录的 SHA-256，并把二进制名/路径写进 `Paths`
- `tools/repack_apk.py`（Rachamchen）或 `apksigner`/`zipalign` 重签
- 把 App 的 `CALIBRATION_REQUIRED`/`ASSET_*` 常量改成本机值，恢复 `verdict=ready`

---

## 五、诚实边界

- **本仓库没有本机 17.3.6.11 的 boot.img / OTA，因此没有产出最终的 `target.h` 与可用二进制。**
  能给的只有：精确根因、已核对的映射关系、从 GitHub 收拢的工具、自动化的 14/14 符号标定、
  以及逐项写清的 TODO 清单。拿着本机镜像跑一遍上面的流程才是真正的"修好"。
- 未确认 TODO 就编译运行，等于把 17.3.5.8 的写原语地址用到另一份内核镜像上：
  轻则 panic 重启，重则写到错误对象。App v1.1.0 已改成 **fail-closed**，
  在标定完成前直接拦截一键，避免这种风险。
- 所有工具来自各自上游，许可见各文件头与 `docs/来源与许可.md`；本仓库只做收拢与编排。
- 仅限自有设备与合规研究用途。
