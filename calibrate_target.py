#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
calibrate_target.py —— 为 vivo X100S Pro / PD2324J / 17.3.6.11 现场标定 wacom 99491 链。

背景（为什么必须做这件事）
------------------------------------------------------------------
上游 YOUIMARK/cve-2026-99491-vivo-x100s-temproot 的 wacom-x100s-17.3.5.8
是静态 aarch64 二进制，编译期把 src/target.h 的常量写死进机器码：

    TIMER_SITE_LOW21   0x1a1758
    TIMER_SITE_STATIC  0xffffffc0081a1758   = do_timer_create + 0xa8
    TIMER_ALLOC        0x108
    TIMER_BURST        512

src/trace.c:359 calibrate_slide() 在 tracefs 的 kmem_cache_alloc 记录里
找 (site & 0x1fffff) == TIMER_SITE_LOW21 且 bytes_req/alloc == TIMER_ALLOC
的那一条，用 site - TIMER_SITE_STATIC 反推 KASLR slide。
17.3.6.11 是另一份内核镜像（同 uname -r，不同 .text 布局），
调用点 low21 不同 → 512 个 timer 全部不匹配 →
"[!] tracefs: timer call site not found (timers=512)" → leak 失败。
**重启、重试、换 KSU 管理器都改不了编译期常量。**

本脚本做能 100% 确定的部分
------------------------------------------------------------------
已从 17.3.5.8 的 symbols-17.3.5.8.txt（113778 行 System.map 格式）逐项核对：
src/target.h 的 14 个 SYM_* 常量 **全部就是 kallsyms 里的符号地址**。
所以只要拿到本机符号表，就能精确生成这 14 项，无需反汇编。
TIMER_SITE_STATIC 用 `do_timer_create + 0xa8` 推断（在 17.3.5.8 上精确吻合），
但新 build 的编译器可能把调用点放在别的偏移 → 标为「需反汇编确认」。
其余（TIMER_ALLOC、结构偏移、KCFI hash、BOUNDS）不在符号表里，
明确列进 TODO，不猜、不假装完成。

用法
------------------------------------------------------------------
    python3 calibrate_target.py <本机符号表.txt> [--release <uname -r>]
                                [--old-target reference/src/target.h]
                                [--out target-17.3.6.11.h]
                                [--report CALIBRATION_REPORT.md]

符号表格式：每行 `<hex addr> <type> <name>`（System.map / kallsyms / derive_symbols.py 输出）。
生成方式见 README.md。
"""
import argparse
import datetime
import os
import re
import sys

# src/target.h 的 SYM_* -> kallsyms 符号名（已用 17.3.5.8 符号表逐项验证）
SYM_MAP = {
    "SYM_UHID_WORKER":     "uhid_device_add_worker",
    "SYM_INJECT_EVENT":    "input_inject_event",
    "SYM_SELINUX_STATE":   "selinux_state",
    "SYM_INIT_CRED":       "init_cred",
    "SYM_PER_CPU_OFFSET":  "__per_cpu_offset",
    "SYM_RUNQUEUES":       "runqueues",
    "SYM_INPUT_DEV_LIST":  "input_dev_list",
    "SYM_INIT_TASK":       "init_task",
    "SYM_ROOT_USER":       "root_user",
    "SYM_INIT_USER_NS":    "init_user_ns",
    "SYM_INIT_UCOUNTS":    "init_ucounts",
    "SYM_TP_SYS_EXIT":     "__tracepoint_sys_exit",
    "SYM_PANIC_ON_WARN":   "panic_on_warn",
    "SYM_SYSCTL_BOOTID":   "sysctl_bootid",
}

# 不能从符号表得到、必须反汇编 / BTF 确认的量（不自动填）
MANUAL = [
    ("TIMER_SITE_LOW21 / TIMER_SITE_STATIC",
     "do_timer_create 内 kmem_cache_alloc 的调用点（链接时地址）",
     "反汇编 do_timer_create，找 `bl kmem_cache_alloc` 的那条指令地址；"
     "在 17.3.5.8 上是 do_timer_create+0xa8。脚本先给出 +0xa8 候选。"),
    ("TIMER_ALLOC", "posix_timers_cache 对象大小（kmem 记录的 bytes_req/bytes_alloc）",
     "17.3.5.8 上是 0x108；从 `posix_timers_cache` 的 kmem_cache 结构或调用点立即数确认。"),
    ("IDEV_* / IH_* / UHID_* / TS_* / TP_FUNCS / TI_*",
     "input_dev / input_handle / uhid_device / task_struct / tracepoint 结构偏移",
     "用镜像内嵌 BTF（tools/dump_btf.py、tools/symtool.py）或反汇编核对；"
     "同 KMI 的 reference/PD2324-6.1.145-target.h 可作起点但不能照抄。"),
    ("CRED_* ", "struct cred 字段偏移",
     "BTF 或反汇编；6.1 同 KMI 通常稳定，仍要核对。"),
    ("KCFI_*", "KCFI 类型 hash",
     "从目标函数前 4 字节读取（CFI 检查立即数），或沿用同编译器代际的已知值并验证。"),
    ("CRED_SITE_LOW21 / TASK_SITE_* / TARGET_BOUNDS_*",
     "cred / task 分配调用点与地址边界",
     "由 trace.c 的分配路径与符号表边界推导，需实测。"),
    ("TARGET_PROFILE / TARGET_BUILD_TAG", "构建标签",
     "改成 pd2324j-17.3.6.11，仅用于日志与 profile 名。"),
]

DEFAULT_OLD = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "reference", "src", "target.h")


def load_symbols(path):
    syms, lines = {}, 0
    with open(path, "r", encoding="ascii", errors="replace") as f:
        for line in f:
            lines += 1
            p = line.split()
            if len(p) < 3:
                continue
            try:
                addr = int(p[0], 16)
            except ValueError:
                continue
            syms.setdefault(p[2], addr)
    return syms, lines


def main():
    ap = argparse.ArgumentParser(description="PD2324J 17.3.6.11 wacom 99491 现场标定")
    ap.add_argument("symbols", help="本机符号表（System.map / kallsyms 文本）")
    ap.add_argument("--release", default="6.1.172-android14-11-maybe-dirty")
    ap.add_argument("--old-target", default=DEFAULT_OLD)
    ap.add_argument("--out", default="target-17.3.6.11.h")
    ap.add_argument("--report", default="CALIBRATION_REPORT.md")
    a = ap.parse_args()

    syms, lines = load_symbols(a.symbols)
    if len(syms) < 10000:
        print("✘ 符号表看起来不完整（%d 个符号）；需要完整 kallsyms/System.map" % len(syms),
              file=sys.stderr)
        print("  用 tools/kallsyms_py.py 或 tools/derive_symbols.py 从本机 boot.img 生成。",
              file=sys.stderr)
        return 2

    print("符号表: %s | %d 行 | %d 个唯一符号" % (a.symbols, lines, len(syms)))
    missing = [k for k, v in SYM_MAP.items() if v not in syms]
    if missing:
        print("✘ 缺少 %d 个必要符号: %s" % (len(missing), ", ".join(missing)), file=sys.stderr)
        return 3

    base = syms.get("_text", 0)
    print("_text 基址: 0x%016x" % base)
    print("release  : %s（需与 uname -r 逐字一致）" % a.release)

    # 自动生成 target.h
    old = open(a.old_target, encoding="utf-8").read() if os.path.exists(a.old_target) else ""
    out = []
    out.append("/* 由 calibrate_target.py 从 %s 生成（%s）" %
               (os.path.basename(a.symbols), datetime.date.today().isoformat()))
    out.append(" * 目标: vivo X100S Pro / PD2324 / V2324HA / %s" % a.release)
    out.append(" * ⚠ 只自动填了 14 个 SYM_*；标 /* TODO */ 的量必须反汇编/BTF 确认后才能编译运行。")
    out.append(" * 未确认就跑内核写原语 = 写偏地址 → panic。")
    out.append(" */")
    out.append("#ifndef TARGET_PD2324J_17_3_6_11_H")
    out.append("#define TARGET_PD2324J_17_3_6_11_H")
    out.append("")
    out.append('#define TARGET_PROFILE "6.1.172"')
    out.append('#define TARGET_BUILD_TAG "pd2324j-17.3.6.11"')
    out.append("#define TIMER_BURST 512")
    out.append("")
    out.append("/* ★ 已从本机符号表精确取得 */")
    for k, name in SYM_MAP.items():
        out.append("#define %-24s 0x%016xULL  /* %s */" % (k, syms[name], name))
    out.append("")
    dt = syms.get("do_timer_create")
    cand = dt + 0xa8 if dt else 0
    out.append("/* ★ 候选（17.3.5.8 上 = do_timer_create + 0xa8 精确吻合）；")
    out.append(" *   新 build 请反汇编确认 bl kmem_cache_alloc 的实际偏移后再改。 */")
    if cand:
        out.append("#define TIMER_SITE_STATIC 0x%016xULL  /* TODO 反汇编确认 */" % cand)
        out.append("#define TIMER_SITE_LOW21  0x%xULL  /* TODO = TIMER_SITE_STATIC & 0x1fffff */"
                   % (cand & 0x1fffff))
    else:
        out.append("/* TODO: 符号表没有 do_timer_create，无法给候选 */")
    out.append("")
    out.append("/* ↓↓↓ 以下区块需按参考 target.h 逐项标定，脚本绝不猜 ↓↓↓ */")
    # 从旧 target.h 拷贝非 SYM_* 的常量作为「待确认」模板
    if old:
        keep = []
        for line in old.splitlines():
            m = re.match(r"#define\s+(\w+)\s+(.+?)\s*(?:/\*.*)?$", line)
            if not m:
                continue
            k, v = m.group(1), m.group(2)
            if k in SYM_MAP or k.startswith(("TARGET_", "TIMER_SITE", "TIMER_BURST")):
                continue
            keep.append("#define %-24s %s  /* TODO 标定 */" % (k, v))
        out.extend(keep)
    out.append("")
    out.append("#endif")
    text = "\n".join(out) + "\n"
    open(a.out, "w", encoding="utf-8").write(text)
    print("✓ 已写 %s" % a.out)

    # 报告
    r = []
    r.append("# PD2324J / 17.3.6.11 标定报告")
    r.append("")
    r.append("生成时间: %s | 符号表: `%s`（%d 行 / %d 个唯一符号）" %
             (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
              os.path.basename(a.symbols), lines, len(syms)))
    r.append("")
    r.append("## 已自动确定（14/14 符号命中）")
    r.append("")
    r.append("| target.h 常量 | 符号 | 本机链接时地址 | 17.3.5.8 旧值 |")
    r.append("|---|---|---|---|")
    oldvals = {}
    if old:
        for line in old.splitlines():
            m = re.match(r"#define\s+(SYM_\w+)\s+(0x[0-9a-fA-F]+)ULL", line)
            if m:
                oldvals[m.group(1)] = m.group(2).lower()
    for k, name in SYM_MAP.items():
        r.append("| `%s` | `%s` | `0x%016x` | `%s` |" %
                 (k, name, syms[name], oldvals.get(k, "-")))
    r.append("")
    if dt:
        r.append("**TIMER_SITE 候选**：`do_timer_create = 0x%016x`，+0xa8 → "
                 "`0x%016x`（low21 = `0x%x`）。" % (dt, dt + 0xa8, (dt + 0xa8) & 0x1fffff))
        r.append("17.3.5.8 上该式精确等于 `TIMER_SITE_STATIC = 0xffffffc0081a1758`，"
                 "但**新 build 必须反汇编确认**调用点偏移是否仍为 +0xa8。")
        r.append("")
    r.append("## 仍需人工/反汇编确认（不确认就不要编译运行）")
    r.append("")
    for k, what, how in MANUAL:
        r.append("- **`%s`** — %s：%s" % (k, what, how))
    r.append("")
    r.append("## 下一步")
    r.append("")
    r.append("1. 把 `%s` 填完 TODO 后放到 `reference/src/target.h` 位置，按 `reference/BUILD.md` "
             "用 NDK 重编译 `wacom-x100s-17.3.5.8` → `wacom-pd2324j-17.3.6.11`。" % a.out)
    r.append("2. 用新符号表替换 APK 的 `assets/99491/symbols-17.3.5.8.txt`，"
             "并同步 `Toolkit.ASSETS` 里该文件的 SHA-256。")
    r.append("3. `tools/make_ko.py` 用同一份符号表 + 当次 slide 生成 kernelsu.ko，"
             "不用改脚本（它本来就按传入的符号表工作）。")
    r.append("4. 重打包并签名 APK（见 README.md）。")
    r.append("")
    r.append("> ⚠ 这些都是编译期常量与内核镜像绑定的事实，"
             "换 Shizuku 授权、换 KSU 管理器、重启、重试都不会改变结果。")
    open(a.report, "w", encoding="utf-8").write("\n".join(r) + "\n")
    print("✓ 已写 %s" % a.report)
    print("⚠ 还有 %d 组量需要反汇编/BTF 确认，未确认前不要编译运行。" % len(MANUAL))
    return 0


if __name__ == "__main__":
    sys.exit(main())
