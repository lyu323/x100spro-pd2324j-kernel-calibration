#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
scan_deltas.py —— 自动推导 w4n 在新内核 build 上的全部补丁点位

问题背景
    w4n 是静态链接的 Rust 二进制，里面**没有任何内核绝对地址**。它只存了两类常量：

      1. 一个"基准符号"地址（link-time），用来把运行时读到的函数指针换算成 KASLR slide
              slide = worker.func - BASE
         BASE 在 17.3.10.1 上是 uhid_device_add_worker = 0xffffffc008c7a66c

      2. 若干"目标符号 - 基准符号"的**差值**（32 位），用来定位 .data 里的东西
              addr(selinux_state) = worker.func + DELTA

    换内核 build 后，如果 .text 段整体平移而 .data 没动，这两类常量会以**相反方向**失真：

        BASE 变了   -> slide 多出 Δ（被 2 MiB 对齐检查拦下，安全失败）
        DELTA 没变  -> .data 目标地址偏 Δ（写错地方，会 panic）

    所以每一个都要单独修正，且修正量不同。手工找一个一个反汇编太慢，本脚本自动做完。

用法
    # 1) 从旧版 APK 里取出 w4n 和它自带的 symbols.txt，以及新版符号表
    python scan_deltas.py w4n.original --old-symbols symbols_apk.txt \
                                      --new-symbols symbols-fixed.txt

    # 2) 只想知道点位，不生成补丁
    python scan_deltas.py w4n.original -o symbols_apk.txt -n symbols-fixed.txt --dry-run

输出
    · 每个需修改站点的 (vaddr, 旧 imm16, 新 imm16, 说明)
    · 可直接作为 patch_w4n.py 的 --sites 输入（JSON）

原理
    64 位常量里，减法是"加补码"，所以 BASE 以 -BASE 的形式存放：
        movz x8, #0x5994 / movk x8, #0xf738, lsl 16 / movk x8, #0x3f, lsl 32
        => 0x3ff7385994 == (-0xffffffc008c7a66c) & (2**64-1)
    这就是为什么按绝对地址搜索永远搜不到。
"""

import argparse
import json
import struct
import sys


# ---------------------------------------------------------------- ELF 解析

def read_sections(buf):
    if buf[:4] != b"\x7fELF":
        raise SystemExit("不是 ELF 文件")
    if buf[4] != 2:
        raise SystemExit("只支持 ELF64")
    e_shoff = struct.unpack_from("<Q", buf, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 0x3A)
    shs = [struct.unpack_from("<IIQQQQIIQQ", buf, e_shoff + i * e_shentsize)
           for i in range(e_shnum)]
    base = shs[e_shstrndx][4]

    def name(sh):
        o = base + sh[0]
        return buf[o:buf.index(b"\0", o)].decode("latin-1")

    return {name(sh): {"off": sh[4], "addr": sh[3], "size": sh[5]} for sh in shs}


def read_symbols(buf, secs):
    """读 .symtab / .strtab，返回 [(value, size, name)]。"""
    if ".symtab" not in secs or ".strtab" not in secs:
        raise SystemExit("没有 .symtab（二进制被 strip 了？）")
    sym, st = secs[".symtab"], secs[".strtab"]
    n = sym["size"] // 24
    out = []
    for i in range(n):
        o = sym["off"] + i * 24
        sn, info, other, shndx, val, sz = struct.unpack_from("<IBBHQQ", buf, o)
        if not sn or not sz:
            continue
        e = buf.index(b"\0", st["off"] + sn)
        out.append((val, sz, buf[st["off"] + sn:e].decode("latin-1")))
    return out


# ------------------------------------------------------- AArch64 指令解码

def is_movz(w):
    return (w & 0x7F800000) == 0x52800000


def is_movk(w):
    return (w & 0x7F800000) == 0x72800000


def imm16(w):
    return (w >> 5) & 0xFFFF


def hw(w):
    return (w >> 21) & 3


def rd(w):
    return w & 0x1F


def sf(w):
    return (w >> 31) & 1


def collect_constants(code, base_vaddr):
    """把 .text 里 MOVZ(+MOVK...) 组装出来的常量全部还原。

    返回 {value: [起始指令的 vaddr, ...]}，value 已按 32/64 位截断。
    """
    n = len(code) // 4
    W = [struct.unpack_from("<I", code, i * 4)[0] for i in range(n)]
    found = {}

    for i in range(n):
        w = W[i]
        # hw=0 才是序列起点（后面的 movk 用 hw=1..3 填高位）
        if not is_movz(w) or hw(w) != 0:
            continue
        r, s, v = rd(w), sf(w), imm16(w)
        cnt = 1
        for j in range(i + 1, min(i + 8, n)):
            wj = W[j]
            if is_movk(wj) and rd(wj) == r and sf(wj) == s and hw(wj) in (1, 2, 3):
                v |= imm16(wj) << (16 * hw(wj))
                cnt += 1
        if cnt < 2:
            continue          # 单个 movz 是普通小整数，不是地址常量
        if not s:
            v &= 0xFFFFFFFF
        found.setdefault(v, []).append(base_vaddr + i * 4)

    return found


# --------------------------------------------------------------- 符号表

def load_symbols(path):
    """读 `address type name` 三列格式，返回 {addr: name}。"""
    table = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            p = line.split()
            if len(p) >= 3:
                try:
                    table[int(p[0], 16)] = p[2]
                except ValueError:
                    continue
    if not table:
        raise SystemExit("%s 里没有解析出符号" % path)
    return table


# ------------------------------------------------------------------ 主逻辑

MASK = (1 << 64) - 1
KERNEL_LO = 0xFFFFFFC000000000
KERNEL_HI = 0xFFFFFFC020000000


def main():
    ap = argparse.ArgumentParser(
        description="自动推导 w4n 在新内核 build 上的补丁点位",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__)
    ap.add_argument("binary", help="待分析的 w4n（未打补丁的原版）")
    ap.add_argument("-o", "--old-symbols", required=True,
                    help="w4n 编译时使用的符号表（从旧 APK 的 assets/99491/symbols.txt 取）")
    ap.add_argument("-n", "--new-symbols", required=True,
                    help="目标内核的真实符号表（由 derive_symbols.py 从 boot.img 生成）")
    ap.add_argument("--dry-run", action="store_true", help="只报告，不生成补丁点位")
    ap.add_argument("--json", help="把点位写成 JSON，供 patch_w4n.py 使用")
    args = ap.parse_args()

    buf = open(args.binary, "rb").read()
    secs = read_sections(buf)
    if ".text" not in secs:
        raise SystemExit("没有 .text")
    text = secs[".text"]
    code = buf[text["off"]:text["off"] + text["size"]]

    old_tab = load_symbols(args.old_symbols)
    new_tab = load_symbols(args.new_symbols)

    print("二进制      : %s（%d 字节）" % (args.binary, len(buf)))
    print("旧符号表    : %s（%d 条）" % (args.old_symbols, len(old_tab)))
    print("新符号表    : %s（%d 条）" % (args.new_symbols, len(new_tab)))

    consts = collect_constants(code, text["addr"])
    print("常量        : .text 里组装出 %d 个多指令常量" % len(consts))

    # ---- 1. 找 slide 基准：64 位常量，取负落在内核地址区间 ----
    bases = {}
    for v, sites in consts.items():
        if v <= 0xFFFFFFFF:
            continue                      # 只可能是 32 位，跳过
        neg = (-v) & MASK
        if KERNEL_LO <= neg <= KERNEL_HI:
            bases[neg] = sites

    if not bases:
        raise SystemExit("没找到 slide 基准常量 —— 这个二进制可能不是同一种实现")
    if len(bases) > 1:
        print("\n[!] 找到多个候选基准，取站点最多的那个：")
        for a, s in bases.items():
            print("      %#x  %d 处" % (a, len(s)))
        base = max(bases, key=lambda a: len(bases[a]))
    else:
        base = next(iter(bases))

    base_sites = bases[base]
    base_name = old_tab.get(base, "(旧符号表里没有)")
    print("\n=== slide 基准 ===")
    print("  BASE = %#x   %s   %d 处" % (base, base_name, len(base_sites)))

    # 注意：这里必须按**符号名**在新表里查，不能拿旧地址去查（地址本来就不同）
    hits = [a for a, n in new_tab.items() if n == base_name]
    if not hits:
        raise SystemExit("基准符号名 %s 在新符号表里不存在 —— 是不是符号集变了？" % base_name)
    new_base = hits[0]
    slide_delta = new_base - base
    print("  → 新 BASE = %#x（%+#x）" % (new_base, slide_delta))

    # ---- 2. 找 delta：32 位常量，BASE + delta 命中旧符号表 ----
    deltas = {}
    for v, sites in consts.items():
        if v > 0xFFFFFFFF:
            continue
        target = (base + v) & MASK
        name = old_tab.get(target)
        if name:
            deltas.setdefault((v, target, name), []).extend(sites)

    print("\n=== 符号 delta ===")
    if not deltas:
        print("  没有以「目标 - 基准」形式编码的常量")
    rows = []
    for (v, target, name), sites in sorted(deltas.items(), key=lambda kv: kv[0][1]):
        same = [a for a, n in new_tab.items() if n == name]
        if not same:
            print("  %-28s delta=%#011x  新符号表里没有，跳过" % (name, v))
            continue
        new_target = same[0]
        new_v = (new_target - new_base) & MASK
        if new_v > 0xFFFFFFFF:
            print("  %-28s 新 delta 超出 32 位，跳过" % name)
            continue
        change = new_v - v
        rows.append({
            "symbol": name,
            "old_delta": v,
            "new_delta": new_v,
            "change": change,
            "sites": sorted(set(sites)),
        })
        print("  %-28s delta %#011x -> %#011x  (%+#x)  %d 处"
              % (name, v, new_v, change, len(set(sites))))

    # ---- 3. 汇总为补丁点位 ----
    # patch_w4n.py 需要 (vaddr, 旧 imm16, 新 imm16)
    # imm16 是第一条 movz 的低 16 位；新值 = 旧值 + (change & 0xFFFF) 的低 16 位
    sites_out = []
    # 注意符号方向：常量里存的是 -BASE，BASE 增大 Δ 意味着常量要减去 Δ
    for vaddr in sorted(set(base_sites)):
        w = struct.unpack_from("<I", buf, text["off"] + (vaddr - text["addr"]))[0]
        old_i = imm16(w)
        new_i = (old_i - (slide_delta & 0xFFFF)) & 0xFFFF
        sites_out.append({"vaddr": vaddr, "old_imm": old_i, "new_imm": new_i,
                          "note": "slide base"})

    for r in rows:
        ch = r["change"] & 0xFFFF
        for vaddr in r["sites"]:
            w = struct.unpack_from("<I", buf, text["off"] + (vaddr - text["addr"]))[0]
            old_i = imm16(w)
            new_i = (old_i + ch) & 0xFFFF
            sites_out.append({"vaddr": vaddr, "old_imm": old_i, "new_imm": new_i,
                              "note": "%s delta" % r["symbol"]})

    print("\n=== 补丁点位（共 %d 处）===" % len(sites_out))
    for s in sites_out:
        print("  %#010x  imm %#06x -> %#06x   %s"
              % (s["vaddr"], s["old_imm"], s["new_imm"], s["note"]))

    if args.dry_run:
        print("\n--dry-run：未写文件")
        return

    out = args.json or (args.binary + ".sites.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump({
            "binary": args.binary,
            "base_symbol": base_name,
            "old_base": base,
            "new_base": new_base,
            "slide_delta": slide_delta,
            "sites": sites_out,
        }, f, indent=2)
    print("\n点位已写入 %s" % out)
    print("下一步： python patch_w4n.py %s <输出> --sites %s" % (args.binary, out))


if __name__ == "__main__":
    main()
