#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
patch_w4n.py —— 把 w4n 的内核常量适配到新的内核 build

本脚本只做一件事：按给定的点位表，修改 AArch64 的 MOVZ 立即数。
每条指令只改一个 16 位立即数，机器码同步按 `imm16 << 5` 调整。

点位从哪来
    · 已知 build：用本文件内置的 PRESETS（17.3.10.1 -> 17.3.10.5）
    · 未知 build：先用 scan_deltas.py 自动推导，再用 --sites 传入

用法
    # 内置预设（iQOO 12，17.3.10.1 -> 17.3.10.5）
    python patch_w4n.py w4n.original w4n.patched

    # 任意 build：先扫点位
    python scan_deltas.py w4n.original -o old_symbols.txt -n new_symbols.txt --json sites.json
    python patch_w4n.py w4n.original w4n.patched --sites sites.json

为什么常量长得这么怪
    w4n 里没有内核绝对地址，只有：

      slide = worker.func - BASE                      BASE 是 link-time 的 uhid_device_add_worker
      addr(x) = worker.func + DELTA(x)                DELTA(x) = x - BASE 的 32 位差值

    编译器把 `- BASE` 变成"加补码"，于是 BASE 以 `(-BASE) & 2**64-1` 的形式
    拆在三条指令里（movz + movk + movk），按绝对地址搜索永远搜不到。

    换 build 后若 .text 平移 +0x80 而 .data 不动：
      · (-BASE)     要 -0x80   -> 否则 slide 多 0x80，被 2 MiB 对齐检查拦下（安全失败）
      · DELTA(x)    要 -0x80   -> 否则目标地址偏 0x80，写到别处（会 panic）

安全设计
    每个站点在写入前都校验三件事：是指令是 MOVZ、hw 字段为 0、当前立即数等于预期旧值。
    任何一项不符即整体中止，绝不写出半成品 —— 避免"改错位置"这种最坏情况。
"""

import argparse
import json
import struct
import sys


# vaddr, 旧 imm16, 新 imm16, 说明
# 来源：scan_deltas.py 自动推导，与手工反汇编结果逐项核对一致
PRESETS = {
    "iqoo12-17.3.10.1-to-17.3.10.5": [
        # --- slide 基准：-0xffffffc008c7a66c -> -0xffffffc008c7a6ec ---
        (0x244654, 0x5994, 0x5914, "slide base"),
        (0x245CD0, 0x5994, 0x5914, "slide base"),
        (0x245E7C, 0x5994, 0x5914, "slide base"),
        (0x2474C4, 0x5994, 0x5914, "slide base"),
        (0x24776C, 0x5994, 0x5914, "slide base"),
        (0x247824, 0x5994, 0x5914, "slide base"),
        (0x248C24, 0x5994, 0x5914, "slide base"),
        # --- .data 符号 delta：BASE 后移 0x80，delta 相应减 0x80 ---
        (0x2453B0, 0x6CA4, 0x6C24, "selinux_state delta"),
        (0x245464, 0x6CA4, 0x6C24, "selinux_state delta"),
        (0x244690, 0x829C, 0x821C, "sysctl_bootid delta"),
        (0x2473B8, 0x829C, 0x821C, "sysctl_bootid delta"),
        (0x247650, 0x829C, 0x821C, "sysctl_bootid delta"),
        (0x245590, 0x2E4C, 0x2DCC, "kptr_restrict delta"),
    ],
}


def section_map(buf):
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


def patch(src, dst, sites):
    buf = bytearray(open(src, "rb").read())
    text = section_map(buf)[".text"]

    # 先全量校验，全部通过才写入 —— 避免留下半改的文件
    plans = []
    for vaddr, old_i, new_i, note in sites:
        fo = text["off"] + (vaddr - text["addr"])
        if fo + 4 > len(buf):
            raise SystemExit("@%#x 超出文件范围" % vaddr)
        word = struct.unpack_from("<I", buf, fo)[0]
        if (word & 0x7F800000) != 0x52800000:
            raise SystemExit("@%#x 不是 MOVZ（%08x）—— 点位表与二进制不匹配" % (vaddr, word))
        if ((word >> 21) & 3) != 0:
            raise SystemExit("@%#x 的 hw 字段不是 0（%08x）" % (vaddr, word))
        if ((word >> 5) & 0xFFFF) != old_i:
            raise SystemExit("@%#x 立即数为 %#x，预期 %#x —— 千万不要强改"
                             % (vaddr, (word >> 5) & 0xFFFF, old_i))
        plans.append((vaddr, fo, word, old_i, new_i, note))

    for vaddr, fo, word, old_i, new_i, note in plans:
        new = word - ((old_i - new_i) << 5)
        struct.pack_into("<I", buf, fo, new)
        print("  %#010x  %-22s %08x -> %08x  imm %#06x -> %#06x"
              % (vaddr, note, word, new, old_i, new_i))

    open(dst, "wb").write(bytes(buf))
    print("\n写出 %s" % dst)
    print("  %d 字节（与原文件相同：%s）" % (len(buf), len(buf) == len(open(src, 'rb').read())))
    print("  共修 %d 处" % len(plans))


def main():
    ap = argparse.ArgumentParser(
        description="按点位表修补 w4n 的内核常量",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("src", help="原始 w4n（从官方 APK 的 assets/99491/w4n 取）")
    ap.add_argument("dst", help="输出路径")
    ap.add_argument("--preset", default="iqoo12-17.3.10.1-to-17.3.10.5",
                    choices=sorted(PRESETS), help="内置点位表（默认：iQOO 12 10.1->10.5）")
    ap.add_argument("--sites", help="scan_deltas.py 生成的 JSON（指定后忽略 --preset）")
    ap.add_argument("--list-presets", action="store_true", help="列出内置点位表")
    args = ap.parse_args()

    if args.list_presets:
        for k, v in PRESETS.items():
            print("%-40s %d 处" % (k, len(v)))
        return

    if args.sites:
        j = json.load(open(args.sites, encoding="utf-8"))
        sites = [(s["vaddr"], s["old_imm"], s["new_imm"], s.get("note", ""))
                 for s in j["sites"]]
        print("点位来源: %s（基准 %s，slide 偏移 %+#x）"
              % (args.sites, j.get("base_symbol", "?"), j.get("slide_delta", 0)))
    else:
        sites = PRESETS[args.preset]
        print("点位来源: 内置预设 %s" % args.preset)

    print("站点数: %d\n" % len(sites))
    patch(args.src, args.dst, sites)


if __name__ == "__main__":
    main()
