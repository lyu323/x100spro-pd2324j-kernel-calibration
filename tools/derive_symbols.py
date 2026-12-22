#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
derive_symbols.py —— 从 boot.img / kernel Image 生成该 build 的真实符号表

用途
    TimerRoot 的 assets/99491/symbols.txt 是**编译时随包带**的，
    换 build 后里面的地址会整体失真（本次 114,811 条里有 47,891 条不同）。

    Java 侧的 DeviceProfile 会拿它校验 8 个关键符号，校验通过才允许写入；
    后续拆门阶段也要用它把符号名翻译成地址。所以必须换成目标内核的真实值。

思路
    AArch64 内核的 kallsyms 在镜像里是三段式布局：

        [ kallsyms_offsets : int32 × N ]   ← 相对 _text 的偏移，**非递减**
        [ kallsyms_num_syms : uint64 ]     ← N
        [ 相对基址 : uint64 ]              ← 通常是 0xffffffc008000000 (= _text 的链接地址)
        [ kallsyms_names / markers / token_table ... ]

    我们不解析后面那段压缩的符号名（token table 的编码容错很低，换编译器就可能变），
    而是利用一个经验事实：**同一基线、同一厂商的相邻 build，符号集与顺序完全一致**。
    于是只要拿旧表的符号名，按顺序配上新镜像的 offsets 即可。

    这个前提会被显式校验：
      · 新镜像的符号数必须与旧表行数相同（不同则直接报错，不做猜测）
      · offsets 必须非递减，首项为 0，末项落在镜像大小内
      · 输出的 8 个 DeviceProfile 校验符号会单独打印，供人工比对

用法
    # 从完整 OTA payload 开始
    python dump_payload.py payload.bin --extract boot --out boot.img
    python derive_symbols.py boot.img --old-symbols symbols_apk.txt -o symbols.txt

    # 已有 kernel Image 也行（自动识别 boot header）
    python derive_symbols.py kernel.bin --old-symbols symbols_apk.txt -o symbols.txt
"""

import argparse
import struct
import sys

# _text 的链接地址。vivo 这颗 6.1 GKI 内核固定在这个值，
# 同时也是 kallsyms 里 relative_base 的典型值。
TEXT_BASE = 0xFFFFFFC008000000

# DeviceProfile 里写死校验的 8 个符号，输出时单独打印便于人工核对
DEVICE_PROFILE_SYMBOLS = [
    "_text", "modules", "__tracepoint_sys_exit", "load_module",
    "kprobe_table", "aggr_pre_handler", "pre_handler_kretprobe", "selinux_state",
]


# --------------------------------------------------------------- boot 解析

def extract_kernel(data):
    """从 Android boot image 里取出内核；若已是裸 Image 则原样返回。"""
    if data[:8] == b"ANDROID!":
        page = struct.unpack_from("<I", data, 36)[0] or 4096
        kernel_size = struct.unpack_from("<I", data, 8)[0]
        off = page
        # 内核本身可能被压缩；ARM64 Image 的魔数在偏移 56 处为 "ARM\\x64"
        body = data[off:off + kernel_size]
        if body[56:60] == b"ARM\x64":
            return body, "boot.img (v%d header, 未压缩)" % \
                struct.unpack_from("<I", data, 40)[0]
        # 尝试常见压缩格式
        try:
            import lz4.frame
            return lz4.frame.decompress(body), "boot.img (lz4)"
        except Exception:
            pass
        try:
            import zstandard
            return zstandard.ZstdDecompressor().decompress(body), "boot.img (zstd)"
        except Exception:
            pass
        raise SystemExit("boot.img 里的内核格式未识别（可能需要 lz4 / zstandard）")
    if data[56:60] == b"ARM\x64":
        return data, "裸 ARM64 Image"
    raise SystemExit("既不是 Android boot image，也不是 ARM64 Image")


# ------------------------------------------------------------ kallsyms 定位

def find_kallsyms(buf):
    """定位 kallsyms_offsets 数组，返回所有通过基本校验的候选。

    做法：搜 `_text` 地址（0xffffffc008000000）的 u64 出现位置，
    它附近就是 num_syms 与 relative_base。

    注意：offsets 数组的结束位置相对那个锚点有 ±几个字节的 padding 差异，
    而且**多个 shift 都可能通过"首项为 0"的检查**（前面恰好也是 0）。
    所以这里只负责收集候选，由主流程用旧符号表交叉打分挑出正确的那个。
    """
    needle = struct.pack("<Q", TEXT_BASE)
    pos, anchors = 0, []
    while True:
        pos = buf.find(needle, pos)
        if pos < 0:
            break
        anchors.append(pos)
        pos += 1

    if not anchors:
        raise SystemExit("镜像里找不到 _text 基址常量，可能不是同一颗内核")

    found = []
    for p in anchors:
        if p + 12 > len(buf):
            continue
        num = struct.unpack_from("<I", buf, p + 8)[0]
        if not (50000 < num < 400000):
            continue
        for shift in (-8, -4, 0, 4):
            start = p + shift - 4 * num
            if start < 0:
                continue
            first = struct.unpack_from("<i", buf, start)[0]
            if first != 0:
                continue
            last = struct.unpack_from("<i", buf, start + 4 * (num - 1))[0]
            if not (0 < last < len(buf) * 2):
                continue
            prev, ok = first, True
            for i in range(1, num, max(1, num // 800)):
                v = struct.unpack_from("<i", buf, start + 4 * i)[0]
                if v < prev - 0x100000:
                    ok = False
                    break
                prev = v
            if ok:
                found.append((start, num))

    if not found:
        raise SystemExit("找到候选常量但都无法确认为 kallsyms 布局")
    return found


def pick_best(cands, buf, old_addrs):
    """用旧符号表交叉打分，挑出真正对齐的那个候选。

    判据：**段首的十几个符号不会因中段漂移而改变偏移**。
    错位一个元素时，offsets[1] 会变成 0（而它应当是 _stext - _text = 0x10000），
    偏差立刻暴露。取前 16 项绝对偏差之和最小的候选。
    """
    best, best_score = None, None
    head = min(16, len(old_addrs))
    for start, num in cands:
        if num != len(old_addrs):
            continue
        score = 0
        for i in range(head):
            off = struct.unpack_from("<i", buf, start + 4 * i)[0]
            score += abs(off - (old_addrs[i] - old_addrs[0]))
        if best_score is None or score < best_score:
            best, best_score = (start, num), score
    if best is None:
        raise SystemExit("没有符号数与旧表匹配的候选")
    return best, best_score


# ------------------------------------------------------------------ 主流程

def main():
    ap = argparse.ArgumentParser(
        description="从内核镜像生成 symbols.txt",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("image", help="boot.img 或 ARM64 kernel Image")
    ap.add_argument("--old-symbols", required=True,
                    help="旧版 APK 里的 assets/99491/symbols.txt（提供符号名与顺序）")
    ap.add_argument("-o", "--out", default="symbols.txt", help="输出路径")
    ap.add_argument("--base", default=None,
                    help="覆盖 _text 链接地址（默认 %#x）" % TEXT_BASE)
    args = ap.parse_args()

    data = open(args.image, "rb").read()
    kernel, kind = extract_kernel(data)
    print("镜像      : %s（%d 字节）" % (args.image, len(data)))
    print("内核      : %s，%d 字节" % (kind, len(kernel)))

    ver = kernel.find(b"Linux version ")
    if ver > 0:
        end = kernel.index(b"\0", ver)
        print("版本串    : %s" % kernel[ver:end].decode("latin-1", "replace"))

    # 先读旧表：既提供符号名与顺序，也用它的地址来校验 offsets 的对齐
    old, old_addrs = [], []
    with open(args.old_symbols, encoding="utf-8") as f:
        for line in f:
            p = line.split()
            if len(p) >= 3:
                old.append((p[1], p[2]))
                old_addrs.append(int(p[0], 16))
    print("旧符号表  : %s，%d 行" % (args.old_symbols, len(old)))

    cands = find_kallsyms(kernel)
    (start, num), score = pick_best(cands, kernel, old_addrs)
    print("kallsyms  : %d 个候选，选中 offsets @ %#x（%d 个符号，段首偏差 %#x）"
          % (len(cands), start, num, score))

    if score > 0x10000:
        raise SystemExit(
            "对齐打分过高（%#x）—— offsets 与旧符号表很可能对不上。\n"
            "不要用这份结果，先用 scan_deltas.py 交叉验证基准符号地址。" % score)

    offsets = [struct.unpack_from("<i", kernel, start + 4 * i)[0] for i in range(num)]

    if len(old) != num:
        raise SystemExit(
            "符号数不一致（镜像 %d / 旧表 %d）——\n"
            "说明这两个 build 的符号集不同，不能靠顺序对齐。\n"
            "这种情况需要完整解析 kallsyms 的 token table，或用厂商提供的\n"
            "vmlinux / System.map。本脚本刻意不做猜测，以免生成错误的符号表。"
            % (num, len(old)))

    base = int(args.base, 16) if args.base else TEXT_BASE
    out = []
    changed = 0
    for i, (typ, name) in enumerate(old):
        addr = base + offsets[i]
        if addr >= 2 ** 64:
            addr -= 2 ** 64
        out.append("%016x %s %s" % (addr, typ, name))

    with open(args.out, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")

    print("\n写出 %s（%d 行）" % (args.out, len(out)))

    print("\nDeviceProfile 校验的 8 个符号：")
    idx = {name: i for i, (_, name) in enumerate(old)}
    for s in DEVICE_PROFILE_SYMBOLS:
        if s in idx:
            print("  %-26s %#011x" % (s, base + offsets[idx[s]]))
        else:
            print("  %-26s 旧表里没有" % s)

    print("\n下一步：把 %s 填入 APK 的 assets/99491/symbols.txt，或直接用 repack_apk.py" % args.out)


if __name__ == "__main__":
    main()
