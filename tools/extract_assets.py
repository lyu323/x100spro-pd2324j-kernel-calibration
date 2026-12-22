#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
extract_assets.py —— 从 TimerRoot APK 里取出需要修改的三个资产

为什么不用 unzip
    这个 APK 是 Windows 上打的包，zip 条目名里用了**反斜杠**：
        assets/99491\\w4n
    而 `unzip -p pkg.apk assets/99491/w4n` 在 Windows 上会做路径转换，
    匹配不上，报 `filename not matched`。
    Python 的 zipfile 不受影响，而且读者本来就需要 Python，所以这里统一用它。

取出什么
    w4n.original     待打补丁的二进制
    symbols_old.txt  它编译时使用的符号表（提供符号名与顺序）
    go2.sh           驱动脚本（用于 diff / 参考）

用法
    python extract_assets.py TimerRoot-1.74.apk -o work/
    python extract_assets.py TimerRoot-1.74.apk -o work/ --prefix 99491
"""

import argparse
import hashlib
import os
import sys
import zipfile

# 输出名 -> APK 内路径（用正斜杠；zipfile 会按内部名精确匹配，不受反斜杠影响）
WANTED = {
    "w4n.original": "assets/99491/w4n",
    "symbols_old.txt": "assets/99491/symbols.txt",
    "go2.sh": "assets/99491/go2.sh",
}


def resolve(zf, path):
    """在 namelist 里找 path，容忍条目名用反斜杠的情况。"""
    names = zf.namelist()
    if path in names:
        return path
    alt = path.replace("/", "\\")
    if alt in names:
        return alt
    # 最后再试一次：忽略分隔符差异做比较
    norm = {n.replace("\\", "/"): n for n in names}
    if path in norm:
        return norm[path]
    return None


def main():
    ap = argparse.ArgumentParser(
        description="从 TimerRoot APK 提取需要修改的资产",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("apk", help="官方 TimerRoot APK")
    ap.add_argument("-o", "--out", default="work", help="输出目录（默认 work/）")
    args = ap.parse_args()

    if not os.path.isfile(args.apk):
        raise SystemExit("找不到 %s" % args.apk)

    os.makedirs(args.out, exist_ok=True)
    zf = zipfile.ZipFile(args.apk)

    print("APK   : %s（%d 个条目）" % (args.apk, len(zf.namelist())))
    print("输出  : %s\n" % os.path.abspath(args.out))

    missing = []
    for out_name, inner in WANTED.items():
        real = resolve(zf, inner)
        if real is None:
            missing.append(inner)
            continue
        data = zf.read(real)
        dst = os.path.join(args.out, out_name)
        with open(dst, "wb") as f:
            f.write(data)
        md5 = hashlib.md5(data).hexdigest()
        note = ""
        if real != inner:
            note = "   （条目名是 %r）" % real
        print("  %-18s %9d 字节  md5=%s%s" % (out_name, len(data), md5, note))

    if missing:
        print("\n缺少以下条目：")
        for m in missing:
            print("  " + m)
        print("\n确认这是不是 TimerRoot 1.7x —— 早期版本可能没有 99491 目录。")
        return 1

    print("\n下一步：")
    print("  python derive_symbols.py boot.img --old-symbols %s -o symbols_new.txt"
          % os.path.join(args.out, "symbols_old.txt"))
    print("  python scan_deltas.py %s -o %s -n symbols_new.txt --json sites.json"
          % (os.path.join(args.out, "w4n.original"),
             os.path.join(args.out, "symbols_old.txt")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
