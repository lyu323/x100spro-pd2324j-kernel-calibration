#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
repack_apk.py —— 替换 TimerRoot 的三处资产并重新签名

只动 assets，不改 dex、不改资源、不改包名版本号。

替换内容
    assets/99491/w4n          补丁后的二进制（由 patch_w4n.py 生成）
    assets/99491/symbols.txt  目标内核的真实符号表（由 derive_symbols.py 生成）
    assets/99491/go2.sh       补一行 chmod（App 解压时 ksud-331 缺可执行位）

为什么需要重新签名
    改过 zip 内容后原签名失效。自签名与官方不同，所以**装机前必须先卸载旧版**。
    反过来，只要以后都用同一个 keystore，就能覆盖安装。

依赖
    java / keytool   —— JDK 或 JRE 8+
    apksigner、zipalign —— Android build-tools 里的两个可执行文件
      macOS/Linux: $ANDROID_HOME/build-tools/<ver>/
      Windows    : %LOCALAPPDATA%\\Android\\Sdk\\build-tools\\<ver>\\
    本脚本会自动在常见位置搜索，也可用 --java/--apksigner/--zipalign 指定。

用法
    python repack_apk.py \\
        --apk TimerRoot-1.74.apk \\
        --w4n w4n.patched \\
        --symbols symbols.txt \\
        --out TimerRoot-patched.apk
"""

import argparse
import glob
import os
import shutil
import subprocess
import sys
import zipfile

KS_PASS = "trpatch"
KS_ALIAS = "trpatch"

# 要从头包里丢掉的旧 v1 签名文件（否则与新签名冲突）
DROP = ("META-INF/MANIFEST.MF",)


def find_tool(name, extra_dirs=()):
    """在 PATH、ANDROID_HOME/build-tools、常见安装位置里找一个可执行文件。"""
    exe = name + (".exe" if os.name == "nt" else "")
    hit = shutil.which(name)
    if hit:
        return hit

    roots = list(extra_dirs)
    for env in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        if os.environ.get(env):
            roots.append(os.environ[env])
    if os.name == "nt":
        roots.append(os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk"))
    else:
        roots += [os.path.expanduser("~/Android/Sdk"),
                  os.path.expanduser("~/Library/Android/sdk")]

    for r in roots:
        if not r or not os.path.isdir(r):
            continue
        # build-tools 下有多个版本目录，取版本号最大的
        cands = sorted(glob.glob(os.path.join(r, "build-tools", "*", exe)), reverse=True)
        if cands:
            return cands[0]
    return None


def patch_go2(text):
    """在 B= 之后补一行 chmod，修 ksud-331 缺可执行位的问题。"""
    marker = "B=/data/local/tmp/tr99491\n"
    if marker not in text:
        raise SystemExit("go2.sh 里找不到 `B=/data/local/tmp/tr99491` 行，上游格式可能变了")
    if 'chmod 755 "$B/ksud-331"' in text:
        return text, False
    inject = (marker
              + "# 补丁：App 解压资产时 ksud-331 落成 0644（上游脚本无 chmod），此处补上\n"
              + 'chmod 755 "$B/ksud-331" 2>/dev/null\n')
    return text.replace(marker, inject, 1), True


def repack(src, dst, w4n_path, syms_path):
    zin = zipfile.ZipFile(src)
    names = set(zin.namelist())
    for need in ("assets/99491/w4n", "assets/99491/symbols.txt", "assets/99491/go2.sh"):
        if need not in names:
            raise SystemExit("源 APK 里没有 %s —— 确认是不是 TimerRoot 1.7x" % need)

    w4n = open(w4n_path, "rb").read()
    syms = open(syms_path, "rb").read()

    changed = []
    with zipfile.ZipFile(dst, "w") as zout:
        for i in zin.infolist():
            n = i.filename

            # 丢掉旧签名（保留 META-INF 下其它无关文件，如 kotlin 元数据）
            if n in DROP or (n.startswith("META-INF/") and
                             n.upper().endswith((".SF", ".RSA", ".DSA", ".EC"))):
                changed.append((n, "drop（旧签名）"))
                continue

            if n == "assets/99491/w4n":
                data, what = w4n, "替换（补丁版，%d 字节）" % len(w4n)
            elif n == "assets/99491/symbols.txt":
                data, what = syms, "替换（本机符号表，%d 字节）" % len(syms)
            elif n == "assets/99491/go2.sh":
                txt, did = patch_go2(zin.read(n).decode("utf-8"))
                data = txt.encode("utf-8")
                what = "补 chmod" if did else "已含 chmod，未改"
            else:
                data = zin.read(n)
                what = None

            if what:
                changed.append((n, what))

            zi = zipfile.ZipInfo(n, i.date_time)
            zi.compress_type = i.compress_type
            zi.external_attr = i.external_attr
            zi.internal_attr = i.internal_attr
            zi.create_system = i.create_system
            zi.comment = i.comment
            zout.writestr(zi, data)

    print("资产变更：")
    for n, what in changed:
        print("  %-42s %s" % (n, what))
    print("\n未签名：%s（%d 字节）" % (dst, os.path.getsize(dst)))


def run(cmd):
    print("  $ " + " ".join(os.path.basename(c) if i == 0 else c
                           for i, c in enumerate(cmd)))
    p = subprocess.run(cmd, capture_output=True)
    out = (p.stdout + p.stderr).decode("utf-8", "replace").strip()
    for line in out.splitlines()[-10:]:
        print("    " + line)
    if p.returncode != 0:
        raise SystemExit("命令失败（rc=%d）" % p.returncode)
    return out


def main():
    ap = argparse.ArgumentParser(
        description="替换 TimerRoot 资产并重新签名",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--apk", required=True, help="官方原版 APK（TimerRoot-1.7x.apk）")
    ap.add_argument("--w4n", required=True, help="补丁后的 w4n（patch_w4n.py 的输出）")
    ap.add_argument("--symbols", required=True, help="目标内核的 symbols.txt")
    ap.add_argument("--out", default="TimerRoot-patched.apk", help="输出 APK")
    ap.add_argument("--keystore", default="build/trpatch.jks", help="签名密钥（不存在则自动生成）")
    ap.add_argument("--java", help="java 可执行文件")
    ap.add_argument("--keytool", help="keytool 可执行文件")
    ap.add_argument("--apksigner", help="apksigner.jar")
    ap.add_argument("--zipalign", help="zipalign 可执行文件")
    args = ap.parse_args()

    java = args.java or find_tool("java")
    keytool = args.keytool or find_tool("keytool")
    apksigner = args.apksigner or find_tool("apksigner")
    zipalign = args.zipalign or find_tool("zipalign")

    missing = [n for n, v in (("java", java), ("keytool", keytool),
                              ("apksigner", apksigner), ("zipalign", zipalign)) if not v]
    if missing:
        raise SystemExit(
            "找不到：%s\n"
            "  · java / keytool 来自 JDK 或 JRE（keytool 需要 JDK）\n"
            "  · apksigner、zipalign 来自 Android build-tools\n"
            "    下载：https://dl.google.com/android/repository/build-tools_r34-windows.zip\n"
            "    或用 --java/--keytool/--apksigner/--zipalign 指定路径" % "、".join(missing))

    print("工具链：")
    for n, v in (("java", java), ("keytool", keytool),
                 ("apksigner", apksigner), ("zipalign", zipalign)):
        print("  %-10s %s" % (n, v))

    build = os.path.dirname(os.path.abspath(args.keystore))
    os.makedirs(build, exist_ok=True)
    unsigned = os.path.join(build, "_unsigned.apk")
    aligned = os.path.join(build, "_aligned.apk")

    print("\n=== 1/4 重打包 ===")
    repack(args.apk, unsigned, args.w4n, args.symbols)

    print("\n=== 2/4 对齐（zipalign -p 4）===")
    if os.path.exists(aligned):
        os.remove(aligned)
    run([zipalign, "-p", "-f", "4", unsigned, aligned])
    print("  %d 字节" % os.path.getsize(aligned))

    print("\n=== 3/4 签名密钥 ===")
    if not os.path.exists(args.keystore):
        run([keytool, "-genkeypair", "-keystore", args.keystore,
             "-storetype", "JKS", "-alias", KS_ALIAS,
             "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000",
             "-storepass", KS_PASS, "-keypass", KS_PASS,
             "-dname", "CN=TimerRoot Patched,O=Local,C=CN"])
        print("  已生成 %s（口令 %s，请妥善保存）" % (args.keystore, KS_PASS))
    else:
        print("  复用 %s" % args.keystore)

    print("\n=== 4/4 v2 签名 ===")
    if os.path.exists(args.out):
        os.remove(args.out)
    run([java, "-jar", apksigner, "sign",
         "--ks", args.keystore, "--ks-key-alias", KS_ALIAS,
         "--ks-pass", "pass:" + KS_PASS, "--key-pass", "pass:" + KS_PASS,
         "--min-sdk-version", "30",
         "--v1-signing-enabled", "false", "--v2-signing-enabled", "true",
         "--out", args.out, aligned])

    run([java, "-jar", apksigner, "verify", "--print-certs", args.out])

    for f in (unsigned, aligned):
        if os.path.exists(f):
            os.remove(f)

    print("\n成品：%s（%d 字节）" % (args.out, os.path.getsize(args.out)))
    print("\n安装：adb uninstall com.kpgc.timerroot   # 签名不同，必须先卸载")
    print("      adb install -r %s" % args.out)


if __name__ == "__main__":
    main()
