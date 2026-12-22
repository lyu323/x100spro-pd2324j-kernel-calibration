#!/usr/bin/env bash
# PD2324J 17.3.6.11 重编译 wacom 的骨架（需要 Android NDK r28c / aarch64-linux-android35-clang）
# ⚠ 前提：calibrate_target.py 的 TODO 项全部由 BTF/反汇编确认并填完。
set -euo pipefail
CLANG="${CLANG:-aarch64-linux-android35-clang}"
SRC="${SRC:-reference/src}"
OUT="${OUT:-wacom-pd2324j-17.3.6.11}"

echo "[*] 检查 target.h 是否还有 TODO"
if grep -q 'TODO' "$SRC/target.h"; then
  echo "✘ $SRC/target.h 仍含 TODO，未确认就编译会把旧固量的写原语地址用到另一份内核镜像上。"
  echo "  先按 CALIBRATION_REPORT.md 逐项标定，再运行本脚本。"
  exit 2
fi

echo "[*] 编译 $OUT"
(cd "$SRC" && "$CLANG" -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -I. \
  -Wall -Wextra -Werror -Wl,--gc-sections -Wl,-s -Wl,--build-id=none -Wl,-z,norelro \
  main.c util.c uaf.c trace.c cred.c ksu.c vr.c selinux.c -o "../../$OUT")

echo "[✓] 产出 $OUT"
echo "    接下来：替换 APK 的 assets/99491/wacom-x100s-17.3.5.8 与 symbols-17.3.5.8.txt，"
echo "    同步 Toolkit.ASSETS 的 SHA-256，参考 tools/repack_apk.py 重打包签名。"
