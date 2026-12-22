# 从源码重建

## 1. `wacom-x100s-17.3.5.8`（C，静态 aarch64）

`src/` 需要 Android NDK（clang，aarch64-linux-android 目标）：

```
clang -O2 -std=gnu11 -static -fno-stack-protector -fno-pic -I. \
  -Wall -Wextra -Werror \
  -Wl,--gc-sections -Wl,-s -Wl,--build-id=none -Wl,-z,norelro \
  main.c util.c uaf.c trace.c cred.c ksu.c vr.c selinux.c \
  -o wacom-x100s-17.3.5.8
```

（本仓库 `prebuilt/wacom-x100s-17.3.5.8` 即由该命令在 NDK r28c / `aarch64-linux-android35-clang` 下产物，sha256 见 `SHA256SUMS`。）

## 2. `x100s-post.dex`（Java → dex）

`src/x100s-post/` 下的 15 个 `.java`（包名 `com.kpgc.timerroot`）用 Android SDK `d8` 编译：

```
javac -source 8 -target 8 -d classes src/x100s-post/*.java
d8 --lib android.jar --min-api 26 --output dex classes/com/kpgc/timerroot/*.class
# 把 dex/classes.dex 重命名为 x100s-post.dex
```

运行时由 stage 脚本以
`app_process64 -Djava.class.path="$B/x100s-post.dex" /system/bin com.kpgc.timerroot.X100sPost prepare`
调用（**需要继承含 `BOOTCLASSPATH` 的完整环境**）。

## 3. `kernelsu-332-final.ko`（每个 boot 生成）

不是编译产物，而是由 `scripts/make_ko.py` 从当前管理器提取的 base KO（默认来自手机已安装 APK；
回退为 `prebuilt/kernelsu-3.3.2-android14-6.1.ko`）+ `symbols/symbols-17.3.5.8.txt` + 当次 `slide`
生成（绑定该 KO 的全部未定义符号 + 写 vivo vermagic）。

## 4. hash 校验

`SHA256SUMS` 覆盖仓库内所有 `prebuilt/` 与 `symbols/` 文件；`prepare_phone.ps1` 在推送前会校验。
更新任何二进制后请重新生成：

```powershell
Get-ChildItem prebuilt,symbols -File | ForEach-Object {
  $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLower()
  $rel = Resolve-Path -Relative $_.FullName
  "{0}  {1}" -f $h, ($rel -replace '^\.\\','' -replace '\\','/')
} | Set-Content SHA256SUMS -Encoding ascii
```
