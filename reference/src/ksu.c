/*
 * KernelSU handoff: full-capability path only.
 *
 * The EV_PWR chain gives the uid-0 child cap_bset = 0x01ffffffffff, so the
 * manager's own `ksud late-load` can do everything itself:
 *
 *   - lower kptr_restrict (CAP_SYS_ADMIN)
 *   - read /proc/kallsyms and bind imports
 *   - replace the vendor vermagic from /dev/kmsg
 *   - init_module (CAP_SYS_MODULE)
 *   - install /data/adb, apply policy, restart the manager
 *
 * There is no offline KO binder and no `loadko` fallback.  If the full
 * bounding set is absent, the script aborts instead of pretending to load.
 */
#include "wacom.h"

/* Returns 0 only when the whole script is on disk, so a partial write cannot
 * be sourced later. */
int ksu_write_script(void)
{
    static const char script[] =
        "#!/system/bin/sh\n"
        "echo \"[ksu] start uid=$(id -u) selinux=$(getenforce)\"\n"
        "echo \"[ksu] env: BOOTCLASSPATH=${BOOTCLASSPATH:+set} ART_ROOT=${ANDROID_ART_ROOT:-unset}\"\n"
        "grep -E '^(Cap|Seccomp)' /proc/self/status\n"
        "PKG=$(head -n 1 /data/local/tmp/su_manager_pkg 2>/dev/null)\n"
        "if [ -z \"$PKG\" ]; then echo '[ksu] manager package missing'; exit 1; fi\n"
        "echo \"[ksu] manager pkg=$PKG\"\n"
        "KSUD=$(head -n 1 /data/local/tmp/ksud_path 2>/dev/null)\n"
        "if [ ! -x \"$KSUD\" ]; then echo '[ksu] ksud missing'; exit 1; fi\n"
        "echo \"[ksu] ksud=$KSUD version=$(\"$KSUD\" --version 2>&1 | head -1)\"\n"
        "CAPBND=$(sed -n 's/^CapBnd:[[:space:]]*//p' /proc/self/status)\n"
        "CAPEFF=$(sed -n 's/^CapEff:[[:space:]]*//p' /proc/self/status)\n"
        "echo \"[ksu] capbnd=$CAPBND capeff=$CAPEFF\"\n"
        "if [ \"$CAPBND\" != \"000001ffffffffff\" ]; then\n"
        "  echo '[ksu] full cap_bset missing; aborting'\n"
        "  echo 1 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "  exit 1\n"
        "fi\n"
        "B=/data/local/tmp/tr99491-hal-v2\n"
        "rm -f \"$B/nomount-live.ko\"\n"
        "rm -f \"$B/susfs-attempted\"\n"
        "D=$B/root\n"
        "rm -rf $D\n"
        "mkdir -p $D\n"
        "mkfifo $D/cmd\n"
        ": > $D/out\n"
        "chmod 666 $D/cmd $D/out\n"
        "runcon u:r:hal_bspservice_default:s0 /system/bin/sh $B/local_hal_server.sh $D >$B/localhal-server.log 2>&1 &\n"
        "SPID=$!\n"
        "sleep 0.2\n"
        "echo '[ksu] local HAL server handshake'\n"
        ": > $D/out\n"
        "printf '%s\\n' 'id -u; cat /proc/self/attr/current' > $D/cmd\n"
        "i=0\n"
        "while [ $i -lt 100 ]; do\n"
        "  grep -q -- '--- rc=' $D/out && break\n"
        "  sleep 0.05; i=$((i+1))\n"
        "done\n"
        "cat $D/out\n"
        "grep -q '^0$' $D/out && grep -q 'u:r:hal_bspservice_default:s0' $D/out\n"
        "if [ $? -ne 0 ]; then\n"
        "  echo '[ksu] local HAL context failed'\n"
        "  kill $SPID 2>/dev/null\n"
        "  echo 1 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "  exit 1\n"
        "fi\n"
        "echo '[ksu] prepare-post phase'\n"
        ": > /data/local/tmp/timer.log\n"
        "sh $B/ksh.sh\n"
        "echo \"[ksu] kprobe: $(head -n 1 /sys/kernel/tracing/kprobe_events 2>/dev/null)\"\n"
        "app_process64 -Djava.class.path=\"$B/x100s-post.dex\" /system/bin com.kpgc.timerroot.X100sPost prepare; RC=$?\n"
        "echo \"[ksu] prepare rc=$RC\"\n"
        "tail -n 12 /data/local/tmp/timer.log 2>/dev/null\n"
        "if [ $RC -ne 0 ] || ! grep -q 'result=PREPARED gate open' /data/local/tmp/timer.log 2>/dev/null; then\n"
        "  echo '[ksu] prepare-post did not reach PREPARED; restoring Enforcing'\n"
        "  echo 1 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "  exit 1\n"
        "fi\n"
        "kill $SPID 2>/dev/null\n"
        "echo '[ksu] prepare-post PREPARED'\n"
        /*
         * NoMount 先于 kernelsu 走 finit_module：两者都需要在门禁打开后
         * 加载，而 NoMount 不依赖 kernelsu 是否存活。失败时继续主链。
         */
        "if [ -f \"$B/nomount-live.ko\" ] && ! grep -q '^nomount ' /proc/modules 2>/dev/null; then\n"
        "  \"$B/insmodp\" \"$B/nomount-live.ko\"; NMRC=$?\n"
        "  echo \"[ksu] nomount insmodp rc=$NMRC\"\n"
        "  i=0\n"
        "  while [ $i -lt 50 ]; do\n"
        "    grep -q '^nomount ' /proc/modules 2>/dev/null && break\n"
        "    sleep 0.1; i=$((i+1))\n"
        "  done\n"
        "  if grep -q '^nomount ' /proc/modules 2>/dev/null; then\n"
        "    echo '[ksu] nomount live (insmod)'\n"
        "  else\n"
        "    echo '[ksu] nomount not live; continuing without it'\n"
        "  fi\n"
        "elif grep -q '^nomount ' /proc/modules 2>/dev/null; then\n"
        "  echo '[ksu] nomount already live'\n"
        "else\n"
        "  echo '[ksu] nomount-live.ko missing; skip nomount'\n"
        "fi\n"
        /*
         * 按本次 slide 离线绑定过符号、vermagic 也对齐 vivo 的 3.3.2 KO：
         * 走 finit_module（insmodp）路径——kh_in_ret 门禁被打开后实测这条
         * 路径可以通过；init_module（ksuinit）路径在门禁打开后仍会被
         * hooks_defend 判 EPERM（hks-dfd: mnc_nb ...）。
         */
        "\"$B/insmodp\" \"$B/kernelsu-332-final.ko\" allow_shell=1; RC=$?\n"
        "echo \"[ksu] insmodp rc=$RC\"\n"
        "i=0\n"
        "while [ $i -lt 100 ]; do\n"
        "  MODS=0\n"
        "  grep -q '^kernelsu ' /proc/modules 2>/dev/null && MODS=1\n"
        "  [ \"$MODS\" != \"0\" ] && break\n"
        "  sleep 0.2; i=$((i+1))\n"
        "done\n"
        "if [ \"$MODS\" = \"0\" ]; then\n"
        "  echo '[ksu] module not live after insmod; restoring Enforcing'\n"
        "  echo 1 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "  exit 1\n"
        "fi\n"
        "echo '[ksu] module live (insmod)'\n"
        /*
         * 模块已 Live 时 late-load 会跳过加载，只做用户态步骤：
         * install ksud/su、sepolicy、features、模块脚本。
         * 本 stage 运行在非 su 域，17.3.5.8 上 daemon 常在 switch_mnt_ns
         * 处 EACCES 退出；App 与桌面端随后会在 root/su 上下文补做收尾。
         * 传空包名避免提前重启管理器。
         */
        "FLOG='features successfully|No features to apply|init_features failed|late-load failed'\n"
        "FB=$(logcat -d -t 1000 2>/dev/null | grep -Ec \"$FLOG\"); FB=${FB:-0}\n"
        "\"$KSUD\" late-load --allow-shell --package-name \"\"; RC=$?\n"
        "echo \"[ksu] late-load rc=$RC\"\n"
        "i=0\n"
        "while [ $i -lt 100 ]; do\n"
        "  KV=$(\"$KSUD\" debug version 2>&1 | grep 'Kernel Version:' | head -1)\n"
        "  echo \"[ksu] debug_version=$KV\"\n"
        "  case \"$KV\" in *\"Kernel Version: 0\"*) ;; *) break;; esac\n"
        "  sleep 0.2; i=$((i+1))\n"
        "done\n"
        "i=0\n"
        "while [ $i -lt 100 ]; do\n"
        "  [ -x /data/adb/ksud ] && break\n"
        "  sleep 0.2; i=$((i+1))\n"
        "done\n"
        /*
         * KernelSU-Next 的 late-load 可能是异步守护进程；等本次
         * init_features 完成后再关闭 shell_su_adb_only，避免被覆盖。
         * 官方 KernelSU 在 shell 域失败时无完成日志，短超时后直接
         * 按默认值继续，真正的 su 域 handoff 由 App/root.ps1 完成。
         */
        "i=0; N=$FB\n"
        "while [ $i -lt 60 ]; do\n"
        "  N=$(logcat -d -t 1000 2>/dev/null | grep -Ec \"$FLOG\"); N=${N:-0}\n"
        "  FV1=$(\"$KSUD\" feature get shell_su_adb_only 2>/dev/null | grep -i '^Value:' | awk '{print $2}')\n"
        "  if [ \"$N\" -gt \"$FB\" ] || [ \"$FV1\" = \"1\" ]; then break; fi\n"
        "  sleep 0.2; i=$((i+1))\n"
        "done\n"
        "echo \"[ksu] feature-init wait=$i baseline=$FB current=$N\"\n"
        "if [ \"$N\" -le \"$FB\" ]; then sleep 3; fi\n"
        "i=0; FV=\n"
        "while [ $i -lt 25 ]; do\n"
        "  \"$KSUD\" feature set shell_su_adb_only 0 >/dev/null 2>&1\n"
        "  FV=$(\"$KSUD\" feature get shell_su_adb_only 2>/dev/null | grep -i '^Value:' | awk '{print $2}')\n"
        "  [ \"$FV\" = \"0\" ] && break\n"
        "  sleep 0.2; i=$((i+1))\n"
        "done\n"
        "sleep 0.5\n"
        "FV2=$(\"$KSUD\" feature get shell_su_adb_only 2>/dev/null | grep -i '^Value:' | awk '{print $2}')\n"
        "echo \"[ksu] feature shell_su_adb_only=${FV2:-${FV:-unknown}} (after late-load)\"\n"
        "MODS=0\n"
        "grep -q '^kernelsu ' /proc/modules 2>/dev/null && MODS=1\n"
        "SUD=no\n"
        "[ -x /data/adb/ksud ] && SUD=yes\n"
        "echo \"[ksu] modules_final=$MODS ksud_installed=$SUD\"\n"
        "if [ \"$MODS\" = \"0\" ]; then\n"
        "  echo '[ksu] module not live at end; restoring Enforcing'\n"
        "  echo 1 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "  exit 1\n"
        "fi\n"
        "echo 1 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "echo \"[ksu] enforce=$(getenforce)\"\n"
        "exit 0\n";
    static const char path[] = "/data/local/tmp/ksu_stage.sh";
    ssize_t n;
    int fd, rc = 0;

    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0)
        return -1;
    n = write(fd, script, sizeof(script) - 1);
    if (n != (ssize_t)(sizeof(script) - 1))
        rc = -1;
    if (close(fd))
        rc = -1;
    if (chmod(path, 0755))
        rc = -1;
    return rc;
}

/*
 * Run the script from the uid-0 child.  timer-native lets it inherit the
 * child's stdout, which is the app's log file, so the script's own lines land
 * in the log without any redirection here.
 */
int ksu_late_load(void)
{
    extern char **environ;
    pid_t kw;
    int kst = 0;

    kw = fork();
    if (kw == 0) {
        char *const kav[] = { (char *)"sh",
                             (char *)"/data/local/tmp/ksu_stage.sh", NULL };

        /*
         * app_process64 需要 BOOTCLASSPATH/ANDROID_ART_ROOT 等继承自
         * adb shell 的环境；精简 env 会静默返回 0 而不执行 dex。
         */
        execve("/system/bin/sh", kav, environ);
        _exit(127);
    }
    if (kw > 0) {
        (void)waitpid(kw, &kst, 0);
        wlog("[+] ksu: worker exit=%#x\n", kst);
    }
    return kw > 0 ? 0 : -1;
}

void ksu_cleanup(void)
{
    (void)unlink("/data/local/tmp/ksu_stage.sh");
}
