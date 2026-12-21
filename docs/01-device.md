# 01 · 设备与内核配置

## 设备

| 项 | 值 |
|---|---|
| 机型 | HUAWEI ALN-AL80（HarmonyOS 4.2.0.226，C00E215R4P16） |
| 系统 | Android 12 |
| 内核 | `Linux version 5.10.43 (HarmonyOS@localhost) (BiSheng Mobile CPU STD 202.0.0.B043 clang version 15.0.4, LLD 15.0.4) #1 SMP PREEMPT Tue Oct 20 15:21:37 CST 2026 aarch64` |
| Build fingerprint | `HUAWEI/ALN-AL80/HWALN:12/HUAWEIALN-AL80/104.2.0.226C00:user/release-keys` |
| adb 序列号 | `2MM0…1448`（已打码） |
| Bootloader | 未解锁（`ro.boot.verifiedbootstate=green`） |
| `ro.debuggable` | 0 |
| SELinux | Enforcing；adb shell：`uid=2000(shell)`，域 `u:r:shell:s0`，CapBnd=`0xc0` |
| KASLR | 开；slide 每次开机随机，按 2 MB 对齐（实测只要求 4 KB 对齐即可用） |
| `kptr_restrict` | 2（`/proc/kallsyms` 读不到地址，shell 域也被 SELinux 拒读） |

## 关键内核配置（`notes/kernel_config.txt` 的本地副本未随仓库分发）

```
CONFIG_MODULE_SIG_FORCE=y                  # 未签名 ko 默认 -EKEYREJECTED
CONFIG_MODVERSIONS=y
# CONFIG_KPROBES is not set                # 内核没有 kprobe
# CONFIG_JUMP_LABEL is not set
# CONFIG_SECURITY_LOCKDOWN_LSM is not set  # security_locked_down() 恒返回 0
# CONFIG_SECURITY_SELINUX_DEVELOP is not set  # selinux_state.enforcing 是编译期常量，没有可写字段
CONFIG_SECURITY_SELINUX=y
CONFIG_HKIP_SELINUX_PROT=y                 # 华为 HKIP 保护 SELinux policydb
CONFIG_RANDOMIZE_BASE=y
```

其他：

- `CONFIG_SECURITY_SELINUX_DISABLE` 未开；`CONFIG_SECURITY_SELINUX_BOOTPARAM` 未开。
- 内核无 KASAN 运行时（`kasan_flag_enabled` 不存在）；`CONFIG_KASAN` 编译但未启用。
- HKIP（华为 EL3 侧的安全监控）在本机上有两项会拦利用：
  1. root-looking cred 需要 pid 在 `hkip_uid_root_bits` 位图里置位，否则 `capable()` /
     `prepare_creds()` 等路径会 printk+BUG；
  2. `hkip_uid_root_bits` 不能直接写（EL3 会报 attack event 并还原）。
  详见 `docs/02-timerroot.md`。

## `/data/local/tmp` 里的工具（设备侧）

| 文件 | 说明 |
|---|---|
| `timer_dev` | TimerRoot exploit（本仓库 `src/timer.c` 编译） |
| `dwpo_exp` / `dwtrace_exp` / `dwbridge_exp` | DirtyWrap（CVE-2026-145930）init 域页缓存写工具 |
| `reon` | 2 ms 轮询 tracing_on 的小工具（oops 后把 trace 重新打开） |
| `kernelsu_modtest.ko` | 被 `timer_dev` 加载的 ko（运行时按本仓库补丁替换） |
| `ksud_bakasu` | BakaSU 的 `libksud.so`（5973320 B） |
| `libshizuku.so` | Shizuku APK 的 `lib/arm64/libshizuku.so`（16680 B） |
| `ksuprobe` / `ksumgr` | KSU ioctl 探针（本仓库 `src/`） |
| `gr` / `gr2` | GRANT_ROOT 探针（本仓库 `tools/`） |

## 主机侧环境

- Linux（Debian 14 chroot）带 `adb`、`python3`、`aarch64-linux-gnu-gcc`。
- 设备以 adb 连接；所有主机侧脚本用 `adb -s <serial>`。

## 目录约定

- 静态内核地址都是**链接地址**，运行时加 `slide`（从 trace 里的
  `do_timer_create` 分配 site 算得）。
- `src/kbuilds.h` + `src/kbuilds/5.10.43-aln.h` 是选定 profile 的地方。
