# 03 · 加载 BakaSU（ALN 专用 v7 ko）并拿到 root `su`

## 0. 选型：为什么是 BakaSU ALN 专用 v7

最初的目标是 SukiSU Nova，但它的官方 LKM（`5.10.252-dirty`）在这台机器上问题多：
vermagic 不匹配、缺 8 个符号（`register_kprobe*`、`static_key_*`、`kasan_flag_enabled`）、
且 init 里会复制 policydb + 改 `sys_call_table`（在 ALN 上会 panic）。

改用 `cve43499-aln` 项目的 **BakaSU ALN 专用 v7 ko**（`artifacts/bakasu-custom.ko`）：

| 项 | 值 |
|---|---|
| 大小 | 420240 B |
| md5 / sha256 | `d8363ebab9c79b4744fab4317dccd252` / `3f22b69c…7afde5e` |
| vermagic | `5.10.43 SMP preempt mod_unload modversions aarch64`（与本机一致） |
| 未定义符号 | 226 个，全部在 `src/ko_syms.inc` 的 261 条内核符号表内 |
| 依赖 | 无 kprobe / static_key / KASAN；`.gnu.linkonce.this_module` init/exit 偏移 0x178/0x348 正确 |
| 特殊参数 | 支持 `borrowed_policy=1`（借用 exploit 的 SELinux 策略，不复制 policydb、不改 syscall 表、不注册 kprobe） |

## 1. ko 二进制补丁 #1：`ksu_borrowed_policy_preflight`

原始 `ksu_borrowed_policy_preflight`（`ksu_borrowed_policy_preflight`，地址
`0xffffff…` 对应的 .text 偏移 `0xf154`）要求：

- 调用者 uid=0/euid=0 且 `cap_effective/permitted` 满；
- 参数 `borrowed_policy_addr` / `borrowed_avc_addr` 与 `ksu_cred` 的对应指针一致。

我们的调用者是 TimerRoot 拿到的 shell 域 root（cap 只有被 AVC 放行的位），过不了
preflight。于是把它改成直接返回 0：

```
0xf154:  52 80 00 00   mov w0, #0
0xf158:  c0 03 5f d6   ret
```

（原指令 `3f 23 03 d5 fd 7b bd a9`；文件偏移 = `.text` 文件偏移 `0x8000` + 0xf154 = `0x17154`。
`tools/patch_bakasu_ko.py --preflight` 会校验签名后打补丁。）

得到 `bakasu_aln.ko`，md5 **`a76d73489041a2deb03bd8f478818b45`**。

## 2. `init_module` 的 uargs：`borrowed_policy=1 allow_shell=1`

`src/timer.c`：

```c
#define MODTEST_UARGS "borrowed_policy=1 allow_shell=1"

rc = syscall(SYS_init_module, buf, (unsigned long)len, MODTEST_UARGS);
```

- **`borrowed_policy=1`**：进入 BakaSU 的 borrowed 模式 —— 不复制 SELinux policydb、
  不改 `sys_call_table`、不注册 kprobe；只保留 reboot-magic fd 安装和
  syscall tracepoint 的 limited 路径（v7 补丁的 `ksu_sys_enter_handler` 的 borrowed 分支）。
- **`allow_shell=1`**：允许 shell（uid 2000）经 `ksud su` 拿 root；
  少了它 `su` 会报 EPERM。

## 3. ko 重定位：`patch_ko_syms()`（`n=226`）

ko 里的 UND 符号由 TimerRoot 在加载前做 ELF 重定位（因为 shell 域读不了
`/proc/kallsyms`，`kptr_restrict=2`）：

- `src/ko_syms.inc` 的 `g_ko_syms[]` 有 261 条 `{name, 静态地址}`；
- `timer.c` 的 `patch_ko_syms(buf, len, slide)` 遍历 `SHT_SYMTAB`，把 UND 符号的
  `st_shndx` 改成 `SHN_ABS`，`st_value = addr + slide`；
- bk6/bk11 跑出来都是 `patch ko syms n=226`。

## 4. 加载结果

`logs/timer_bk6.log`（≈ bk11 相同）：

```
[+] init_module#0 rc=-1 errno=13      ← EACCES: SELinux module_load
[+] post-init avc nodes n=1 errno=13
[+] poison node=… mask=0x20
[mod] init_module rc=0 errno=0
[+] MODULE LOADED (rc=0)
[mod] ksu get_info ret=0 ver=35261 flags=0x5 features=0x7 uapi=6
```

`/proc/modules`：

```
kernelsu 237568 0 - Live 0x0000000000000000 (OE)
```

`/data/local/tmp/ksud_bakasu debug info`（BakaSU 的 `libksud.so`，5973320 B）：

```
version: 35261
full_version: v4.2.0-rc3-5d6d1843-dirty@BakaSU
flags: 0x5        (LKM | LATE_LOAD)
uapi: 6
features: 0x7
lkm: true
late_load: true
runtime_mode: late-load
```

`ksuprobe`（reboot magic → fd → ioctl）：

```
reboot magic: r=-1 fd=3 errno=1
GET_INFO: r=0 version=35261 flags=0x5 features=0x7 uapi=6
```

## 5. `su`：uid 0（DAC root），域仍是 shell

```
$ printf "id\nexit\n" | /data/local/tmp/ksud_bakasu debug su
uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0
```

- `ksud_bakasu debug su` = `KSU_IOCTL_GRANT_ROOT` → 内核
  `do_grant_root()` → `escape_with_root_profile()`：
  把 cred 的 uid/euid/suid/fsuid 改成 0、gid 也清 0，cap_effective/permitted/bset 填满
  （`0x1ffffffffff`），`disable_seccomp()`（Seccomp=0），然后尝试
  `setup_selinux("u:r:ksu:s0", cred)`。
- 这台机器的策略里**没有 `ksu` 域**，`security_secctx_to_secid("u:r:ksu:s0")` 失败，
  只打一行日志，cred 的 sid 保持 `u:r:shell:s0`。
- 所以这个 root 是：**uid=0 + 全 capability（DAC 视角）+ SELinux 仍 shell 域**。
  `/data`、`/data/adb` 之类的写操作依然被 SELinux 拦。

## 6. borrowed 模式里仍然生效的内核钩子（v7 补丁）

- `ksu_handle_sys_reboot`（reboot magic → `ksu_install_fd()`）；
- `ksu_sys_enter_handler`（tracepoint `sys_enter`，borrowed 分支）里：
  - `setresuid` 时，若 zygote（`is_zygote(current_cred())`）且 `current_uid==0` 且
    目标 ruid 是 appuid：
    - 若 `ksu_is_manager_uid(ruid)` → `ksu_install_fd()`（给 Manager 装 `[ksu_driver]` fd）；
    - 若 `ksu_is_allow_uid_for_current(ruid)` → 给该进程的 seccomp filter 放行
      reboot syscall（`ksu_seccomp_allow_cache`）。
  - `reboot` + magic 时走 `ksu_handle_sys_reboot`。

这就是 manager 能被识别时的「fd 自动安装」机制；配套的链表注册见 `docs/04-manager-ui.md`。
