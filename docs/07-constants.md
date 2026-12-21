# 07 · 地址、偏移、常量（ALN-AL80 / 5.10.43 / 固件 226）

静态地址是链接地址，运行时加 **KASLR slide**（2 MB 对齐；slide 由 trace 里
`do_timer_create` 的 `kmem_cache_alloc` site 实测值与 `STATIC_TIMER_SITE` 相减得到，代码里放宽为
只要求 4 KB 对齐）。

## 内核符号（静态）

| 名称 | 地址 | 备注 |
|---|---|---|
| `security_vm_enough_memory_mm` | `0xffffffc0100d86b0` | 内联 HKIP `critdata.c:156` 检查（BUG @ +0x45c） |
| `hkip_check_uid_root` | `0xffffffc010288eac` | 读 uid 位图；看 uid/euid/suid/cap_inh/cap_perm/fsuid |
| `hkip_check_gid_root` | `0xffffffc010288f6c` | 读 gid 位图 |
| `hkip_update_xid_root` | `0xffffffc0103493b4` | commit_creds 里调；`hkip_hvc2(0xc6001050, bitmap, pid, 1)` |
| `hkip_hvc2` | `0xffffffc01022c884` | HVC 封装 |
| `hkip_uid_root_bits` | `0xffffffc013ac4000` | u8 位图（pid>>3 索引、bit pid&7）**不可直接写** |
| `hkip_gid_root_bits` | `0xffffffc013ac5000` | 同上 |
| `sig_enforce` | `0xffffffc01333f0e8` | bool；零写即可关签名强制 |
| `module_mutex` | `0xffffffc01333f0b0` | 紧邻 `sig_enforce` 前 |
| `module_layout` | `0xffffffc0106538bc` | `check_modstruct_version` 用（空 `__versions` 时放行） |
| `__arm64_sys_init_module` | `0xffffffc010655304` | arm64 nr=105 |
| `load_module` | `0xffffffc0106554e8` | |
| `do_init_module` | `0xffffffc01065a73c` | |
| `avc_has_perm_noaudit` | `0xffffffc01003dfcc` | 命中节点后 `memcpy(avd, node+12, 20)` |
| `avc_alloc_node` | `0xffffffc010b2e868` | kmem trace 的 `call_site = +0x38`，req=alloc=72 |
| `cap_capable` | `0xffffffc01048a468` | |
| `selinux_capable` | `0xffffffc010b2f788` | |
| `security_kernel_load_data` | `0xffffffc010b26e94` | `LOADING_MODULE` |
| `security_kernel_read_file` | `0xffffffc0102ea048` | |
| `security_locked_down` | `0xffffffc010b26d54` | lockdown LSM 未编入 → 恒 0 |
| `capability_hooks` | `0xffffffc012220668` | `cap_capable` 条目；head 指针 `0xffffffc0122228d8` |
| `selinux_hooks` | `0xffffffc012220958` | 每项 0x28 字节 |
| `security_hook_heads` | `0xffffffc012222898` | |
| `sys_call_table` | `0xffffffc012b105d0` | 只读（华为保护）**不要改** |
| `selinux_state` | `0xffffffc013731ce8` | 编译期 enforcing，无可写 enforcing 字段 |
| `panic_on_warn` | `0xffffffc012f8521c` | 当前 0 |
| `selinux_avc` 头 | `0xffffffc01372a878` | 偏移 0 的 u32 是 `avc_cache_threshold`（指针写抬大） |

完整 5.10.43 符号表（约 10 MB）未随仓库分发，可从 vmlinux（本机 boot.img）提取。

## kbuild profile（`src/kbuilds/5.10.43-aln.h`）

```
static_timer_site    0xffffffc0103dc004   (do_timer_create 里 bl kmem_cache_alloc 的返回址)
timer_site_low21     0x1dc004
copy_process_low21   0x152e04
selinux_state        0xffffffc013731ce8
panic_on_warn        0xffffffc012f8521c
root_user            0xffffffc012fa8300
init_user_ns         0xffffffc0134e5780
init_ucounts         0
init_groups          0xffffffc012fa82f8
off_task_cred        0x9c0
cred_req / cred_alloc 0xb0 / 0xc0
timer_alloc          0x128
task_alloc_bytes/max 0x1240 / 0x1240
cred_uid_off         4
selinux_cred_off     0
timer_it_off         0x88
```

## 结构偏移（实测/反汇编）

`task_struct`（5.10）：

```
pid @ 0x7e0      pid_pac @ 0x7d8   cred @ 0x9c0   comm @ 0x9d0
```

`struct cred`（5.10）：

```
usage 0      uid 4      gid 8      suid 12    sgid 16
euid 20      egid 24    fsuid 28   fsgid 32   securebits 36
cap_inheritable 40   cap_permitted 48   cap_effective 56
cap_bset 64          cap_ambient 72
security 0x78        user 0x80   user_ns 0x88   ucounts 0x90   group_info 0x98
```

`struct avc_node`（72 B）：

```
+0  ae.ssid u32       +4  ae.tsid u32      +8  ae.tclass u16
+12 avd.allowed u32   +16 auditallow       +20 auditdeny
+24 seqno             +28 flags            +32 xp_node ptr
+40 hlist             +56 rcu_head
```

`k_itimer`（296 B = 0x128，`posix_timers_cache`）：

```
it.cpu（timerqueue_node）@ 0x88      it.cpu.pid @ 0xb0
```

## 凭据/能力常量

```
CAP_SETGID 6   CAP_SETUID 7   CAP_SYS_MODULE 16
CAP_TO_MASK:  SETUID 0x80, SETGID 0x40, SYS_MODULE 0x10000
SECCLASS_CAPABILITY 的 capable() av = 1 << cap
SECCLASS_SYSTEM 的 SYSTEM__MODULE_LOAD = 0x20
```

## BakaSU ko 二进制补丁位置

`.text` 文件偏移 = `0x8000 + 虚拟地址`；`.init.text` 文件偏移 `0x24C40`；
`.init.rodata` 文件偏移 `0x20310`；`.rela.init.text` 文件偏移 `0x49F20`，size `0x3558`，entry 24 B。

| 补丁 | 位置 |
|---|---|
| `ksu_borrowed_policy_preflight` | .text `0xf154`（文件 `0x17154`）→ `52 80 00 00  c0 03 5f d6` |
| `do_track_throne` stub | .text `0x7e30`（文件 `0xfe30`）：`a9bf7bfd 910003fd 94000265 5284fc80 52800001 94000177 a8c17bfd d65f03c0` |
| `default_root_profile` | `.bss+0x910`（248 B；`capabilities.effective` @ +0x90，`selinux_domain` @ +0xa8，64 B） |
| `init_default_profiles` 内联拷贝 | `.init.text` 0x24c（死代码）、0x118（非 late-load）、**0x188..0x1c8（late-load，borrowed 用）** |
| `escape_with_root_profile` | .text `0x1eb4`；fsuid 赋值在 `0x1f28`（`ldr w8,[x20]`）+ `0x1f2c`（`str w8,[x19,#28]`） |

ko 内部符号地址（用于核对）：`ksu_unregister_all_manager` 0x87cc、
`ksu_register_manager` 0x8420、`ksu_is_manager_uid` 0x82f8、`is_manager` 0x8388、
`ksu_handle_sys_reboot` 0x142f0、`ksu_allowlist_init` .init.text 0x24c。

## KSU UAPI（本次用到的 ioctl）

| ioctl | 号 | 用途 |
|---|---|---|
| `GET_INFO` | `0x80104b02` | version/flags/features/uapi |
| `GET_MANAGER_APPID` | `0x80004b0a` | `ksu_last_manager_appid` |
| `GET_MANAGERS` | `0xc0004b69` | manager 链表（`{count u16, total u16, entries[8]}`） |
| `DYNAMIC_MANAGER` | `0xc0004b67` | op=3 SET_SYNCHRONOUS（size 887, sha256 d3469712…） |
| `GRANT_ROOT` | `0x4b01` | `do_grant_root()` → `escape_with_root_profile()` |

reboot magic：`syscall(SYS_reboot, 0xDEADBEEF, 0xCAFEBABE, 0, &fd)`。
