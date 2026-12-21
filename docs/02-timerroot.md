# 02 · DirtyWrap + TimerRoot：从 0 到内核写原语，再到 root 进程

本页是 `src/timer.c` 的机制说明。命令与参数见 `docs/06-reproduce.md`。

## 0. 两层铺垫：DirtyWrap → init 域页缓存写

在 TimerRoot 之前，先用 **DirtyWrap（CVE-2026-145930，5.10 kTLS
`sendpage → sendmsg`）** 拿到「init 域代码执行 → 页缓存写」。三个工具各干一件事：

| 工具 | 作用 |
|---|---|
| `dwpo_exp` | 写 sysctl：`panic_on_oops=0`、`hung_task_panic=0` |
| `dwtrace_exp` | 向 `/sys/kernel/tracing/events/kmem/rss_stat/trigger` 等写 8 条 `enable_event`，打开 exploit 需要的 kmem / sched / signal trace 事件 |
| `dwbridge_exp` | 建 `/dev/kmsg → tracing_mark_write` 桥，让 dmesg 内容进 trace 环形缓冲（后面崩溃/日志会用到） |
| `reon` | 后台每 2 ms 轮询 `tracing_on`，oops 后把 trace 重新打开（`panic_on_oops=0` 时 oops 会把 trace 停掉） |

trace 环境（**每次重启后都要重做**）：

```sh
echo 65536 > /sys/kernel/tracing/buffer_size_kb
echo 1     > /sys/kernel/tracing/tracing_on
echo       > /sys/kernel/tracing/trace
```

## 1. TimerRoot（CVE-2026-98260）漏洞与写原语

### 1.1 触发思路

POSIX CPU timer 的 UAF：非 leader 线程 `exec` 时，
`begin_new_exec()` 里的 `posix_cpu_timers_exit()` 在 `exec_mmap` 之后；
若 exec 被中断（`exec_update_lock down_write_killable()` 返回 `-EINTR`），
就会留下 stale 的 `timerqueue_node`。

之后：

1. 把 stale 节点所在页释放（pthread 退出 / sock 页回收）；
2. 用 8 KB `socket` 缓冲（或其它可控制写入的内核对象）喷射回收到这一页（payload
   在 `build_payload()` 里构造）；
3. 触发 timerqueue 的 `rb_erase`。

### 1.2 受控写：三种 plant 模式

payload 在偏移 `off` 处放 `{+0: parent, +0x10: target}`。`rb_erase` 会做
`*(u64 *)target = parent` —— **一次 8 字节(指针大小)写**：

| 模式 | 写什么 | 用途 |
|---|---|---|
| mode 0（零写） | `*(u64*)target = 0` | 清 `sig_enforce`、清 cred 的 uid/euid 字段等 |
| mode 2（指针写） | `*(u64*)target = A`（A 是回收页内节点的地址） | 把 `cred->cap_effective` 写成 A（A 的低字节来自 slab slot 序号，所以重试直到需要的位为 1） |
| mode 4（avc 下毒） | 把 A 写到 `avc_node + 12 - s`（s∈{0,1,2} 自动挑） | 让 `avd.allowed`（u32 @ node+12）得到想要的 mask |

细节：

- 每次 plant 要几十秒（含 15 s 超时重试），失败可重试（外层循环 3~10 次）。
- **每轮完整 exploit 之前必须重启设备**：`calibrate_base` 依赖新鲜的
  `mm_page_alloc` 事件对；上一次跑完 `posix_timers_cache` 里有空闲对象就不再申请新页，
  base 校准会失败（`rn=0`）。
- 失败后不能随便 reap 一个不受控的节点 —— 这台内核对不安全 reap 会 panic。
  失败就让它 park，然后重启。
- `avc_cache_threshold` 会被指针写抬高（`selinux_avc` 头 +0 u32），防止 avc 节点被 LRU 回收。

## 2. 从写原语到 uid=0：HKIP 的绕法

华为 **HKIP**（EL3 侧）在这台机器上有两道门：

1. 非 leader exec（de_thread 换 pid）会被 `hkip_update_xid_root` 的 PAC 校验 BUG；
2. **root-looking cred** 需要 pid 在 `hkip_uid_root_bits`（`0xffffffc013ac4000 + slide`）
   里置位，否则 `hkip_check_uid_root/gid_root`（`capable()`、`prepare_creds()`、
   `security_vm_enough_memory_mm` 等处内联）会 printk + BUG。

关键发现（由反汇编 `hkip_check_uid_root` 得到）——HKIP 看 cred 的这些字段：

- uid 侧：`uid(+4)`、`euid(+20)`、`suid(+12)`、`cap_inheritable(+40)`、
  `cap_permitted(+48)`、`fsuid(+28)`
- gid 侧：`gid(+8)`、`egid(+16)`、`sgid(+24)`、group_info、`fsgid(+32)`
- **不看 `cap_effective(+56)`** ← 这就是绕过点

而 HKIP 位图**不能直接写**（EL3 会报 attack event 并还原，run12 已验证）。
合法置位只有一条路：`commit_creds() → hkip_update_xid_root` 里的
`hkip_hvc2(0xc6001050, bitmap, pid, 1)`。

所以流程是：

1. 用 mode 2 把子进程 cred 的 `cap_effective`（+56）写成 A，重试到 A 的 **bit7
   (CAP_SETUID) = 1**；
2. 子进程调用 `setuid(0)`：
   - `prepare_creds()` 看到的是一个「非 root-looking」的 cred（uid/euid/suid 仍 2000，
     cap_permitted 仍 0 —— HKIP 不看 cap_effective），放行；
   - `cap_capable` 看 `cap_effective` 的 bit7 → 通过；
   - `commit_creds()` 里 `hkip_update_xid_root` 发现 uid=0 → 通过 hvc **合法**置位
     HKIP 位。
3. 于是 `setuid(0)` 返回 0，得到 uid/euid/suid=0 的进程。

> 注意：exec 之后 `CapPrm/CapEff` 会被清空（run19 实测），所以**不要靠 exec 提权**，
> 留在同一个进程里直接改 cred。

## 3. SELinux：avc 决策缓存下毒

shell 域在策略里没有任何 `capability` allow（plat/system_ext/vendor 三份 CIL 都查过），
所以即使 `cap_effective` 有了位，`selinux_capable()` 仍会拒（EPERM）。

已知 **`CONFIG_SECURITY_SELINUX_DEVELOP is not set`**：`selinux_state.enforcing` 是
编译期常量，没有可写字段（写 `selinux_state` 清零也无效，实测仍 EPERM）。所以不关
SELinux，而是给 **AVC 决策缓存** 下毒：

`struct avc_node`（72 字节，kmem_cache）：

```
+0   ae.ssid      u32
+4   ae.tsid      u32
+8   ae.tclass    u16
+12  avd.allowed  u32     ← 下毒目标
+16  avd.auditallow
+20  avd.auditdeny
+24  avd.seqno
+28  avd.flags
+32  xp_node      ptr
+40  hlist
+56  rcu_head
```

`avc_has_perm_noaudit` 命中节点后会把 `node+12` 起的 20 字节 `memcpy(&avd, &node->ae.avd)`。
所以只要把 `avd.allowed` 改成需要的 mask 即可。

做法：让一个永远会 miss 的权限检查先失败一次 → 内核 `avc_alloc_node()`
分配一个 72 字节节点（`kmem_cache_alloc` trace 里 `call_site = avc_alloc_node+0x38`，
`bytes_req = bytes_alloc = 72`）→ 从 trace 里读出节点地址 → 用 mode 4 plant 把
`avd.allowed` 写成 `A` → 再次检查就命中这个被下毒的节点。

用到的两个节点（不同 tclass，是不同节点）：

| tclass | 权限位 | 下毒 mask | 作用 |
|---|---|---|---|
| `SECCLASS_CAPABILITY` | `capable()` 的 `av = 1 << cap` | `0x10080` = CAP_SETUID(bit7) \| CAP_SYS_MODULE(bit16) | 让 `setuid(0)` 与 `capable(CAP_SYS_MODULE)` 通过 |
| `SECCLASS_SYSTEM` | `SYSTEM__MODULE_LOAD` bit5 | `0x20` | 让 `selinux_kernel_module_from_file(NULL)`（module_load）通过 |

实现里全部在 `timer.c` 的 `find_avc_nodes()` / `g_poison_node` / `g_poison_mask` 里。

## 4. `timer_dev modtest`：编排

`timer.c` 的 modtest 父进程用管道驱动一个「留在原进程不 exec」的子进程，命令字母：

| 字母 | 含义 |
|---|---|
| `S` | `setuid(0)` 并报告 uid/euid/capeff |
| `R` | 只报告状态 |
| `P` + 8 字节 slide | 用 `patch_ko_syms()` 把 ko 的 UND 符号填成 `addr + slide`（本次 `n=226`） |
| `I` | `init_module(ko, "borrowed_policy=1 allow_shell=1")` |
| `K` | reboot magic → fd，`GET_INFO` 探针 |
| `X` | 退出 |

`modtest` 一轮的典型日志（来自 `logs/timer_bk6.log` / `logs/timer_bk11.log`）：

```
[+] cap_eff plant A=0xffffff82c70457a8 bit7=1
[+] child report uid=2000 euid=2000 setuid(0)=-1 errno=1     ← 第一次被 SELinux 拒
[+] avc poison round=1 node=…                                  ← 下毒 capability 节点 0x10080
[child] setuid(0) retry=0 errno=0 uid=0 euid=0
[+] cap_eff plant A=… bit16=1                                  ← 新 cred 的 cap_effective 写 bit16
[+] sig_enforce zeroed
[mod] init_module rc=-1 errno=13                               ← 被 SELinux system/module_load 拒
[+] post-init avc nodes n=1 errno=13
[+] poison node=… mask=0x20                                    ← 给 system 节点下毒
[mod] init_module rc=0 errno=0
[+] MODULE LOADED (rc=0)
[mod] reboot magic ret=-1 fd=5 errno=1
[mod] ksu get_info ret=0 ver=35261 flags=0x5 features=0x7 uapi=6
[+] ksu test ret=-1 fd=5 ver=35261 flags=0x5 features=0x7 uapi=… ioctl=…
[+] modtest orchestrate done
```

一次成功约 60~120 秒；跑完有时会 panic 重启（属正常，内存态全丢）。

## 5. 常见卡点

- `capability avc node cached already; abort this boot`：本次开机该节点已经被缓存
  （无法再通过「新分配节点」抓到下毒时机）。**重启再试**即可（不要用 threshold=0
  去 churn，曾导致 OOM panic）。
- 设备中途重启 / 离线：多半是内核 panic 或用户手动重启；重来。
- `patch ko syms n=…` 数量异常：ko 不匹配；确认 ko md5。
