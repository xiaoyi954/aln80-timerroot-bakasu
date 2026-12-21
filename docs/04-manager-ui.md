# 04 · BakaSU Manager：链表注册成功、UI 授权页失败与换域实验

BakaSU Manager：`com.resukisu.resukisu`（appid / uid **10212**），APK 来自
`cve43499-aln/artifacts/BakaSU.apk`（md5 `403b7809bf1e739180e1ff13998b2ce3`，
与 Manager 签名证书 SHA-256 `d3469712…1df64`、size `0x377` 匹配）。

## 1. 问题一：Manager 拿不到 `[ksu_driver]` fd（已解决）

### 现象

- `am start` 启动 Manager 后，logcat 中它的 libksud 子进程报
  `KernelSU driver install syscall was blocked by seccomp` + `could not retrieve kernelsu driver fd`；
- 内核侧 `GET_MANAGER_APPID` 返回 65535（`KSU_INVALID_APPID`），`GET_MANAGERS total=0`
  —— **manager 链表是空的**。

### 根因

`do_track_throne()`（`kernel/manager/throne_tracker.c`）是 manager 的「加冕」入口：
`override_creds(ksu_cred)` 之后读 `/data/system/packages.list`，再
`search_manager("/data/app", 2)` 找签名匹配的 APK → `ksu_register_manager(uid, sig_idx)`。

但 borrowed 模式下 `ksu_cred` 的 SELinux 域是 `u:r:shell:s0`（跟 root shell 一样，
因为 `ksu` 域不存在），**shell 域读不了 `packages.list` / `/data/app`**，所以 crown 失败。

### 补丁：`do_track_throne` stub（ko 二进制补丁 #2）

`do_track_throne` 在 .text 偏移 `0x7e30`。把它开头 8 条指令换成：

```
stp  x29, x30, [sp, #-16]!
mov  x29, sp
bl   ksu_unregister_all_manager      ; 0x87cc
movz w0, #10212                      ; manager appid
movz w1, #0                          ; signature_index = 0
bl   ksu_register_manager            ; 0x8420
ldp  x29, x30, [sp], #16
ret
```

机器码：`a9bf7bfd 910003fd 94000265 5284fc80 52800001 94000177 a8c17bfd d65f03c0`。
`tools/patch_bakasu_ko.py --manager-stub` 生成，产物 `bakasu_aln_mgr.ko`
md5 **`d3211685744dcbc37ae3ec87093e968a`**。

注：原 `ksu_is_manager_uid`（0x82f8）内部内联了 `uid % 100000` 和链表遍历；
`is_manager()` / `only_manager` / `allowed_for_su` / zygote setresuid 分支都走它，
所以只要链表里有 10212 就行。ko 里的 toolkit `CHANGE_MANAGER_UID` 分支没编译进来，
用户态没有其它合法入口。

### 验证（`logs/timer_bk11.log`）

在 su（root）下跑 `ksumgr`：

```
reboot magic r=-1 fd=3 errno=22
GET_MANAGER_APPID r=0 appid=65535 errno=0
DYNAMIC_MANAGER set r=0 errno=0 (Success)
GET_MANAGER_APPID r=0 appid=65535 errno=0
GET_MANAGERS r=0 errno=0 total=1
  mgr[0] uid=10212 sig_idx=0
```

- `GET_MANAGERS` = `total=1, uid=10212` → **链表注册成功**；
- `GET_MANAGER_APPID` 仍打 65535（`ksu_last_manager_appid` 这个变量没被 `ksu_register_manager`
  的 stub 路径设置；不影响 `is_manager()`，它查链表）。
- 重启 Manager 后其日志（pid 11685）出现 `KsuCli: Zygisk implement: None` /
  `Meta module implement: None`，以及内核侧一串
  `KernelSU: ksud::android::cli: command: Feature { command: Check/Get … }`，
  且 **不再出现** `blocked by seccomp` / `could not retrieve kernelsu driver fd`。
- 说明 zygote setresuid 分支给 Manager 装了 `[ksu_driver]` fd 并放行了 seccomp cache。
  （`/proc/<pid>/fd` 直接看不行：本机 `hidepid=invisible`，shell 域读别的 uid 的
  `/proc/<pid>/fd` 被拒。）

## 2. 问题二：Manager 的「超级用户」授权页加载失败（未解决）

### 现象

```
E SuperUserRepository: Failed to load applications
E SuperUserRepository: ch4: SERVICE_START_FAILED
```

tombstone（`DEBUG`）里能看到真正的异常：

```
Cmdline: com.resukisu.resukisu:root:0
uid: 0
Abort message: 'No pending exception expected: java.lang.ClassNotFoundException:
                com.topjohnwu.superuser.internal.RootServerMain'
backtrace: art::ClassLinker::FindClass → art::JNI::FindClass → abort
```

### 根因

SuperUser 页面走 libsu 的 **RootService**：`KsuCliRepository.createRootShell()` 起 root
shell → libsu 在 root shell 里执行

```
/system/bin/app_process64 -Xnoimage-dex2oat … \
  com.topjohnwu.superuser.internal.RootServerMain …
  CLASSPATH=/data/user_de/0/com.resukisu.resukisu/cache/main.jar
```

`main.jar` 是 libsu 从 APK `assets/main.jar` 解出来的，放在 Manager 的
**device-protected cache**：`/data/user_de/0/com.resukisu.resukisu/cache/main.jar`
（属主 uid 10212，目录 0700）。

root shell 的域 `u:r:shell:s0`：

- 没有 `app_data_file` 相关允许（shell 域不能进 `/data/user_de/0/com.resukisu.resukisu`）；
- 也没有 `capability dac_override`（logcat：`avc: denied { dac_override } for capability=1
  scontext=u:r:shell:s0 … tclass=capability`）。

→ `app_process64` 读不到 `main.jar` → `ClassNotFoundException: RootServerMain` →
RootService 绑定失败 → 页面报 `SERVICE_START_FAILED`。

**注意**：这不是内核授权 ioctl（`KSU_IOCTL_SET_APP_PROFILE`）的问题——那条通道直接改内核
内存，不写 `/data`；Manager 的普通 su 通道也正常（上面的 KsuCli 日志）。

## 3. 换域实验（两次，都在真机跑过，均失败）

思路：不要让 root 留在 shell 域，把 `default_root_profile.selinux_domain` 换成策略里
**已存在**的高权域（BakaSU 的 `setup_selinux()` 只是把 `cred->security->sid` 改成该上下文的
sid，不查 domain transition）。

`src/timer.c` 的 `init_module` 之前需要在 `kernelsu_init` 里设置默认 profile。
`default_root_profile` 在 `.bss+0x910`（248 字节）。其 `selinux_domain` 在 `init_default_profiles()`
里通过 `strcpy(…,"u:r:ksu:s0")` 赋值——这个函数被内联进 `kernelsu_init` 的两处：
`.init.text` 0x118（非 late-load）与 0x188..0x1c8（late-load，**borrowed 模式走这条**）。
`tools/patch_bakasu_ko.py --domain` 的做法：

1. 在 `.init.rodata` 找 24 字节空白（偏移 `0x3900`）写入新域字符串；
2. 把 late-load 拷贝里读 `u:r:ksu:s0` 的两条指令（`adrp x11, .rodata+0x405` +
   `add x11,x11,#0`）及对应的 `.rela.init.text` 重定位（0x194 / 0x198）改指向
   `.init.rodata+0x3900`；
3. 把读取 `selinux_domain` 的三条指令（`ldr x9,[x11,#16]` / `ldp x10,x13,[x11]` /
   `str x9,[x8,#184]` / `stp x10,x13,[x8,#168]`）重排进替换后的空间，并把
   `.bss+0x904` 的 ADRP 重定位从 0x1bc 挪到 0x1b4。

| ko | 改动 | 结果 |
|---|---|---|
| `bakasu_aln_sys2.ko` md5 `408a4ac5…` | 域 → `u:r:system_server:s0` | `ksud_bakasu debug su` → `Error: Permission denied (os error 13)`。system_server 域对 `shell_exec` 只有 getattr/map、**没有 execute**，连 `sh` 都起不来 |
| `bakasu_aln_app.ko` md5 `3d9e5075…` | 域 → `u:r:untrusted_app:s0`，并把 `escape_with_root_profile` 的 fsuid 赋值（`.text` 0x1f28：`ldr w8,[x20]` → `movz w8,#10212`）改成 manager 的 uid | 见下 |

`bakasu_aln_app.ko` 实测（`tools/gr.c` / `gr2.c`，用 reboot-magic fd 调 `KSU_IOCTL_GRANT_ROOT`
(ioctl 0x4b01) 后读 `/proc/self/status` 与 `/proc/self/attr/current`）：

```
== before ==
Uid:  2000 2000 2000 2000
ctx:  u:r:shell:s0
GRANT_ROOT ret=0 errno=0
== after-grant ==
Uid:  0 0 0 10212
ctx:  u:r:untrusted_app:s0
open /data/user_de/0/com.resukisu.resukisu/cache/main.jar -> -1 (errno=13)
```

logcat 给出的拒绝原因：

```
avc: denied { search } for name="0" dev="sdd87" ino=43045
   scontext=u:r:untrusted_app:s0 tcontext=u:object_r:system_data_file:s0:c512,c768
   tclass=dir permissive=0
```

- `untrusted_app` 对 `system_data_file` 没有 `dir search` 规则（`/data/user_de/0` 的
  标签是 `system_data_file:s0:c512,c768`，还带 MLS 类别），加 fsuid 也没用；
- 而且 `exec /system/bin/sh` 之后 Uid 又变回 `0 0 0 0`（mksh 启动时自己重设了 fsuid）。

### 结论

现有域里**没有一个**能同时满足 RootService 子进程的全部需要：
`exec sh`（`shell_exec` 的 execute）、读 `app_data_file`、`dac_override`、
`exec zygote_exec`、`binder → appdomain`。

### 可选后续（未实现）

1. 用 AVC 下毒给 `shell` 域补 `capability dac_override` + `app_data_file` 的目录/文件权限
   （需要重做 timer_dev 的节点下毒流程，注意 avc 节点是 LRU 缓存的）；
2. 改 Manager APK：把 libsu 的 `main.jar` 写到 shell 域可读的位置后重签安装；
3. 写一个自己的 ko，直接改 `main.jar` 的 inode SELinux sid（标成 shell 可读）；
4. 写一个自己的 ko，给 `shell` 域动态加 permissive / 改域表（有 HKIP 风险，谨慎）。
