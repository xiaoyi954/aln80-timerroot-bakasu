# 05 · 以 root 身份启动 Shizuku（实机验证）

**结论**：在本次启动的环境里（TimerRoot + BakaSU ko 已加载、BakaSU `su` 可用），
在 root shell 中运行 Shizuku APK 自带的 `libshizuku.so` starter，就把 Shizuku 的
`shizuku_server` 以 **uid 0、全 capability、Seccomp 0** 启动起来了，Shizuku Manager 和
多个应用经 binder 连上了它。SELinux 域仍是 `u:r:shell:s0`（见第 6 节限制）。

设备上测了两次（`bk11` 与 `bk17`），两次都成功：

| 轮次 | shizuku_server pid | Uid | CapEff | Seccomp | 域 |
|---|---:|---|---|---|---|
| bk11 (2026-12-21 08:29) | 15683 | 0 0 0 0 | `000001ffffffffff` | 0 | `u:r:shell:s0` |
| bk17 (2026-12-21 09:01) | 10620 | 0 0 0 0 | `000001ffffffffff` | 0 | `u:r:shell:s0` |

---

## 1. Shizuku 的 starter 是什么

`moe.shizuku.privileged.api` 的 APK 里带了一个 16680 字节的可执行文件
`lib/arm64/libshizuku.so`（ELF aarch64 PIE，NDK r29-beta1 编译，stripped）。
它不是库，是 **Shizuku 的 starter**（包名 `rikka.shizuku`）：

- 参数：`--apk=<Shizuku base.apk 路径>`（没有就从 `pm path` 里取不到的报错）；
- 需要以 root 或 adb（uid 2000/0）身份运行（否则打印
  `fatal: run Shizuku from non root nor adb user`）；
- 行为（字符串/流程）：
  - `info: killing old process...`：杀旧的 `shizuku_server`；
  - `info: switching mount namespace to init...`：切到 init 的挂载命名空间
    （`/proc/1/ns/mnt`，`setns`）；
  - `info: starting server...` → fork + `exec app_process`
    `rikka.shizuku.server.ShizukuService`（classpath 为 APK 里的 dex），
    `info: shizuku_server pid is <pid>`；
  - 还会尝试切 cgroup（`/acct`、`/sys/fs/cgroup`、`/dev/memcg/apps`、`/dev/cg2_bpf`），
    失败只打印 `warn: can't switch cgroup`，不影响启动。

APK 路径（本次）：

```
/data/app/~~kq7DF_ycmvmBWrdSbGEQgw==/moe.shizuku.privileged.api-1C2pnHpkGW63dVf8IScZMA==/
```

`libshizuku.so` 实测 md5：`24cfabcfe55e665fecae845bccde7111`。

## 2. 准备工作

在设备已有 root（BakaSU `su`）的前提下：

```sh
# 1) 把 starter 拷到 /data/local/tmp（adb shell 身份 2000，可写）
adb shell 'cp "/data/app/~~kq7DF_ycmvmBWrdSbGEQgw==/moe.shizuku.privileged.api-1C2pnHpkGW63dVf8IScZMA==/lib/arm64/libshizuku.so" /data/local/tmp/libshizuku.so && chmod 755 /data/local/tmp/libshizuku.so'
adb shell 'md5sum /data/local/tmp/libshizuku.so'   # 24cfabcfe55e665fecae845bccde7111

# 2) 建一个可写日志文件（关键！）
#    root shell 是 u:r:shell:s0，对 /data/local/tmp（属主 shell:shell 771）
#    没有 dac_override，**不能在该目录创建文件**。必须先用 adb shell（uid 2000）建好并
#    给 666 权限。
adb shell 'touch /data/local/tmp/shizuku.log; chmod 666 /data/local/tmp/shizuku.log'

# 3) 把启动脚本放到设备
adb push tools/start_shizuku.sh /data/local/tmp/start_shizuku.sh
adb shell 'chmod 755 /data/local/tmp/start_shizuku.sh'
```

`tools/start_shizuku.sh` 做的事（在 root shell 里运行）：

```sh
PKG=moe.shizuku.privileged.api
APK=$(pm path $PKG | head -1 | sed 's/^package://')     # 或 "$1" 传入
ST=/data/local/tmp/libshizuku.so
LOG=/data/local/tmp/shizuku.log
("$ST" --apk="$APK" > "$LOG" 2>&1 &)
sleep 4
cat "$LOG"
pid=$(pidof shizuku_server); grep -E '^Uid|^Gid|^Seccomp|^CapEff' /proc/$pid/status
cat /proc/$pid/attr/current
```

## 3. 启动（在 BakaSU root shell 里）

上一步（`docs/03`、`docs/04`）完成之后：`kernelsu.ko` Live、manager stub 生效、
`ksud_bakasu debug su` 可用。然后：

```sh
adb shell 'printf "sh /data/local/tmp/start_shizuku.sh\nexit\n" | /data/local/tmp/ksud_bakasu debug su 2>&1 | tail -20'
```

第一次（bk11）实际输出：

```
== start ==
== log ==
warn: can't switch cgroup
info: switching mount namespace to init...
info: starter begin
info: killing old process...
info: use apk path from argv
info: apk path is /data/app/~~kq7DF_ycmvmBWrdSbGEQgw==/moe.shizuku.privileged.api-1C2pnHpkGW63dVf8IScZMA==/base.apk
info: starting server...
info: shizuku_server pid is 15683
info: shizuku_starter exit with 0
== ps ==
root         15683     1 5454644 147236 __arm64_sys_epoll_pwait 0 S shizuku_server
== done ==
```

（原始日志：`logs/shizuku_starter.log`）

## 4. 验证（bk17 的第二轮）

进程状态（`logs/shizuku_bk17.txt`）：

```
Uid:            0 0 0 0
Gid:            0 0 0 0
CapEff:         000001ffffffffff
Seccomp:        0
Seccomp_filters:0
domain:         u:r:shell:s0
```

logcat 显示 Shizuku Manager（`moe.shizuku.privileged.api`, uid 10236）和
`com.shizuku.uninstaller`（uid 10245）的 provider 由 **caller pid = 10620（shizuku_server）**
拉起，并且 binder 正常：

```
I ContentProviderHelper: Successfully start provider ContentProviderRecord{… moe.shizuku.privileged.api/
    moe.shizuku.manager.ShizukuManagerProvider} launchingApp=ProcessRecord{… 10790:moe.shizuku.privileged.api/u0a236}
    caller pid= 10620
V BinderSender: Uid 10079 starts
V BinderSender: Uid 10161 starts
```

bk11 那轮的 logcat（`logs/shizuku_logcat_tail.log`）能看到：
`Service : send binder to user app moe.shizuku.privileged.api in user 0`、
`ShizukuApplication: attachApplication`。

也就是说：**shizuku_server 以 root 身份运行，Shizuku Manager 已连上它**。
应用侧只要在 Shizuku 里授权，就能通过这个 root server 调用系统 API。

## 5. 为什么这样能行

- Shizuku 的 server 是普通 `app_process` 进程：它对 root 的要求只是
  **uid 0 + capability**（做 binder 服务、调 `system_server`、`pm` 等），
  **不要求换 SELinux 域**；
- 我们的 `su` 正好是 uid 0 + `CapEff=0x1ffffffffff` + Seccomp 已禁用；
- starter 自己会 `setns` 到 init 的 mount namespace（需要 CAP_SYS_ADMIN 类操作，
  但它有全 cap，实际能过），再 fork。

## 6. 已知限制（务必看）

1. **域仍是 `u:r:shell:s0`**：server 不能写 `/data/user_de`、`/data/data` 之类。
   logcat 实际出现：
   `W ConfigManager: failed to write state: java.io.IOException: Failed to create directory for
   /data/user_de/0/com.android.shell/shizuku.json.new`
   → Shizuku 的授权配置存不下来（不影响 server 本身在本次运行里的功能）。
2. **全部是内存态**：重启后 `kernelsu.ko`、AVC 下毒、`shizuku_server` 全没了；
   要重跑 exploit 并再启动一次 Shizuku（`tools/run_flow.sh` 一条龙）。
3. 因为 server 是 shell 域，只靠 uid 0 能过的调用没问题；涉及文件写（/data 等）
   的调用仍会被 SELinux 拒。
