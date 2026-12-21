# 08 · 权限矩阵、没做到的事、后续路线

## 1. 当前 root 的权限矩阵（本次启动内，SELinux 域 `u:r:shell:s0`）

| 能力 | 状态 | 说明 |
|---|---|---|
| uid=0 / gid=0（DAC root） | ✅ | `ksud_bakasu debug su`、`shizuku_server` |
| CapEff = `0x1ffffffffff`（全 cap） | ✅ | `escape_with_root_profile` 填满；`Seccomp 0` |
| 加载未签名内核模块（`init_module`） | ✅ | 靠 AVC 下毒 + `sig_enforce=0`；本次由 `timer_dev` 完成 |
| 继续用 TimerRoot 写内核内存（零写/指针写/avc 下毒） | ✅ | `timer_dev` 可重跑 plant（本次启动内） |
| KSU ioctl（GET_INFO / GET_MANAGERS / GET_MANAGER_APPID…） | ✅ | root 下拿 fd 后可调 |
| 以 root 启动 Shizuku server | ✅ | `docs/05` |
| 以 root 启动其它不换域的 `app_process`/native 程序 | ✅ | 只要它不写被 SELinux 拦的路径 |
| 写 `/data`、`/data/adb`、`/data/system`、`/data/user_de` | ❌ | shell 域无 `system_data_file` 写规则；无 `dac_override` |
| `capable()` 类操作（mount、chown、ptrace 别人、setenforce…） | ❌ | 只有 CAP_SETUID、CAP_SYS_MODULE 被 AVC 放行 |
| 给 `ksu_cred` 换域、授权落盘（`/data/adb/ksu/.allowlist`） | ❌ | `ksu_cred` 也是 shell 域 |
| BakaSU Manager UI 的超级用户授权页 | ❌ | libsu RootService 读不到 `main.jar`（`docs/04`） |
| 用户态模块 / Zygisk / LSPosed | ❌ | borrowed 模式没有模块挂载、没有 `ksu` 域、`/data/adb` 不可写、无持久化 |
| 重启后保持 | ❌ | 全部是内存态：AVC 下毒、`sig_enforce`、已加载的 ko、shizuku_server 都没了 |

## 2. 为什么「即使移交给 BakaSU 了，也刷不了模块」

- BakaSU 内核里**没有**内置 zygisk；Zygisk 实现（ZygiskNext / ReZygisk）都是
  `/data/adb/modules` 下的用户态模块；
- 模块靠内核 init rc `exec u:r:ksu:s0 root -- /data/adb/ksud post-fs-data` 触发 ——
  这台机器策略里没有 `ksu` 域，`exec` 换域失败；borrowed 模式也没有注册 execve hooks
  做模块挂载（magic mount / overlay）；
- `/data/adb` 当前不可写，ksud 二进制、`.allowlist`、模块目录都放不进去；
- 就算换域成功（能给 `/data` 写），这套 root 也只存在于本次启动内存里：
  重启后没有任何机制会自动重跑 exploit/加载 ko，模块脚本也不会被执行。

## 3. 为什么「软重启」也救不了

- 软重启（`setprop ctl.restart zygote` / `stop; start`）本身能让旧的挂载/zygote 视图
  刷新，但**当前 shell 域 su 直接调用不了**：`ctl_default_prop` 的
  `property_service set` 只给了 system_server/system_app 等域，shell 是被 dontaudit 的；
  对 `zygote` 也没有 `process signal` 权限；
- 如果先换成高权域（比如 system_server 或 init 域）再软重启，是可行的 —— 但那一步
  （换域）还没成功；而且 borrowed 模式内核侧压根没有模块机制要挂。

## 4. 下一步候选（按性价比）

1. **让 shell 域能读 `app_data_file` + 有 `dac_override`**（修 Manager UI）：
   用 AVC 下毒补两个节点（`capability` 类的 dac_override/dac_read_search；`app_data_file`
   目录/文件的 open/read/search），或者写一个自编 ko 直接改 `main.jar` 的 inode sid，
   或把 `main.jar` 写到 shell 可读路径后重签 APK。
2. **换域**：自写一个 ko，在 `commit_creds` 之后把当前任务的
   `cred->security`（selinux blob）的 sid 改成 `init` 域（或 `system_server`）的 sid
   —— 不要动 policydb（HKIP 保护 `CONFIG_HKIP_SELINUX_PROT=y`）；也可以让内核线程
   （kernel sid=1，有 `system_data_file` 写权限）代写 `/data`。
3. **换域后的权限**：`system_server` 有 `system_data_file` 目录/文件 create/write/
   rename/unlink 全套；但它对 `shell_exec` 没有 execute（`sh` 起不来，实测 EACCES），
   换域后要注意选择能 exec 的域，或用 ko 直接做操作不落 sh。
4. 持久化：目前没有路径（BL 锁、分区只读、init 不执行 `/data` 下任意脚本）。
   所有成果都是「本次启动内」的。

## 5. 合规与安全提示

- 仅在自己拥有的设备上测试；本仓库不含一键解锁、不含引导修改、不触碰任何凭据。
- 过程中多次出现内核 panic 自动重启（不砖机，重启即复原）。
- 这些内容仅供安全研究/学习；请勿用于他人设备。
