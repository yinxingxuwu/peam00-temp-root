# 坑位清单（PEAM00 / 4.14.186）

按踩到的时间顺序，都是实测过的。改 `g4_peam00.c` 或重测前先看这一页。

## 窗口 / 触发

- **`G4_NO_ADJ=1` 必须开**：不开的话，窗口期里任何内核重入（`clock_adjtime`、`futex` 之类）都会把窗口
  `[E-0x250, E-0x148)` 抹掉。开了才稳。
- **`G4_ARM_GATE=1` 必须开**：没有 gate 的话 victim 可能在 main 准备好之前就 stamp 了（先后手靠 gate 同步）。
- **`G4_FAST_TRIGGER=1`**：stamp 之后主线程立刻 `sched_setscheduler`，中间别插别的。
- **pin**：`G4_PIN=1`，victim / guard / main 各钉一个核（`launch_probe156.sh` 里是 5 / 6 / 0）。不钉核会被迁移，
  E（victim 内核栈顶）就变了，窗口写歪。
- **`G4_RESTAMP` 判死**：在 wait 里重新 stamp 会把 `do_ip_setsockopt` 的栈 canary 打坏 →
  `stack-protector: Kernel stack is corrupted in: <addr>`（3/3 崩）。别再试。
- **同一 boot 只开一次窗**：崩过一次之后状态脏，换 boot（`adb reboot`）。

## 地址 / slide

- **slide 判定**要 2MB 对齐（`_text` 的低位要 0x80000 对齐），遇到过「可疑候选」要 STOP
  （日志里 `[perf] suspicious min offset … -> STOP`），不要硬写。
- **每 boot 的 slide 会改 cap 值的高位**（VAL 的低 21 位由静态地址定，高位随 slide）——
  实测有的 boot 里 cap 掩码没有 `CAP_SYS_ADMIN(21)`，所以有 `G4_CAP21=1`（+0x200000）。
- 静态地址写死在这版 4.14.186+ 里，换 ROM / 换内核请重新量（见 `DEVICE-PEAM00.md`）。

## cred 候选

- **cred 候选要 64 字节对齐过滤**（`cred_jar` 是 HWCACHE_ALIGN）——不过滤会挑到别的对象。
- **hits band 取 `[100, 6000]`**：真 cred 的 hits 大约 1000–2500；太大的（>6000）是假候选。
  曾用 `G4_GATE_HITS` 做重 fork 门控 + 门控失败退出。
- **选错候选的代价**：guard 自己拿不到 root（`after-write uid=2000`），然后后续写轮会写坏东西 → 崩。

## 轮次 / policy 交替

- **skip 轮不能打断 sched policy 交替**：4.14 的 `__sched_setscheduler` 在 `policy == p->policy`
  （且 nice 没变）时直接 `return 0`，**不会走 `rt_mutex_adjust_pi`**，那一轮就白写了。
  `G4K246` 用 `vic_pol` 跟踪 victim 当前 policy，skip 时不翻转。
- **`sched_setscheduler` 返回 0 不等于写成功**（同上：同 policy 早退）。看 `latch`/`dur` 和 token 输出。
- 写回 `selinux_state` 的那轮（第 7 轮）必须真的走 change 路径，否则 `initialized` 停在 0。

## SELinux / 窗口副作用

- **warm 必须做**：开窗前先用 shell 身份把 payload 文件都 `ls` / `insmod` / `cat /proc/version` 一遍。
  不 warm 的话，`initialized=0` 时第一次查 inode 标签会拿到坏 SID
  （dmesg：`security_sid_to_context_core: called before initial load_policy on unknown SID …`），
  窗口里 `exec` 被拒（`Permission denied`）。
- **回写 `selinux_state` 的落点**是 `selinux_state - 2`（`0xffffff800b21599e + slide`），
  写进去一个内核指针当「安全值」。副作用：`checkreqprot` 变 255、`OPENPERM/EXTSOCKCLASS` 变 0——
  实测无功能故障（`checkreqprot` 只影响 mmap/mprotect；OPENPERM/EXTSOCKCLASS=0 更宽松）。
- **restore 失败 / 中途崩**：`initialized=0` → dmesg 刷屏、`/proc/self/attr/current` EINVAL、exec 被拒、
  `adb reboot` 失效 → **长按电源键强制重启**。
- **`selinux_state` 清零**期间 `checkreqprot` 等位的值不用在意；
  `initialized=0` 时 `cache_sid` 会把所有 SID 缓存成 1 —— 所以后来加了「defer cache_sid 到 initialized 恢复之后」
  （kernelsu18 起，见 `suki/`）。

## 窗口里的 guard

- **guard 是 fork 出来的子进程**（`G4_FORK_GUARD`），在同一个窗口里干活：
  `bpfread_abs` 读 `H` → `keyadd` → `insmod kernelsu22v-signed.ko`（PEAM00；PEAT00 是 `kernelsu21v-peat00-signed.ko`）。
- **guard 干活的顺序**：`insmod` 必须在窗口关掉之前完成（`G4_GUARD_CMD` / `G4_GUARD_CMD2` 分开）。
- **`bpfread_abs` 需要 perf 读原语**：它用 `perf_event_open` 的采样读内存；先确认 perf 可用。
- **`keyadd` 之前要先改 key 的 perm**（`dyn:0x90 = VAL`，`H+0x90` 是 `builtin_trusted_keys` 那枚 key 的 perm 字段）。
  不改的话 `add_key` 会被拒 / insmod 报 `Required key not available`。
- **H 每次 boot 不同**（`builtin_trusted_keys` 的堆对象），所以第 6 轮是 `dyn:` 动态地址。

## SukiSU-Nova / 模块

- **4.14 没有 `CONFIG_KPROBES`**：kprobe 型功能（reboot kprobe、avc_spoof）不可用；
  reboot magic 走 syscall hook（`ksu_hook_reboot`）。
- **4.14 没有 seccomp action cache**：`ksu_disable_seccomp()` 把整张 filter 清掉（per-process，仅当前进程），
  su 路径和 manager 进程各调一次；不要想「恢复过滤模式」——filter 已经释放，装回去 `reboot` magic 又会被拦。
- **`security_secctx_to_secid` 失败时 transive 回退到 init sid** → `exec sh` 落到 `u:r:oplus_shell:s0`；
  这个域默认不在 `permissive_map` 里 → 要把 `oplus_shell` 加进 `compat_414.c` 的 permissive_map 默认列表。
- **`oplus_root_check`** 会杀 exec 的 su（原厂 hook），kernelsu 里已打补丁。
- **`MODVERSIONS`**：`__versions` 不匹配会 `ENOEXEC` 或 `disagrees about version of symbol module_layout`；
  我们的做法是改 ko 的 `__versions`（blank 掉 CRC）。
- **模块签名**：`MODULE_SIG_FORCE` 下要先把自己给的证书 `add_key` 进 `builtin_trusted_keys`，
  insmod 才不报 `Required key not available`。
- **`KALLSYMS_ALL=n`**：data 符号（`proc_mounts_operations` 等）不在 `/proc/kallsyms` 里 →
  从 Image 的 relocation 表里算（`mount_hide.c` 里有 fallback）。
- **4.14 rwsem 尺寸 0x48**（这版 OPPO 尾部多 16 字节）：`DECLARE_RWSEM` 只有 0x38 → `down_read` 里
  `add_owner` 读 NULL 崩（`umount_paths` 打开就崩）。`kernelsu21v` 用 0x48 的存储修了。
- **版本号**：`KSU_VERSION` 由 `Kbuild` 算（`VERSION_BASE 30000 + commit_count + OFFSET 996`），
  拉不到 commit count 时回落到 30000——所以有时是 35192 有时是 30000，不影响功能。

## 管理器 / crowning / [ksu_driver] fd（「未安装」的坑）

- **管理器「未安装」不等于 kernelsu 没载**：su 可用、`/proc/modules` 有 `kernelsu`，但 SukiSU 管理器显示「未安装」时，
  先看**管理器进程有没有 `[ksu_driver]` fd**：
  `su -c 'ls -l /proc/$(pidof com.sukisu.nova)/fd | grep -i ksu'`（期望 `N -> anon_inode:[ksu_driver]`）。
- **fd 是 `setuid_hook` 给的**：zygote 对 manager uid 做 setresuid 时内核才把 `[ksu_driver]` 装进那个进程。
  管理器进程如果在 kernelsu 装载前就已经活着，`am start` 只把旧进程拉到前台、**不会重新走 setresuid** → 没 fd → 界面「未安装」。
  实测（run149）：旧 pid 9912 无 fd，`am start`/home+`am start` 都没用（pid 不变）；**`am force-stop com.sukisu.nova` + `am start`**
  → 新 pid 19670，dmesg `ksu fd installed: 3 for pid 19670`，`fd 3 -> anon_inode:[ksu_driver]`，界面「工作中」。
  RootApp 的 `openManagerNow()` 已内置 `am force-stop com.sukisu.nova` 再 `am start`。
- **管理器包名必须是 `com.sukisu.nova`**（`pm list packages | grep -i sukisu`）。
- **crowning**：late-load 时 `track_throne` 读 `/data/system/packages.list` 找管理器，
  `Searching manager com.sukisu.nova...` → `/data/app` 深度 2 搜 `base.apk` → `Found manager base.apk ..., is_manager: 1` →
  `Crowning manager: uid=<uid>`。dmesg 里看到 `Crowning manager` 的 uid 应等于 `dumpsys package com.sukisu.nova | grep userId`。
  没有 `Crowning manager`：先确认管理器已安装且包名/签名对（`is_manager: 1`），实在不行重装管理器后重新载 kernelsu。
- **附：`is_manager: 0`** → APK 不是官方签名（换了包 / 换了签名），换回官方 SukiSU Nova。

## 测试时的小坑

- **`monkey -p <pkg> ... 1` 会把「自动旋转」打开**（Monkey 收尾会注入 rotation 事件）——测完发现
  `accelerometer_rotation` 变 1 别怪系统；启动 app 用 `am start -n ...`。
- **`adb reboot` 在 `selinux_state.initialized=0` 时是无效的**（要等 restore 或长按电源）。
- **`/data/local/tmp/cb1` 里旧 boot 建的 `dyn_h*.txt` 删不掉**（标签变了）——换文件名；
  `launch_probe156.sh` 用的是 `dyn_h27.txt`，`launch_probe151_peat00.sh` 用 `dyn_h25.txt`。
- **adb 的 TMP**：Windows 下 `TMP` 不能指到没权限的地方，否则 adb 起不来（设 `TMP=...\.tmp_ndk`）。
- **Android 12 上 `adb install` 用 `su -c 'pm install -r ...'` 装**（3 方安装要写 `pm` 的权限）。
