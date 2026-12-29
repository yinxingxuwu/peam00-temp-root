# TideRoot（lsprivapp）

OPPO Reno4 SE 5G（PEAM00，ColorOS 12 / Android 12，内核 4.14.186+）的临时 root +
SukiSU-Nova（LKM）+ LSPosed 2.2.0 自动激活 App。

这是 TideRoot 的 Android 客户端源码与预编译资产。它通过 Shizuku 以 shell 身份启动
`lsprivilege`（PEAM00 4.14 移植版），走完 W1 SELinux → W2 cred → W5 key perm /
KernelSU 模块加载 → W4 SELinux 还原 → 自动激活的流程。**重启后 root 失效，需要重跑。**

## 当前版本

- 应用名：`TideRoot`（包名仍为 `com.ksuadapt.lspriv`，升级安装不丢数据）
- 版本：1.0（APK `lsprivapp/dist/tideroot_1.0.apk`，md5 `7e03a0d494253f097de4a036fe720631`，6,453,309 B）
- profile：4.14.186+，`prepare_max_attempts=6`、`prepare_timeout_ms=360000`
- 主二进制（自动策略）：`346a319180c7efe2a6fcc187c5ef8f8e`，3,088,904 B
- 兼容二进制（旧候选策略）：`6fa1112062ebbac034847a5a353c11fa`，3,089,160 B
- profile.bin：`7dc08d8600dac030c95a3b3c8d959e3c`，1,927 B

## 功能

- **KASLR image 目标**：perf 采样内核 IP 推 KASLR slide，W1/W2b/W4/W5 的静态符号走 image 映射地址，
  不再只靠 memstart 候选抽奖。
- **执行策略可选**：
  - 自动（推荐）：主 binary `346a3191`，KASLR image 优先，perf 失败回退 memstart 候选；
  - 旧候选 pick=5：兼容 binary `6fa11120` + `LSPRIVILEGE_STRATEGY=memstart`，跳过 perf slide。
- **激活方式可选**：默认「标准（停/启 zygote）」；新增「软重启（ksud soft-reboot）」——软重启模式下 App 写 `activate_soft.sh` wrapper 让父进程自激活执行 `ksud post-fs-data` + `ksud soft-reboot`；实测 clean boot `935e2df4`：start 03:44:52 → W1 03:45:22 → child root 03:46:48 → W5 result 03:47:21 → `auto-activate started ks=activate_soft.sh`/done rc=0 03:47:53 → LSPosed bridge 03:48:23 → App 探针 DONE 03:54:23；**boot_id 不变、uptime 连续、K=1、Enforcing、lspd 14367、SystemUI/zygote 正常**，一次成功（软重启 1/1）。
- **执行策略四项**：`自动（KASLR image 优先，旧候选兜底）`、`旧候选 pick=5 兼容`、`旧 g4 快速（短窗口，不黑屏）`、`实验：permissive 策略（仍会黑屏）`。
  - **旧 g4 快速**：内置 `app/assets/g4/` 7 文件，部署到 `/data/local/tmp/cb1`。2026-12-29/30 修复：每次运行唯一 `dyn_h27_<pid>_<epoch>.txt`（旧固定名被上一发 root 建为 unlabeled 后 shell 写不进）；成功判据收紧为 `probe156.out` 同时含 `all done + ka=0 + ir=0 + mg=0`（不再假成功）；标准激活改为 `$KS debug su` 内 `setsid` 的 detached root 脚本（stop/start zygote + ksud + `ACT_DONE`，不再被 stop zygote 带死）；激活日志写到 App 外部 files 目录（`g4_activate_<N>_<boot6>.log`），`recoverG4InFlight`/`kickWorker` 支持 Shizuku 未运行也本地确认 DONE，不误 reboot。
  - **实测**：PEAM00 g4 窗口约 8 秒成功，`ksu=1`、Enforcing、zygote/system_server/SystemUI 从开机存活、不黑不重启（g4+不执行激活 2 发成功）；g4+标准激活 boot 不变、K=1、lspd/zygiskd64 起来，外部日志 `G4_ACT_START+ACT_DONE`，App 恢复 DONE。单发约 6/7（86%，1 次 round0 同签名崩）；失败后自动重试累计两发约 98%+，重启后需重新启动 Shizuku 才续跑。
  - **实验 permissive**：能加载 policy_perm 跑完 W5/W4，但 policy 只能在 W2 root 后的 B 阶段加载，W1→B 约 100 秒 allow-all 仍会杀 App/框架，**不能避免黑屏**；UI/日志已标实验。
  - **自动机型识别（v2.4）**：`Tune.deviceTarget()` 按 Build.MODEL/ro.product.model/指纹识别 PEAM00 / PEAT00，自动选择内置 payload：PEAM00 用 `assets/g4/`（g4k250/launch_probe156.sh/profile-peam00.json/kernelsu22v-signed.ko），PEAT00 用 `assets/g4_peat00/`（g4k249_peat00/launch_probe151_peat00.sh/profile-peat00.json/kernelsu21v-peat00-signed.ko，含唯一 `dyn_h25_…` 修复）；未知机型不跑 g4（提示未内置整链 payload）。PEAT00 内置 payload 来自社区真机验证，TideRoot 里 PEAT00 分支仅完成静态核对（资产/md5/路径/dex），本轮未在 PEAT00 真机复跑。
- **自选 boot.img 自动适配（v2.4，仅静态推导）**：设置卡入口“自选 boot.img 自动适配”，SAF 选 boot.img/raw Image/gz（v0-v4，拒绝 VNDRBOOT），旧 rootapp 的 `autoport`（A64/AutoTarget/BootImg/Kallsyms）已移植到 `com.ksuadapt.lspriv.autoport`；仅接受 4.14.x，推导 37 项并写 App 私有 `autoport/target-autogen.json/.h`，UI 展示 derived/unknown、十六进制 image_base/stext 和 unknown 列表。**注意：自选 boot 只做静态分析，不替换运行时 payload/profile；实际 g4 仍用内置 PEAM00/PEAT00 payload，未知机型不会运行。**
  - 样本结果：PEAM00/PEAT00 旧记录 32/0；PECT30（A53）/PDYT20（A72）boot.img 37/0（仅静态适配，整链未验证、缺专属 LKM，不能直接 root）；A9 25/37（缺数据符号）；**OPPO Reno3 5G boot.img（4.14.186+，md5 bab6535a…，syms 131854）26/37**，unknown 11=[task_comm, task_real_cred, task_cred, init_task, init_cred, selinux_state, sys_call_table, mntns_ops, proc_mounts_ops, proc_mountinfo_ops, proc_mountstats_ops] → 仅静态部分适配，无法生成可运行 payload；reno 4.9.227/reno4 4.19.157 拒绝。
  - 若 autoport 结果含 g4 profile 九字段（image_base/init_task/init_cred/selinux_state/copy_from_user/do_ipv6_setsockopt/task_real_cred/task_cred）会另写 `g4-profile-autogen.json`，并提示仍缺 `fair_sched_class/oracle/oracle2/oracle3/cpu_pct/cpu_pct_m/paranoid_tbl`，不能自动跑。
- **v2.7 零区 VAL 自动选择（34→37 项）**：
  - `Kallsyms.parse` 改为在内部拷贝上 applyRela（不再污染调用方原始 Image）。AutoTarget 新增：`g4_val_sel`（扫描 Image 连续零区 run≥0x40，取首个 1MB 对齐 VA 且 `((v>>16)&0x1f)!=0`；多个有效候选取 **VA 最高**）、`g4_val_cap_align`（alignUp(base+len, 1MB) 并循环到 bit21 置位）、`g4_val_cap = align-2`；无候选 null 不猜。
  - 实测：PEAM00 `sel=0xffffff800ad00000 cap_align=0xffffff800af00000 cap=0xffffff800aeffffe`（与现用脚本等价）；A53 `sel=0xffffff8009d00000 cap_align=0xffffff800b200000 cap=0xffffff800b1ffffe`（真机 autoport 实测 37/37，8445ms）；A72 同 PEAM00；Reno3 26/37（unknown 11）；A9 25/37（unknown 12：原 11 + g4_val_sel 无候选）。
  - 九字段 + builtin_trusted_keys + 三项零区全齐时写 App 私有 `autoport/g4-runplan-autogen.txt`（profile=autogen、各地址、G4_ROUNDS 字符串、guard_H_addr）；G4_ROUNDS 用 `abs:<cap_align+0xc>+slide`、`abs:<cap_align+0x10>+slide`、`cred+0x40=<val_cap>+slide`、`dyn:0x90=<val_cap>+slide`、`abs:<selinux_state-2>+slide=<val_sel>+slide`；提示仍缺专属 LKM、不能自动运行；运行时仍只用内置 payload。
- **v2.6 新增 `builtin_trusted_keys` 自动推导（33→34 项）**：反汇编 `restrict_link_by_builtin_trusted`，找 `adrp xN,#page` 后 ≤6 条内同一基址 `ldr xM,[xN,#imm]`，target=page+imm（无符号 64 位）；候选唯一才采用，否则 null 不猜。PEAM00=`0xffffff800b11dec0`（与 launch 脚本 `bpfread_abs $TXT 0xffffff800b11dec0` 一致）、A53=`0xffffff800b150df0`、A72=`0xffffff800b11dec0`；Reno3=`0xffffff800a74eac8`、A9=`0xffffff800a0100d0`。样本：PEAM00/A53/A72 34/34；Reno3/A9 25/37、unknown 11 不变。target-autogen.json/.h 含该字段（h 的 `BUILTIN_TRUSTED_KEYS_OFF`），不写进 g4 profile 九字段；运行时仍只用内置 payload，不自动运行自选 boot。
- **v2.5 自动推导增强与 PDYT20 兼容**：
  - autoport 新增 `fair_sched_class` 自动推导：在 rela 表里找 `dequeue_task_fair` 的槽并校验 `enqueue_task_fair`（slot−8）、`pick_next_task_fair`（slot+0x20）、`put_prev_task_fair`（slot+0x28）邻域；Reno3/A9 等存在 vendor 副本时用 idle sched_class 邻域（`switched_to_idle/prio_changed_idle/pick_next_task_idle`）消歧，不唯一/校验不过则 null 进 unknown，不猜。推导项 32→34。
  - 实测：PEAM00/A53/A72 均 **37/37**（A53 fair=`0xffffff80096ed040`，PEAM00/A72=`0xffffff800970d090`）；Reno3 **26/37、unknown 11**；A9 **25/37、unknown 12**（g4_val_sel 无候选）（名单不变：task_comm, task_real_cred, task_cred, init_task, init_cred, selinux_state, sys_call_table, mntns_ops, proc_mounts_ops, proc_mountinfo_ops, proc_mountstats_ops）。
  - 9 字段齐全（image_base/init_task/init_cred/selinux_state/copy_from_user/do_ipv6_setsockopt/task_real_cred/task_cred/fair_sched_class）时写 `autoport/g4-profile-autogen.json`，其余 6 个可选/诊断字段（oracle/oracle2/oracle3/cpu_pct/cpu_pct_m/paranoid_tbl）写 0；提示整链仍受 G4_ROUNDS 固定地址与专属 LKM 限制，**不能自动运行**；运行时仍只用内置 payload。
  - **PDYT20（OPPO A72）自动识别**：Tune.deviceTarget() 检测到 PDYT20（或 fingerprint 含 PDYT20/OP4E21）→ 自动复用 PEAT00 payload（`g4_peat00/` 7 文件），真实机型标签仍显示 PDYT20/A72，状态/日志注明“PDYT20（A72）借用 PEAT00 payload（社区适配，未实测）”；未知机型仍阻止。来源：他人改版旧 RootApp 的 `pdyt20.json`（label `PDYT20 (借用 PEAT00 参数)`，verified=false）——该 APK 仅加了 PDYT20 映射并内置 SukiSU 管理器，**没有 A53/A9 专用 payload/设备项**；A53/A9 只是 autoport 静态可推（PECT30 33/33、A9 25/37），不能当已 root 支持。
- **Zygisk Next 1.5.4** 要求 UAPI 7+（KernelSU 3.3.2+）；当前 SukiSU-Nova 3.0.0 LKM 为 UAPI 6，请用 **Zygisk Next 1.5.3**（UAPI 6 可用，LSPosed 正常）。
- **激活方式**（独立一行，可和执行策略自由组合）：`标准（停/启 zygote，推荐）`、`软重启（ksud soft-reboot）`、`不执行任何操作（只跑 exploit，不激活）`。不执行任何操作模式不启动 watcher、不传 `LSPRIVILEGE_KS`（native 输出 `[auto-activate] skipped (no LSPRIVILEGE_KS)`）、不调 zygote，适合还没装 LSPosed 的用户；成功后状态为 `NO_ACTIVATE`「已加载 KernelSU / 未执行激活操作（LSPosed 未加载）」，不会误报已激活。
- **防黑屏开关（默认开）**：开始 exploit 前通过 Shizuku 保存并设置 `screen_off_timeout=1800000`、`stay_on_while_plugged_in=7`、`lockscreen.disabled=1`，结束后/下次连接时恢复原值。只能减少息屏/锁屏，不阻止 allow-all 窗口内 zygote/SystemUI 崩溃导致的黑屏；真正短窗口不黑屏方向见 Release 里的旧 g4 快速方案。
- **本地 ACT_DONE 确认（不依赖 Shizuku）**：当 runlog 成功判据满足、`/data/local/tmp/lspriv/.auto_activate.log` 含独立行 `ACT_DONE` 且本地 `boot_id` 与 attempt 的 `bootIdBefore` 相同，App 直接 `success(DONE)`（日志「本地 ACT_DONE 确认」），不再卡在 `WAIT_SHIZUKU`；Shizuku 连上后再用探针复核。软重启/标准激活都适用。
- **通用根管理器检测**：支持 SukiSU-Nova（`com.sukisu.nova`）、KernelSU（`me.weishu.kernelsu`）、KernelSU Next（`com.rifsxd.ksunext`）、Magisk（`com.topjohnwu.magisk`）、APatch（`me.bmax.apatch`）、Kitsune Mask（`io.github.huskydg.magisk`）；`<queries>` 已补包可见性。检测分 `kernelsu` 模块 / `magiskd|magisk64` / `apd|kpatch`；行副标题动态显示已加载/未加载/未连接 Shizuku；点击打开已加载或已安装的管理器，多个时弹列表选择。本 App 仍只激活 SukiSU-Nova（`Tune.KS_PATH` 不变）。
- **自动 CPU**：读取 `/proc/self/status` 的 `Cpus_allowed_list`，优先取编号最大的两个核
  （PEAM00 = 6/7 大核）；也可在界面手动选 0/1、0/2、0/3、1/2、2/3、4/5、4/6、6/7。
- **自动适配/兼容检查**：动态读取设备/SoC/内核；按内核 release 前缀匹配 `profile.bin`
  （当前内置 4.14.186 前缀）；不匹配时状态卡显示“未适配”并阻止启动。
- **不重启尝试**：成功后不整机重启（只停/启 zygote 和 system_server 以加载 LSPosed，boot_id 不变）；
  失败且 runlog 没有任何内核写/W2 标记时，同 boot 直接下一发；已经发生 W1/W2/W5/W4 的失败仍会重启
  （同 boot 重跑会累积 parked root child 并瞬态改动 `init_cred`，不安全）。
- **父进程 OOM 保护**：lspriv 后台启动，`$!` 写入 `/data/local/tmp/lspriv/.watch.pid`；
  rooted child 在 W5 读取后把 lspriv 父进程的 `oom_score_adj` 设为 -1000，试图避免 W4 大内存
  阶段被 LMK 杀。（watcher 脚本仍保留，但早期会被 LMK 杀，父进程自激活才是主路径。）
- **自动激活**：W5 complete 后 exploit 父进程自己 fork/exec `TideRoot` 传入的 `LSPRIVILEGE_KS`
  （SukiSU 的 `liblaapkjdiji.so debug su`），跑 stop zygote → ksud post-fs-data → start zygote
  → ksud services → ksud boot-completed；不依赖 App/watcher 存活。
- **重启续跑**：`BootReceiver` / `RetryService` 在 `retryActive` 时拉起服务，用
  `/proc/sys/kernel/random/boot_id` 判断是否真重启（BOOT_COUNT 只作 fallback）；
  设备重启后 Shizuku 不会自启，App 停在 `WAIT_SHIZUKU`，需要解锁一次并手动启动 Shizuku，
  binder 重连后自动继续下一发。
- UI：根管理器真实检测（SukiSU-Nova 已加载/未加载/未连接 Shizuku）并可打开 SukiSU 管理器；
  CPU 选择、执行策略、运行详情（boot/配置/日志/复制日志/停止重试）、自动重试开关。

## Native 改动说明

完整方法源码在 `lsprivapp/native/LSPrivilege-peam00/`（清理后的工作树，基于 `LSPosed/LSPrivilege`
commit `bf8761c`，GPL-3.0），方法链路、环境变量和构建步骤见
[`lsprivapp/native/README.md`](native/README.md)；`lsprivapp/native/peam00-lsprivilege.patch` 是相对
基线的 native 改动合集（perf KASLR slide → image 映射目标、父进程自动激活 `LSPRIVILEGE_KS`、
CPU 环境变量覆盖、旧候选策略切换、已移除的 early-gate 实验）。预编译的两个 binary 已放在
`app/assets/`；要改 native 可直接用完整源码里的 `python build.py userspace` 重编。

## 目录

```
app/                        Android 源码与资产
  src/main/java/...         MainActivity / RetryService / Tune / Prefs / Deployer / ...
  assets/lsprivilege        主二进制 346a3191…（自动策略）
  assets/lsprivilege_legacy 兼容二进制 6fa11120…（旧候选策略）
  assets/profile.bin        4.14.186+ profile（6 次 / 360s）
  assets/bpfread_abs、keyadd、test_cert.der、kernelsu22v-signed.ko
build/build_lsprivapp.sh    使用 Android SDK build-tools 的编译脚本
libs/                       Shizuku API jar
dist/tideroot_1.0.apk       已签名成品 APK
```

## 构建

需要 Android SDK（build-tools 含 d8/aapt2/apksigner）与 JDK。`build/build_lsprivapp.sh` 顶部
有 `ANDROID_SDK`、`BUILD_TOOLS`、`PLATFORM` 路径，按本机环境改；构建产物在 `build/out/`。

## 使用

1. 安装 `dist/tideroot_1.0.apk`，解锁一次屏幕并启动 Shizuku（无线调试 / 配对，授予 TideRoot 权限）。
2. 打开 TideRoot，确认状态卡“受支持”（内核匹配 4.14.186+）。
3. 点“执行”。窗口期间不要再调用 Shizuku shell / adb shell（App 日志会显示“W1→W4 完成前不调用 Shizuku shell”），
   保持屏幕常亮、App 可被 LMK 杀（激活由父进程自完成）。
4. 成功后界面显示“已激活 KernelSU + LSPosed”；设备不重启，boot_id 不变。

## “不黑屏”方向（旧 g4 短窗口快速方案）

当前 LSPrivilege 链的 allow-all 窗口（W1→B）约 105 秒，zygote/system_server 会在此期间崩溃导致黑屏；W4 写回只能让系统恢复，不能阻止窗口期黑屏。permissive policy 只能在 W2 root 后的 B 阶段加载，仍然太晚，因此保留为实验（UI 已标“仍会黑屏”）。

**可用方案是执行策略第三项“旧 g4 快速（短窗口，不黑屏）”**：5~8 轮写 token 压在秒级~约 60 秒短窗口内，实测 PEAM00 约 8 秒完成 root+加载 KernelSU，不黑不重启；支持三种激活方式（标准 detached 激活已验证可加载 LSPosed 并本地日志确认 DONE；不执行任何操作只 root；软重启）。
**成功率**：g4 窗口单发约 6/7（86%，2026-12-29/30 PEAM00 小样本；1 次崩在旧签名 `rt_mutex_adjust_prio_chain+0x150` round0）；失败后自动重试，两发累计约 98%+、多发接近 100%，但 kernel panic 失败会重启设备，重启后 Shizuku 服务消失，需要用户重新启动 Shizuku 后 App 才自动续跑。CPU5 绑核 A/B（1 成 1 败 1 崩）未优于默认 CPU7，保持默认。

## 已知限制与成功率

- 仅验证 **OPPO Reno4 SE 5G / PEAM00 / ColorOS 12 / 4.14.186+**。其他内核/机型需要对应 release 的
  profile、符号 offset、结构布局、route 几何、静态地址与匹配的 `kernelsu` 模块/ksud，
  不是只靠 CPU 或 profile 匹配就能移植。
- **单发不是 100%**：截至 2026-12-29 的小样本（主 binary 346a3191，8 发）全链有效成功 5/8 ≈ 62.5%；
  其中 auto 6/7 为 3/5，W1 在 6/7 下 4/5、W1 之后 5/6。W1 多播 route 偶发在（8 发中 2 次）
  `re-stamping with setsockopt#2` 后重启；W4 heap spray 阶段也存在窗口期设备掉线。
  profile 6/360 下理论双页门约 92.6%，但不覆盖 W1 route 与窗口死亡。
- 失败后自动重启续跑需要每次解锁一次 + 手动启动 Shizuku。
- 不是解锁 BL / 刷机 / 持久 root；不改系统分区，重启后 root 失效需要重跑。

## 安全 / 授权提示

本项目仅用于本人设备的内核研究与临时调试用途。设备解锁与 root 会降低系统安全性；
刷写或运行前请确认你有设备的所有权与操作授权。许可证见仓库根目录 `LICENSE`。


## v2.4 自动适配限制（务必读）

- 自选 boot.img **不会**改变 TideRoot 运行时使用的 boot/profile；它只是把 `target-autogen.json/.h` 写到 App 私有目录（`/data/user/0/com.ksuadapt.lspriv/files/autoport/`），供查看/复制/后续人工适配使用。g4 运行时只用本机内置 payload（PEAM00/PEAT00）。
- 要让 A53/A72 等新机型真正自动 root，仍需：① 自动推导/确认 g4 profile 剩余 7 个地址（fair_sched_class/oracle*/cpu_pct*/paranoid_tbl）；② 为该机型生成匹配的 kernelsu414 LKM（compat_414 的 sys_call_table/mntns_ops/proc_* ops 等）；③ 处理 ROM 专属 C 类 hook（oplus_root_check/SELinux 类型/permissive_map/seccomp/bootreason）；④ 真机整链验证。目前只有 PEAM00/PEAT00 有完整内置 payload。
