# TideRoot（lsprivapp）

OPPO Reno4 SE 5G（PEAM00，ColorOS 12 / Android 12，内核 4.14.186+）的临时 root +
SukiSU-Nova（LKM）+ LSPosed 2.2.0 自动激活 App。

这是 TideRoot 的 Android 客户端源码与预编译资产。它通过 Shizuku 以 shell 身份启动
`lsprivilege`（PEAM00 4.14 移植版），走完 W1 SELinux → W2 cred → W5 key perm /
KernelSU 模块加载 → W4 SELinux 还原 → 自动激活的流程。**重启后 root 失效，需要重跑。**

## 当前版本

- 应用名：`TideRoot`（包名仍为 `com.ksuadapt.lspriv`，升级安装不丢数据）
- 版本：1.0（APK `lsprivapp/dist/tideroot_1.0.apk`，md5 `31d06107c5cff8b4ed965c7a3de9bde2`，4,904,465 B）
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
