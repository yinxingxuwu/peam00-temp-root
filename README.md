# PEAM00 临时 root（4.14.186 / ColorOS 12）

> **新客户端 TideRoot**：`lsprivapp/` 是 2026-12 的自动重试 + 自动激活 App（KASLR image 目标、
> 双 binary/策略切换、自动 CPU 优先 6/7 大核、动态设备/内核适配、boot_id 续跑）。
> 源码与成品 APK 见 [`lsprivapp/README.md`](lsprivapp/README.md) 和
> `lsprivapp/dist/tideroot_1.0.apk`。旧的 `rootapp/`、`exploit/`、`suki/` 保留为历史/底层参考。

在 **OPPO Reno4 SE 5G（PEAM00）** 上，不解锁 BL、不刷机、不改系统分区，靠一条内核窗口写链拿到临时 root，
并把 **SukiSU-Nova**（KernelSU 的 fork）以内核模块（LKM）载入。
同一套代码也带上了 **PEAT00** 的适配 payload（已由社区真机实测），以及新机型的离线「自动适配」工具（`tools/` + App 内入口，见
[`docs/AUTOPORT.md`](docs/AUTOPORT.md)）。

| | |
|---|---|
| 设备（实测） | OPPO Reno4 SE 5G（PEAM00，MT6853） |
| 系统 | ColorOS 12 / Android 12（API 31） |
| 内核 | `4.14.186+` |
| 指纹 | `OPPO/PEAM00/OP4E6B:12/SP1A.210812.016/Q.14d87d9-1:user/release-keys` |
| 状态 | Enforcing、`perf_event_paranoid=-1`、安全补丁 2023-12-05 |

**这是什么**：一套内核侧提权方法（`exploit/`）+ 一个把整套流程搬进手机 App（`rootapp/`）+
让 SukiSU-Nova 能在这版 4.14 内核上载入并加载的补丁（`suki/`）+ 离线自动适配（`tools/`、`docs/AUTOPORT.md`）。

**这是什么人用的**：同机型同指纹（或相近的 4.14 厂商内核）上做内核研究、或者要用 root / LSPosed 的人。

**这不是什么**：

- 不是通用 4.14 方案：地址、窗口几何、KASLR 偏移是按 PEAM00 这版固件量出来的；别的机型要 `tools/autotarget.py`
  / App 的「自选 boot.img 自动适配」自己推，而且目前只有 PEAM00 真机跑通了整条链。
- 不是解锁 BL / 刷机 / 持久 root：**每次重启都要重跑**（重启后 kernelsu 就没了）。
- 不是 100% 成功：窗口链偶发 kernel panic 自动重启，重跑即可（`auto_root.sh` 会自己重试）。

## 能力矩阵

| 能力 | 状态 | 判据 |
|---|---|---|
| 8 字节内核窗口写 | 支持 | 8 轮 token 全部写成功 |
| 临时 root（uid 0） | 支持 | `su -c id` → `uid=0(root) … context=u:r:oplus_shell:s0` |
| SukiSU-Nova 以 LKM 载入 | 支持 | `/proc/modules` 里有 `kernelsu`；管理器「工作中」 |
| SukiSU 管理器 / 超级用户 | 支持 | 超级用户列表 1 / 161，MT 管理器拿 ROOT |
| 软重启（不丢 kernelsu） | 支持 | `ksud soft-reboot` 后 boot_id 不变、su 照常 |
| Zygisk / LSPosed | 支持 | LSPosed 2.2.0「已激活」；最小 Xposed 模块实测 `HOOKED-BY-LSPOSED-2.2.0` |
| 跨重启保留 | 不支持 | 重启后 kernelsu 掉，要重跑 |
| 一次成功率 | 不是 100% | 崩 → kernel panic → 自动重启（见「已知问题」；verify250 12 发 1 成 11 崩） |

## 从哪开始

[`docs/DEVICE-PEAM00.md`](docs/DEVICE-PEAM00.md) → [`docs/PITFALLS.md`](docs/PITFALLS.md) → [`docs/AUTOPORT.md`](docs/AUTOPORT.md)

## 多机型 / 自动适配

**4.14 门槛**：App 的自动适配和 `AutoTarget` 只接受 release 以 `4.14.` 开头的内核；4.9 / 4.19 直接拒绝（弹「不支持的机型」，不写文件）。

| 机型 | 内核 | 状态 |
|---|---|---|
| PEAM00（OPPO Reno4 SE 5G） | 4.14.186+ | 实测通过（payload 见下） |
| PEAT00 | 4.14.186+ | 实测通过（wlt743 真机，PEAT00_11_F.22；payload 见下） |
| OPPO A53（PECT30） | 4.14.186+ | autoport 推出 32/0（上机 App 与宿主 JVM 逐键一致） |
| OPPO A72（PDYT20） | 4.14.186+ | autoport 推出 32/0（同上；布局与 PEAT00 一致） |
| OPPO A9（PCAT10） | 4.14.186+ | autoport 21/11（没开 KALLSYMS_ALL，数据符号缺 → 11 项未知） |
| OPPO Reno（PCAT00） | 4.9.227-perf+ | 不支持（非 4.14） |
| OPPO Reno4（PDPT00） | 4.19.157-perf+ | 不支持（非 4.14） |
| OPPO Reno4 Pro（PDNT00） | 4.19.157-perf+ | 不支持（非 4.14） |

- **PEAM00 实测 payload**（`exploit/payload/peam00/`）：`g4k250` + `kernelsu22v-signed.ko` + `launch_probe156.sh` + `profile-peam00.json`。
- **PEAT00 备选 payload**（`exploit/payload/peat00/`）：`g4k249_peat00` + `kernelsu21v-peat00-signed.ko` + `launch_probe151_peat00.sh` + `profile-peat00.json`。
  8 个 compat_414 地址 = PEAM00 的 +0x1000（`sys_call_table` 0x9cfd000、`mntns_ops` 0x9d15e80、`proc_*_ops` 0x9d17130/0x9d17220/0x9d17310），
  其余数据符号/偏移不变；**已由 PEAT00 真机实测通过（临时 root uid=0、context u:r:oplus_shell:s0，SukiSU-Nova 可加载模块；重启后失效）**。
- **TideRoot v2.3 单 APK（2026-12-30）**：
  - **执行策略四项**：`自动（KASLR image 优先，旧候选兜底）`、`旧候选 pick=5 兼容`、`旧 g4 快速（短窗口，不黑屏）`、`实验：permissive 策略（仍会黑屏）`。激活方式仍三项独立（标准 / 软重启 / 不执行任何操作）。
  - **旧 g4 快速修复**：每次运行使用唯一 `dyn_h27_<pid>_<epoch>.txt`（避免上一发 root 创建成 unlabeled 后 shell 写不进）、成功判据收紧为 `all done + ka=0 + ir=0 + mg=0`（不再假成功）、标准激活改为 detached root 脚本（`setsid`，`stop/start zygote` + ksud + `ACT_DONE`，不再被 stop zygote 带死）、激活日志写到 App 外部 files 目录并由 App 本地恢复（BOOT_COMPLETED 后不依赖 Shizuku 直接 DONE）；窗口后 App/zygote 用外部日志确认，不再误 reboot。
  - **实测（PEAM00，2026-12-29/30）**：g4 窗口约 8 秒成功，`ksu=1`、SELinux Enforcing，zygote/system_server/SystemUI 从开机存活不黑不重启；g4+不执行激活 2 发成功；g4+标准激活：boot 不变、K=1、zygote/lspd/zygiskd64 起来，`G4_ACT_START+ACT_DONE` 写入外部日志，App 恢复 DONE。g4 窗口单发约 6/7（约 86%）；失败（偶发 kernel panic 重启或校验不过）后自动重试，两发累计约 98%+；重启后需重新启动 Shizuku 才会续跑。
  - **实验 permissive**：能加载 permissive policy 并跑完 W5/W4，但 policy 只能在 W2 root 后的 B 阶段加载，W1→B 约 100 秒 allow-all 仍会杀 App/框架，**不能避免黑屏**；仅作实验保留。
  - **Zygisk Next 1.5.4 兼容提示**：1.5.4 要求 KernelSU UAPI 7+（KernelSU 3.3.2+）；当前临时 root 的 SukiSU-Nova 3.0.0（`kernelsu22v-signed.ko` / `kernelsu21v-peat00-signed.ko`）为 UAPI 6，请用 **Zygisk Next 1.5.3**（UAPI 6 可用，LSPosed 正常）；新版 SukiSU-Nova 需把 `suki/peam00-4.14.patch` 移植到上游 HEAD 并重编 LKM，尚未完成。
- **自动适配**：`tools/autotarget.py`（PC，Image+kallsyms → target JSON/.h）；App 里「**自选 boot.img 自动适配**」
  （纯手机构建，自带 `BootImg/Kallsyms/A64/AutoTarget` 的 Java 移植，选一个 boot.img 即可出 JSON）；
  宿主 JVM 回归用 `tools/autoport_host/AutoTargetCli.java`。用法、32 个字段与限制见 [`docs/AUTOPORT.md`](docs/AUTOPORT.md)。
- **自动推不出来的**：C 类 ROM/厂商专属（`oplus_root_check` 补丁行为、SELinux 类型 id / permissive_map、seccomp、bootreason 等）、
  `fair_sched_class`、以及没有 KALLSYMS_ALL 时的数据符号（a9 那样）。这些会列在 JSON 的 `unknown` 里，不猜。

## 怎么用

### 路线 A：电脑 + adb（PEAM00 实测）

payload 在 `exploit/payload/`：公共文件在顶层，机型目录里是 4 个同名文件（脚本按 `/data/local/tmp/cb1/` 根目录找文件，推的时候把机型目录内容也放到 cb1 根下）。

```bash
# 0. 开机完成（uptime 约 75s 以上）再跑
adb wait-for-device

# 1. 推到 /data/local/tmp/cb1/（PEAM00；PEAT00 把 peam00 换成 peat00）
adb shell mkdir -p /data/local/tmp/cb1
adb push exploit/payload/bpfread_abs exploit/payload/keyadd exploit/payload/test_cert.der /data/local/tmp/cb1/
adb push exploit/payload/peam00/. /data/local/tmp/cb1/
adb shell chmod 755 /data/local/tmp/cb1/g4k250 /data/local/tmp/cb1/bpfread_abs \
           /data/local/tmp/cb1/keyadd /data/local/tmp/cb1/launch_probe156.sh

# 2. warm：先以 shell 身份把这些文件摸一遍（让 SELinux 在 initialized=1 时把 inode 标签查好）
adb shell 'id; getenforce; env; insmod; ls /data/local/tmp/cb1; cat /proc/version; toybox | head -1; ps -A | head -1; chmod 755 /data/local/tmp/cb1/launch_probe156.sh'

# 3. 开窗
adb shell sh /data/local/tmp/cb1/launch_probe156.sh 0

# 4. 等 3~60 秒，看进度（以 "=== all done" 结尾）
adb shell cat /data/local/tmp/cb1/probe156.out

# 5. 验证
adb shell 'su -c id'
```

PEAT00 的启动脚本是 `launch_probe151_peat00.sh`，输出是 `probe151p.out`（版本差异见目录里两个脚本）。
PEAT00 已由社区真机（PEAT00_11_F.22，4.14.186+）实测通过（payload g4k249_peat00 + launch_probe151_peat00.sh）；重启后临时 root 失效。

不想手动盯？跑状态机（PEAM00；崩了会等设备回来换 boot 重跑，最多 N 次）：

```bash
./exploit/auto_root.sh loop 6        # 需要 PATH 里有 adb，或 ADB=/path/to/adb
./exploit/auto_root.sh status        # 看 exploit/auto/state.env / attempts.log
```

判定：`su` 能用 → DONE；kernelsu 已载但 su 不行 → 停；本 boot 已试过 → 停；崩/掉线 → 等设备回来换 boot 重跑。

重新编译 payload：`NDK=/path/to/android-ndk ./exploit/build.sh`（`src/g4_peam00.c` → `payload/peam00/g4k250`；
`src/g4_peat00.c` → `payload/peat00/g4k249_peat00`）。

### 路线 B：手机 App（Shizuku）

1. 装 [Shizuku](https://github.com/RikkaApps/Shizuku)，按它的引导用「无线调试」把服务启动起来（Android 11+ 需在系统设置里配对一次，手动）。
2. 装 `rootapp/dist/ksuadapt_rootapp.apk`，打开后授权 Shizuku（第一次会弹权限框）。
   （dist 里那份的签名 key 不在仓库里；自己 `rootapp/build/build_rootapp.sh` 重编会换签名，装之前先卸载旧的。）
3. 点「开始」：Shizuku 的 shell 身份（uid 2000）→ 按机型探测结果部署 payload（md5 校验）→ warm →
   `launch_probe156.sh`（PEAM00）/ `launch_probe151_peat00.sh`（PEAT00）→ 轮询 probe 输出找到 `=== all done` →
   `su -c id` → 拉起 SukiSU 管理器。
4. 崩了（重启/掉线）：重新启动 Shizuku 后 App 会自动续跑；或再点一次「开始」。

新版 UI / 行为（2026-12-20）：

- **状态卡**（首页顶部）：Root 状态（已 Root（kernelsu 已载）/ 未 Root）、机型（`PEAM00 · 已实测` 或 `未适配 …`）、内核（`4.14.186+`）、
  通道状态（Shizuku 未运行 / 运行中·未授权 / 运行中·已授权 / 已连接，点它看怎么启动 Shizuku）。
- **机型探测**：按 `uname -r`、`ro.product.model/device`、`ro.build.fingerprint`、`/proc/version`（内核 build 时间串）
  对 `rootapp/app/assets/devices/*.json` 打分匹配（version 全文=100，fingerprint=90，release+model=70，release+device=60）；
  匹配到显示「已适配：PEAM00」（PEAT00 现已实测 verified:true，显示「已实测」），点开「机型探测」对话框可复制/导出（`files/device_profile.txt`）。
  未知机型显示「未适配：<model> · <uname>」。
- **自选 boot.img 自动适配 ›**：选一个 boot.img → Java 版 autoport 出 target JSON（`files/autoport/target-autogen.{json,h}`），
  仅支持 4.14 内核（详见 [`docs/AUTOPORT.md`](docs/AUTOPORT.md)）。
- **日志卡**：终端样式日志（按级别着色），可清空；长按标题开 12 项调试面板。
- **打开 SukiSU 管理器**会先 `am force-stop com.sukisu.nova` 再 `am start`（避免旧进程拿不到 `[ksu_driver]` fd 显示「未安装」，见「已知问题」）。

> App 里的「无线调试」入口只是占位：没实现 Android 11+ 的无线调试配对（SPAKE2 + TLS + adb 认证），现在走 Shizuku。
>
> PEAM00 payload：`g4k250` + `kernelsu22v-signed.ko` + `launch_probe156.sh` + `profile-peam00.json`（+ 公共 `bpfread_abs`、`keyadd`、`test_cert.der`，共 7 个）。
> PEAT00 payload：`g4k249_peat00` + `kernelsu21v-peat00-signed.ko` + `launch_probe151_peat00.sh` + `profile-peat00.json`（同 7 个结构）。

### 后果说明

- root 只对当前 boot 有效。手动重启、kernel panic 自动重启、掉电后都要重跑。
- 窗口里会把 SELinux 的 `initialized` 清掉（`selinux_state`），最后一轮再写回一个「安全值」。
- 中间崩了 / restore 没写成：设备可能半残（dmesg 刷 `security_sid_to_context_core: called before initial load_policy on unknown SID`、
  `adb reboot` 失效、exec 被拒），**长按电源键强制重启**就恢复了。

## 原理（简版）

```
 0  perf 泄露     perf SAMPLE_IP 采样 → KASLR slide；perf SP 采样 → victim 内核栈 E
 1  GhostLock      futex PI（CVE-2026-43499）回滚后 task->pi_blocked_on 悬空，还指着已出栈的 waiter
 2  开窗           victim: setsockopt(MCAST_BLOCK_SOURCE) 把 0x108 B 假 waiter 贴回那块栈窗 [E-0x250, E-0x148)
 3  进门           main: sched_setscheduler(victim) → rt_mutex_adjust_prio_chain → rb_erase_cached → 8 字节写
 4  8 轮写         selinux_state → cred+0x24 → cred+0x04 → 两次零写铺垫 → cred+0x40(cap_bset) → H+0x90 → selinux_state 写回
 5  窗口里的 guard    bpfread_abs 读 H（builtin_trusted_keys 指针）→ keyadd 塞自签证书 → insmod kernelsu22v-signed.ko（PEAM00）
 6  su             kernelsu 把 oplus_shell 放进 permissive_map → su 可用（uid 0）
```

8 轮 token 见 `exploit/payload/peam00/launch_probe156.sh` 的 `G4_ROUNDS`；g4k250 通过 `G4_PROFILE=<profile.json>` 读地址常量；
几何与偏移见 `docs/DEVICE-PEAM00.md`。

## 目录结构

```
exploit/            内核窗口链
  src/              g4_peam00.c、g4_peat00.c、bpfread_abs.c、keyadd.c
                    + 头文件（target_peam00_legacy.h、target_peat00_legacy.h、g3_layout_peam00_ref.h、port/kernelsnitch/）
  payload/          公共：bpfread_abs / keyadd / test_cert.der
    peam00/         g4k250 / kernelsu22v-signed.ko / launch_probe156.sh / profile-peam00.json
    peat00/         g4k249_peat00 / kernelsu21v-peat00-signed.ko / launch_probe151_peat00.sh / profile-peat00.json
  auto_root.sh      host 侧状态机（PEAM00；launch_probe156.sh + g4k250，崩后自动重试）
  build.sh          重新编译 g4k250 / g4k249_peat00
rootapp/            手机端 App（经 Shizuku 走完整条链）
  app/              源码（MainActivity + autoport/）+ assets（devices/、payloads/、公共二进制）
  build/build_rootapp.sh  相对路径构建脚本（keystore 自动生成到 build/，不进仓库）
  libs/             Shizuku 13.1.0 API 的 jar
  dist/ksuadapt_rootapp.apk  最新构建（2026-12-20 14:28，3118493 B）
tools/              离线自动适配
  autotarget.py     PC：Image + kallsyms → target .h/.json
  autoport_host/AutoTargetCli.java   宿主 JVM 回归 CLI（用 App 里同一份 autoport 代码）
docs/               设备参数（DEVICE-PEAM00.md）、坑位清单（PITFALLS.md）、自动适配（AUTOPORT.md）
suki/               SukiSU-Nova 的 4.14 适配补丁（kernel/compat_414.c 等 41 个文件）
```

## 已知问题 / 限制

- **偶发崩**：窗口链在 round 0 会崩（`Unable to handle kernel paging request at virtual address ffffff8000000038`、
  `pc rt_mutex_adjust_prio_chain+0x150`、`x27=ffffff8000000000`）→ kernel panic → 自动重启。`auto_root.sh` 当 crash 处理，
  等设备回来换 boot 重跑。崩率不稳：旧 verify250（`g4k248` + `launch_probe153.sh`，12 发）**1 成 11 崩（≈91.7%）**；
  当前 `g4k250` + 修复后 App 流程（2026-12-29/30，PEAM00 小样本）实测单发 **6/7 成功（约 86%，1 次在 round0 同签名崩）**，
  失败后自动重试两发累计约 98%+、多发接近 100%；重启后需重新启动 Shizuku 才会续跑。
- **同一 boot 只试一次**：崩后状态脏，别在同一个 boot 再开窗。
- **/data/local/tmp/cb1 的残留**：旧 boot 建的文件可能是别的 SELinux 标签（shell 删不掉）；当前 g4 脚本每次运行使用唯一 `dyn_h27_<pid>_<epoch>.txt`（PEAT00 为 `dyn_h25_...`），旧固定名残留不再影响。
- **重启后要重跑**（root 不持久）。
- **管理器显示「未安装」**（真我 V23 / RMX3571 案例）：如果管理器进程在 kernelsu 装载前就已经活着，`am start` 只是把旧进程拉回前台，
  不会重新走 setresuid → 拿不到 `[ksu_driver]` fd → 界面「未安装」。**`am force-stop com.sukisu.nova` 再 `am start` 即可**
  （RootApp 的「打开 SukiSU」已经内置 force-stop）。排查：`su -c 'ls -l /proc/$(pidof com.sukisu.nova)/fd | grep ksu'`、
  `dmesg | grep -E 'Crowning manager|ksu fd installed'`。详见 `docs/PITFALLS.md`。
- 更多见 [`docs/PITFALLS.md`](docs/PITFALLS.md)。

## 致谢 / 参考

- [SukiSU-Nova](https://github.com/SukiSU-Nova/SukiSU-Nova)（本仓库 `suki/` 是它 commit `1439545` 上的 4.14 适配补丁）
- GhostLock / CVE-2026-43499（futex PI 悬空 waiter）的公开披露与各路 4.14 移植
- [guobao2333/GhostLock-MT6853-4.14.186-ColorOS11](https://github.com/guobao2333/GhostLock-MT6853-4.14.186-ColorOS11)
- [Shizuku](https://github.com/RikkaApps/Shizuku)

## 许可

本仓库自己的代码（`exploit/`、`rootapp/`、`tools/`、`docs/`）用 MIT；`suki/` 是对 GPL-3.0 的 SukiSU-Nova 的补丁，随上游 GPL-3.0。

> 仅供自己的设备研究。用之前先确认你清楚「重启就没了」以及崩了会重启这件事。


## TideRoot v2.4 · 自动适配与双机型 payload

- **自动识别 PEAM00 / PEAT00**：TideRoot 按机型自动选内置 g4 payload（PEAM00 `assets/g4/`，PEAT00 `assets/g4_peat00/`，各 7 文件）；未知机型提示未内置整链 payload 并阻止 g4。PEAT00 payload 沿用社区真机验证的 g4k249_peat00 + 专属 LKM + 唯一 `dyn_h25` 修复，TideRoot 的 PEAT00 分支仅静态核对（资产/md5/路径/dex），未在本机外真机复跑。
- **自选 boot.img 自动适配（仅静态）**：设置卡新增“自选 boot.img 自动适配”，移植 rootapp 的 autoport（4.14.x，仅推导 32 项 target 常量），写 `autoport/target-autogen.json/.h` 并展示 derived/unknown、十六进制 image_base/stext；**不替换运行时 boot/profile，g4 运行仍用本机内置 payload；未知机型不会运行**。
- **自动适配结果样本**：A53/PDYT20 32/32（仅静态、缺专属 LKM，不能直接 root）；A9 21/11；OPPO Reno3 5G（用户提供 `boot.img`，4.14.186+，syms 131854）**21/32、缺 11 项核心数据符号**（task_comm/cred offsets、init_task/init_cred/selinux_state、sys_call_table/mntns_ops/proc_* ops），只能静态部分分析，不能生成可运行 payload；reno 4.9/reno4 4.19 拒绝。
- **v2.4 APK**：md5 `f90b094a8f00e8bd3917cf4bb8ca0792`，6,453,309 B；dist/Release 同步更新。详细限制见 `lsprivapp/README.md`。


## TideRoot v2.5 · autoport 33 项（fair_sched_class 自动推导）+ PDYT20(A72) 借用 PEAT00 payload

- **fair_sched_class 自动推导**：autoport 从 boot.img 的 rela 表找 `dequeue_task_fair` 槽并校验 `enqueue_task_fair/pick_next_task_fair/put_prev_task_fair` 邻域；Reno3/A9 有 vendor 副本时用 idle sched_class 邻域消歧。推导项 32→33：PEAM00/A53/A72 均 33/33；Reno3/A9 22/33（仍缺 11 个核心数据符号）。
- **g4-profile-autogen.json**：九字段齐（image_base/init_task/init_cred/selinux_state/copy_from_user/do_ipv6_setsockopt/task_real_cred/task_cred/fair_sched_class）时生成，6 个可选/诊断字段写 0；提示仍受 G4_ROUNDS 固定地址与专属 LKM 限制，不能自动运行；运行时仍只用内置 payload。
- **PDYT20（OPPO A72）自动映射**：检测 PDYT20/OP4E21 → 自动复用 PEAT00 payload（g4_peat00/ 7 文件）；显示真实机型 PDYT20/A72，注明“借用 PEAT00 payload（社区适配，未实测）”。来源为他人改版旧 RootApp 的 pdyt20.json（verified=false；该 APK 仅加 PDYT20 映射 + 内置 SukiSU 管理器；无 A53/A9 专用 payload/设备项——A53 33/33、A9 22/33 只是 autoport 静态可推，不能当已 root 支持）。
- **v2.5 APK**：md5 `d5c867de3ba0244015e40ada452a659a`，6,453,309 B；dist/Release 同步更新。


## TideRoot v2.6 · autoport 34 项（新增 builtin_trusted_keys 自动推导）

- autoport 新增 `builtin_trusted_keys` 推导：反汇编 `restrict_link_by_builtin_trusted`，`adrp+ldr` 取 `page+imm`，唯一候选才采用（不猜）。PEAM00=`0xffffff800b11dec0`、A53=`0xffffff800b150df0`、A72=`0xffffff800b11dec0`（Reno3=`0xffffff800a74eac8`、A9=`0xffffff800a0100d0`）。
- 推导项 33→34：PEAM00/A53/A72 34/34；Reno3/A9 23/34（unknown 11 不变：task_comm/task_real_cred/task_cred/init_task/init_cred/selinux_state/sys_call_table/mntns_ops/proc_mounts_ops/proc_mountinfo_ops/proc_mountstats_ops）。
- target-autogen.json/.h 含 `builtin_trusted_keys`（h 里 `BUILTIN_TRUSTED_KEYS_OFF`）；9 字段 g4-profile-autogen 逻辑不变；运行时仍只用内置 payload（PEAM00/PEAT00；PDYT20 借用 PEAT00 未实测），自选 boot 仍静态、不替换运行时 profile。
- **v2.6 APK**：md5 `799f5a53effbdc2c0b1f6cf41fc517ed`，6,453,309 B；dist/Release 同步更新。


## TideRoot v2.7 · autoport 37 项（零区 VAL 自动选择 + g4-runplan 模板）

- autoport 新增零区 VAL 自动推导：`g4_val_sel`（Image 零区 1MB 对齐、byte2 非 0 候选取 VA 最高）、`g4_val_cap_align`（镜像末尾后 1MB 对齐且 bit21 置位）、`g4_val_cap=align-2`；Kallsyms 在内部拷贝上重定位，不污染原始 Image。
- 实测：PEAM00 `0xffffff800ad00000 / 0xffffff800af00000 / 0xffffff800aeffffe`（与现用脚本等价）；A53 `0xffffff8009d00000 / 0xffffff800b200000 / 0xffffff800b1ffffe`（真机 37/37，生成 runplan）；A72 同 PEAM00；Reno3 26/37（unknown 11）；A9 25/37（unknown 12，g4_val_sel 无候选）。
- 37/37 + 九字段 + builtin_trusted_keys 齐时生成 `autoport/g4-runplan-autogen.txt`（G4_ROUNDS 字符串、guard_H_addr 等）；仍缺专属 LKM，不能自动运行；自选 boot 仍仅静态、不替换运行时 payload。
- **v2.7 APK**：md5 `7e03a0d494253f097de4a036fe720631`，6,453,309 B；dist/Release 同步更新。
