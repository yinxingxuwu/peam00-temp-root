# PEAM00 临时 root（4.14.186 / ColorOS 12）

在 **OPPO Reno4 SE 5G（PEAM00）** 上，不解锁 BL、不刷机、不改系统分区，靠一条内核窗口写链拿到临时 root，
并把 **SukiSU-Nova**（KernelSU 的 fork）以内核模块（LKM）载入。

| | |
|---|---|
| 设备 | OPPO Reno4 SE 5G（PEAM00，MT6853） |
| 系统 | ColorOS 12 / Android 12（API 31） |
| 内核 | `4.14.186+` |
| 指纹 | `OPPO/PEAM00/OP4E6B:12/SP1A.210812.016/Q.14d87d9-1:user/release-keys` |
| 状态 | Enforcing、`perf_event_paranoid=-1`、安全补丁 2023-12-05 |

**这是什么**：一套内核侧提权方法（`exploit/`）+ 一个把整套流程搬进手机 App（`rootapp/`）+
让 SukiSU-Nova 能在这版 4.14 内核上载入的补丁（`suki/`）。

**这是什么人用的**：同机型同指纹（或相近的 4.14 厂商内核）上做内核研究、或者要用 root / LSPosed 的人。

**这不是什么**：

- 不是通用 4.14 方案：地址、窗口几何、KASLR 偏移全是照这版固件量出来的。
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
| 一次成功率 | 不是 100% | 崩 → kernel panic → 自动重启（见「已知问题」） |

## 从哪开始

[`docs/DEVICE-PEAM00.md`](docs/DEVICE-PEAM00.md) → [`docs/PITFALLS.md`](docs/PITFALLS.md)

## 怎么用

### 路线 A：电脑 + adb

payload 在 `exploit/payload/`（已编好的二进制 + 启动脚本）。

```bash
# 0. 开机完成（uptime 约 75s 以上）再跑
adb wait-for-device

# 1. 推到 /data/local/tmp/cb1/（脚本里路径写死是这里）
adb shell mkdir -p /data/local/tmp/cb1
adb push exploit/payload/. /data/local/tmp/cb1/
adb shell chmod 755 /data/local/tmp/cb1/g4k248 /data/local/tmp/cb1/bpfread_abs \
           /data/local/tmp/cb1/keyadd /data/local/tmp/cb1/launch_probe153.sh

# 2. warm：先以 shell 身份把这些文件摸一遍（让 SELinux 在 initialized=1 时把 inode 标签查好）
adb shell 'id; getenforce; env; insmod; ls /data/local/tmp/cb1; cat /proc/version; toybox | head -1; ps -A | head -1; chmod 755 /data/local/tmp/cb1/launch_probe153.sh'

# 3. 开窗
adb shell sh /data/local/tmp/cb1/launch_probe153.sh

# 4. 等 3~60 秒，看进度（以 "=== all done" 结尾）
adb shell cat /data/local/tmp/cb1/probe153.out

# 5. 验证
adb shell 'su -c id'
```

不想手动盯？跑状态机（崩了会等设备回来换 boot 重跑，最多 N 次）：

```bash
./exploit/auto_root.sh loop 6        # 需要 PATH 里有 adb，或 ADB=/path/to/adb
./exploit/auto_root.sh status        # 看 state.env / attempts.log
```

判定：`su` 能用 → DONE；kernelsu 已载但 su 不行 → 停；本 boot 已试过 → 停；崩/掉线 → 等设备回来换 boot 重跑。

### 路线 B：手机 App（Shizuku）

1. 装 [Shizuku](https://github.com/RikkaApps/Shizuku)，按它的引导用「无线调试」把服务启动起来（Android 11+ 需在系统设置里配对一次，手动）。
2. 装 `rootapp/dist/ksuadapt_rootapp.apk`，打开后授权 Shizuku（第一次会弹权限框）。
   （dist 里那份的签名 key 不在仓库里；自己 `rootapp/build/build_rootapp.sh` 重编会换签名，装之前先卸载旧的。）
3. 点「开 始」：Shizuku 的 shell 身份（uid 2000）→ 部署 payload（md5 校验）→ warm →
   `launch_probe151.sh` → 轮询 `probe151.out` 找到 `=== all done` → `su -c id` → 拉起 SukiSU 管理器。
4. 崩了（重启/掉线）：重新启动 Shizuku 后 App 会自动续跑；或再点一次「开始」。

> App 里的「无线调试」入口只是占位：没实现 Android 11+ 的无线调试配对（SPAKE2 + TLS + adb 认证），现在走 Shizuku。
>
> App 用 `launch_probe151.sh` + `g4k246`（pin：victim=7 / guard=6 / main=0）；
> 路线 A 用 `launch_probe153.sh` + `g4k248`（pin：victim=5 / guard=6 / main=0）。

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
 5  窗口里的 guard    bpfread_abs 读 H（builtin_trusted_keys 指针）→ keyadd 塞自签证书 → insmod kernelsu21v-signed.ko
 6  su             kernelsu 把 oplus_shell 放进 permissive_map → su 可用（uid 0）
```

8 轮 token 见 `exploit/launch_probe153.sh` 的 `G4_ROUNDS`；几何与偏移见 `docs/DEVICE-PEAM00.md`。

## 目录结构

```
exploit/            内核窗口链
  src/              g4_peam00.c（10028 行）、bpfread_abs.c、keyadd.c
                    + 头文件（target_peam00_legacy.h、g3_layout_peam00_ref.h、port/kernelsnitch/）
  payload/          编好的二进制与脚本（g4k248 / g4k246 / bpfread_abs / keyadd /
                    kernelsu21v-signed.ko / test_cert.der / launch_probe153.sh / launch_probe151.sh）
  launch_probe153.sh   路线 A 启动脚本（victim 钉 CPU5）
  launch_probe151.sh   路线 B（App）启动脚本（victim 钉 CPU7）
  auto_root.sh      host 侧状态机（崩后自动重试）
  build.sh          重新编译 g4k248
rootapp/            手机端 App（经 Shizuku 走完整条链）
  app/  build/  libs/  dist/ksuadapt_rootapp.apk
suki/               SukiSU-Nova 的 4.14 适配补丁（kernel/compat_414.c 等 41 个文件）
docs/               设备参数、坑位清单
```

## 已知问题 / 限制

- **偶发崩**：窗口链在 round 0 会崩（`Unable to handle kernel paging request at virtual address ffffff8000000038`、
  `pc rt_mutex_adjust_prio_chain+0x150`、`x27=ffffff8000000000`）→ kernel panic → 自动重启。`auto_root.sh` 当 crash 处理，
  等设备回来换 boot 重跑。
- **同一 boot 只试一次**：崩后状态脏，别在同一个 boot 再开窗。
- **/data/local/tmp/cb1 的残留**：旧 boot 建的 dyn_h 文件可能是别的 SELinux 标签（shell 删不掉），不影响。
- **重启后要重跑**（root 不持久）。
- 更多见 [`docs/PITFALLS.md`](docs/PITFALLS.md)。

## 致谢 / 参考

- [SukiSU-Nova](https://github.com/SukiSU-Nova/SukiSU-Nova)（本仓库 `suki/` 是它 commit `1439545` 上的 4.14 适配补丁）
- GhostLock / CVE-2026-43499（futex PI 悬空 waiter）的公开披露与各路 4.14 移植
- [guobao2333/GhostLock-MT6853-4.14.186-ColorOS11](https://github.com/guobao2333/GhostLock-MT6853-4.14.186-ColorOS11)
- [Shizuku](https://github.com/RikkaApps/Shizuku)

## 许可

本仓库自己的代码（`exploit/`、`rootapp/`、`docs/`）用 MIT；`suki/` 是对 GPL-3.0 的 SukiSU-Nova 的补丁，随上游 GPL-3.0。

> 仅供自己的设备研究。用之前先确认你清楚「重启就没了」以及崩了会重启这件事。
