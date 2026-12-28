# TideRoot Native（LSPrivilege 4.14 / PEAM00）

这里是 `lsprivapp` 使用的 native 方法源码，基于 [LSPosed/LSPrivilege](https://github.com/LSPosed/LSPrivilege)
（本地基线 commit `bf8761c`，GPL-3.0，许可证见 `LSPrivilege-peam00/LICENSE` / `NOTICE`）。
`LSPrivilege-peam00/` 是清理过构建产物后的完整工作树（约 8 MB / 477 个文件），
`peam00-lsprivilege.patch` 是相对上述基线的 unified diff，便于和上游对照。

## 方法链路（PEAM00 / ColorOS 12 / 4.14.186+）

1. **KASLR slide 泄漏**：`perf_event_open(PERF_TYPE_SOFTWARE / PERF_COUNT_SW_CPU_CLOCK, sample_period=5000,
   PERF_SAMPLE_IP, exclude_user/hv/idle)` 采样内核 IP；对离线 kallsyms 的 nominal 符号
   （`el0_svc_naked+8`、`oplus_root_check+0x10`、`is_unlocked` 等）多符号投票，得到 2 MiB 对齐的
   slide = `ip - nominal`。
2. **Image 映射目标**：`ResolvedAddresses.enable_image_alias(slide)`；W1/W4 的 `selinux_state`、
   W2b 的 `init_cred+8`、credential refs、`init_task`/`root_task_group`、W5 的
   `builtin_trusted_keys` 等静态对象改用 `nominal image + slide`。这样不再依赖每个 boot 随机的
   `memstart_addr` 候选抽奖（旧路径保留：perf 泄漏失败时回退 `memstart_pick` 候选）。
3. **W1 SELinux**：multicast waiter route 向 `selinux_state` 写零/leaf 值（4.14 无 `enforcing` 字段，
   清头字节让 SELinux 初始化态失效，进入 allow-all 窗口）。
4. **W2 credential**：KernelSnitch 泄漏 `mm_struct` 页地址，构造 payload 页，向目标 task 的 cred
   写入 `init_cred`；W2b 修复 `init_cred+8`，rooted child 获得 uid 0。
5. **W5 KernelSU / key perm**：通过 rooted child 读 `builtin_trusted_keys` 地址，写 key permission
   位（`require_usr_write`），child 跑 `keyadd`/`insmod` 加载 `kernelsu22v-signed.ko`，随后 `D`
   drop caches；模块加载成功且 rooted child 存活。
6. **W4 SELinux 还原**：再次用 route 写 `selinux_state` 恢复 initialized 位；`selinux_restored_verify`。
7. **父进程自动激活**：W5 complete 后 exploit 父进程（不是 App/watcher）fork/exec
   `LSPRIVILEGE_KS`（SukiSU 的 `liblaapkjdiji.so debug su`），喂入：
   `stop zygote_secondary/stop zygote → ksud post-fs-data → start zygote/start zygote_secondary →
   ksud services → ksud boot-completed → echo ACT_DONE`，输出写到
   `/data/local/tmp/lspriv/.auto_activate.log`。这样即使 App/watcher 被 LMK 杀也能激活。
8. **Work 参数**：W5 rooted child 读取 `/data/local/tmp/lspriv/.watch.pid` 并把对应进程的
   `oom_score_adj` 设 -1000（App 现在把 lspriv 父进程 PID 写入该文件，保护 W4 大内存阶段）。

## 关键环境变量

- `LSPRIVILEGE_HOME=/data/local/tmp/lspriv`
- `LSPRIVILEGE_KS=<SukiSU liblaapkjdiji.so 路径>`（父进程自动激活用）
- `LSPRIVILEGE_MAIN_CPU` / `LSPRIVILEGE_CONSUMER_CPU`：CPU 对，严格校验 allowed 集；App 默认自动
  取高编号大核 6/7；非法/缺失回退 0/1。
- `LSPRIVILEGE_STRATEGY=auto|memstart`：`memstart`/`legacy`/`old` 时在 `perf_leak_kernel_slide()`
  开头直接返回 0（不采样 perf），w1 自然走旧 memstart 候选；`auto`/未设置保持 KASLR image 优先。
- `LSPRIVILEGE_KSU_LOG` / `LSPRIVILEGE_KSUD`：可选的日志/ksud 路径覆盖。

## 构建（Windows / MSYS 实测）

```bash
cd LSPrivilege-peam00
export ANDROID_HOME='C:\Users\<you>\AppData\Local\Android\Sdk'
export ANDROID_SDK_ROOT="$ANDROID_HOME"
python build.py userspace
# 产物：build/native/lsprivilege；strip 副本 build/jniLibs/arm64-v8a/liblsprivilege.so
```

需要 NDK 29.0.14206865（或改 build.py 的 NDK 路径）、Python 3、Java（profile 导出）。`build.py profiles`
可重导出 `4.14.186+.bin`。最终 App 用的两个 binary 已放入 `../app/assets/`：

| 文件 | md5 | 大小 | 用途 |
|---|---|---|---|
| `app/assets/lsprivilege` | `346a319180c7efe2a6fcc187c5ef8f8e` | 3,088,904 B | 自动策略（w1 原热路径，Route 稳定性最好） |
| `app/assets/lsprivilege_legacy` | `6fa1112062ebbac034847a5a353c11fa` | 3,089,160 B | `LSPRIVILEGE_STRATEGY=memstart` 兼容路径 |

## 已知问题 / 边界

- 仅针对 PEAM00 的 4.14.186+ 内核；其它机型/内核需要新的 profile（`uname_r` 精确匹配）、符号 offset、
  task/cred 结构 offset、multicast route 几何、static 地址与匹配的 `kernelsu` 模块 / ksud。
- 单发成功率不是 100%：W1 multicast route 偶发在 `re-stamping with setsockopt#2` 后重启；
  W4 heap spray 阶段也可能因 allow-all 窗口过长而设备掉线；App 有 40 发自动重试与 boot_id 续跑，
  失败后需要解锁一次 + 手动启动 Shizuku。
- 本项目仅用于本人设备的内核研究与临时调试；运行前确认你有设备所有权与操作授权。
