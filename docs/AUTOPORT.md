# 自动适配（autoport）：boot.img / Image → target 常量

这个工具把「新机型的 boot.img（或解包出来的 kernel Image）→ 能喂给 g4 / kernelsu414 的 target 常量」自动化。
有两套等价实现：PC 上的 Python 工具（`tools/autotarget.py`）和手机 App 里的 Java 移植
（`rootapp/app/src/main/java/com/ksuadapt/rootapp/autoport/`）。宿主 JVM 的 CLI 用来做回归对照。

**只支持 4.14.x 内核。** 其它主版本（4.9 / 4.19 等）会被拒绝：App 会弹「不支持的机型 · 仅支持 4.14 内核」并且不写文件；
Python 工具本身不做门槛（它只是推导，门槛在 `AutoTarget.isSupportedRelease` / `AutoTargetCli` 里）。

## 一、PC：tools/autotarget.py

```bash
python tools/autotarget.py \
    --image  Image            \
    --kallsyms kallsyms.txt   \
    --release 4.14.186+       \
    --config config.txt       \
    --out  target-xxxx.h      \
    --json target-xxxx.json
```

- `--image`：**解压后的 raw arm64 Image**（不是 boot.img 本身；`input/boot.img` → 先取 kernel 再 gunzip，见下）。
- `--kallsyms`：每行 `<16 位十六进制地址> <类型><名字>`（即 `/proc/kallsyms` 格式；类型字母会被去掉，`$hash`/`.llvm.*`/`.cfi_jt` 后缀会截成 base 名）。
  设备上的 `/proc/kallsyms` 可以直接用；只有 Image 的话用 `vmlinux_to_elf` 的 `KallsymsFinder` 抽一份（见 `notes/2026-12-19-autoport.md` §2）。
- `--release`：写进输出（`GUARD_KERNEL_RELEASE` / JSON 的 `release`），比如 `4.14.186+`。
- `--config`：可选，仅记录；推导本身不依赖它。
- 输出：`--out` 是 `#define` 头（`AUTOTARGET_TEXT_BASE` / 各 `*_OFF` 偏移，相对 base）；`--json` 是 `{ "derived": {...}, "unknown": [...] }`。
  **不确定的字段会列进 `unknown`，不会猜。**

目前 `derive()` 输出的 32 项：

| 字段 | 说明 |
|---|---|
| `stext` / `image_base` | `_stext` 与 `_stext - 0x1000` |
| `task_comm` / `task_real_cred` / `task_cred` | task_struct 偏移（`__set_task_comm` / `commit_creds` 反汇编锚点） |
| `task_prio` / `task_static_prio` / `task_normal_prio` / `task_sched_class` | `__sched_setscheduler` 反汇编 |
| `task_pi_lock` / `task_pi_waiters` / `task_pi_leftmost` / `task_pi_blocked_on` | `rt_mutex_adjust_prio_chain` 反汇编 |
| `init_task` | Image 里 `swapper\0` 反查 − comm 偏移，校验 prio 120 |
| `init_cred` | `prepare_kernel_cred` 里的 adrp/add |
| `selinux_state` | `selinux_init` 里的 adrp/add + `stp xzr,xzr` |
| `sys_call_table` | rela 表里 `sys_close`(57)/`sys_unshare`(97)/`sys_setns`(268) 的 r_offset−8*nr 投票 |
| `mntns_ops` | `mntns_get.cfi_jt` 的 rela r_offset−0x18（并验 `+0x10 == 0x20000`） |
| `proc_mounts_ops` / `proc_mountinfo_ops` / `proc_mountstats_ops` | `*_open.cfi_jt` 的 rela r_offset−0x60（取 .data 区候选） |
| `do_ip_setsockopt` / `do_ipv6_setsockopt` / `copy_from_user` / `sched_setscheduler` / `oplus_root_check` / `rt_mutex_adjust_prio_chain` / `enqueue_task_fair` / `commit_creds` / `prepare_kernel_cred` / `selinux_init` | kallsyms 文本符号 |
| `release` | 原样回写传入的 `--release` |

## 二、宿主 JVM 回归 CLI（tools/autoport_host/AutoTargetCli.java）

它调用的是 App 里同一份 `autoport/*.java`，纯 JVM，不需要 Android。

```bash
# 编译（从仓库根）
mkdir -p tools/autoport_host/out
javac -encoding UTF-8 -d tools/autoport_host/out \
    rootapp/app/src/main/java/com/ksuadapt/rootapp/autoport/*.java \
    tools/autoport_host/AutoTargetCli.java

# 跑（Image 或 boot.img 都行；boot.img 会先解包）
java -cp tools/autoport_host/out AutoTargetCli <image-or-boot.img> 4.14.186+ out.json out.h
```

输出例子（PEAM00）：

```
kallsyms: numSyms=98259 stext=ffffff8008080000 relocated=true rela=248950 ms=2853
derived=32 unknown=0
```

非 4.14 会被拒绝并以退出码 3 结束，不写任何输出文件。

## 三、手机 App 里怎么用

1. 打开「临时 Root」App，点主页标题下的「**自选 boot.img 自动适配 ›**」（调试面板第 12 项同一入口）。
2. 系统文件选择器里选 `boot.img`（`ANDROID!` 头 v0–v4 都行；也可以是 raw Image / gzip Image；`VNDRBOOT` 会被拒绝）。
3. App 在后台切出 kernel → 解析 kallsyms → 推导 32 项：
   - 支持：弹「自动适配结果」：内核 release、符号数、`image_base`、`stext`、可推导数、`无法推导` 列表。
   - 不支持：弹「不支持的机型 · 仅支持 4.14 内核（当前 …）」+「未生成 target 文件。」，**不写任何文件**。
4. 结果写到 App 私有目录：

   ```
   /data/user/0/com.ksuadapt.rootapp/files/autoport/target-autogen.json
   /data/user/0/com.ksuadapt.rootapp/files/autoport/target-autogen.h
   ```

   对话框里可「复制 JSON」「看 JSON」「关闭」。
5. 只读这些文件：`adb shell su -c "cat /data/user/0/com.ksuadapt.rootapp/files/autoport/target-autogen.json"`
   （或 adb 拉出来；需要 root 读私有目录，或者用 App 内「复制 JSON」）。

## 四、已测机型的 autoport 结果（静态，不依赖是否上机）

| 机型 | 内核 release | 符号数 | derived | unknown | 说明 |
|---|---|---|---|---|---|
| PEAM00（OPPO Reno4 SE 5G） | 4.14.186+ | 98259 | 32 | 0 | Image 与 boot.img 均回归一致，真机上机通过 |
| PEAT00 | 4.14.186+ | 98262 | 32 | 0 | 静态验证（8 个 compat 地址 = PEAM00 + 0x1000） |
| OPPO A53 (PECT30) | 4.14.186+ | 97984 | 32 | 0 | 上机 App 结果与宿主 JVM 逐键一致 |
| OPPO A72 (PDYT20) | 4.14.186+ | 98262 | 32 | 0 | 同上 |
| OPPO A9 (PCAT10) | 4.14.186+ | 58472 | 21 | 11 | 没开 KALLSYMS_ALL → 数据符号（init_task / init_cred / selinux_state / sys_call_table / mntns_ops / proc_*_ops / task_comm / cred）缺，UNKNOWN 11 项 |
| OPPO Reno (PCAT00) | 4.9.227-perf+ | 123784 | 18 | 14 | 非 4.14 → App 门槛拦截 |
| OPPO Reno4 (PDPT00) | 4.19.157-perf+ | 125447 | 17 | 15 | 同上（多 `oplus_root_check` 未知） |
| OPPO Reno4 Pro (PDNT00) | 4.19.157-perf+ | 125445 | 17 | 15 | 同上 |

未知是「推不出来」而不是「失败」：拿到的 JSON 里 `unknown` 列表就是缺的字段；这些字段对应 `docs/DEVICE-PEAM00.md` 的 C 类（ROM/厂商专属）或者需要额外数据。

## 五、限制 & 不能自动的部分

- **只 4.14.x**：`AutoTarget.isSupportedRelease()` 要求 release 以 `4.14.` 开头。4.9 / 4.19 的布局差别不是加偏移能补的。
- **反汇编/相对重定位推导只针对这版 4.14 arm64**：kallsyms 格式、rela 表扫描（24 字节条目，`r_info == 0x403`）、
  struct task_struct 偏移锚点都是按 4.14.186 的编译器产物写的；别的 4.14 厂商内核若布局不同会进 `unknown`。
- **C 类（不能自动）**：`oplus_root_check` 补丁是否存在/行为、SELinux 类型 id（`oplus_shell` 等）、policycap、permissive_map、
  seccomp 行为、bootreason、oplus 自家 hook——这些依赖 ROM policy / 运行时，得人看或运行时探测。
- **`fair_sched_class`**：reloc 序列和 struct 起点对不上，autotarget 不猜（进 UNKNOWN）。
- 拿到的 target 只是「常量」：还得把这些值填进 g4 的 profile JSON（`exploit/payload/<dev>/profile-*.json`）和（如果变了）`compat_414` 的地址。
  新机型现在只做到「静态 target 输出」；g4 / kernelsu 的整条链没在 PEAM00 以外上过真机。
- App 里自动适配的输出固定写到 `files/autoport/target-autogen.{json,h}`，**不会**自动切换当前机型 profile / payload。
