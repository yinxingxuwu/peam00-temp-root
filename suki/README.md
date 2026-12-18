# SukiSU-Nova 的 4.14 适配补丁（PEAM00）

把 [SukiSU-Nova](https://github.com/SukiSU-Nova/SukiSU-Nova) 的 kernel 模块改到能在
OPPO Reno4 SE 5G（PEAM00，MT6853，Android 12，内核 4.14.186+）上编译并加载。

基线：提交 `1439545`（`manager: enhance module flashing screen (tiann/KernelSU#3998)`）。
补丁：`peam00-4.14.patch`，41 个文件，含新增的 `kernel/compat_414.c` 与 `kernel/include/compat_414.h`。

## 用法

```sh
git clone https://github.com/SukiSU-Nova/SukiSU-Nova.git
cd SukiSU-Nova
git checkout 1439545
git apply /path/to/peam00-4.14.patch
```

注意：上游 `kernel/include/uapi` 是一个指向 `../../uapi` 的符号链接。在 Windows 这类不支持符号链接的环境
checkout 出来会是个文本文件，需要手动复制一份：`cp -r uapi kernel/uapi`（补丁里没带这个目录；
Linux 下 `git apply` 后不用管）。

## 补了哪些东西

- `kernel/compat_414.c` / `.h`：4.14 arm64 的兼容层——kallsyms 查符号、缺的函数 shim、selinux 等
- **SELinux**：`security_secctx_to_secid` 失败时 domain transition 回退到 init sid
  （于是 `exec sh` 落到 `u:r:oplus_shell:s0`）；permissive_map 默认加 `oplus_shell`；
  `selinux_cred()` 的 4.14 写法（`cred->security` 直接是 `task_security_struct`）；
  `cache_sid()` 在 `initialized=0` 时延后重试（最多 30 次，每秒一次）
- **oplus_root_check 打补丁**（原厂的 hook 会拦截 exec 的 su）
- **`umount_paths`**：4.14 这版的 rwsem 是 0x48 字节（OPPO 尾部多了 16B），
  用 `DECLARE_RWSEM` 的 0x38 会 NULL 崩
- **`mount_hide`**：`KALLSYMS_ALL=n` 时 data 符号不在 `/proc/kallsyms` 里 → 从 Image relocation 表兜底
- **`hook/syscall_event_bridge.c`**：`ksu_hook_reboot`（4.14 没有 `CONFIG_KPROBES`，
  reboot magic 走 syscall hook）
- **`setuid_hook.c` / `infra/seccomp_cache.c`**：4.14 没有 seccomp action cache →
  `ksu_disable_seccomp()` 清掉当前进程的 filter
- **`extension/dynamic_sig_fallback.c`**：模块签名兜底
- 其它（版本号、cpu_spoof、selinux_hide、uts_spoof、allowlist、app_profile 等）的小修补

细节见 `peam00-4.14.patch` 本身，以及仓库根的 `docs/DEVICE-PEAM00.md` / `docs/PITFALLS.md`。

## 许可

SukiSU-Nova 是 GPL-3.0；本补丁同样按 GPL-3.0 分发（见上游 `LICENSE`）。
