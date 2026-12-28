package com.ksuadapt.lspriv;

/**
 * 全局可调参数与设备侧常量。
 * 改 pick 顺序只需要改 {PICK_ORDER} 这一行。
 */
public final class Tune {
    private Tune() {}

    // ==== 重试策略（可调） ====

    /**
     * 第 attempt 次（1-based）使用 PICK_ORDER[(attempt-1) % PICK_ORDER.length]。
     * ksuadapt 统计（2026-12-28）：固定 rank5 命中 8/22=36.4%（rank1 22.7%、rank0 18.9%）；
     * 8 发轮询总成功率 69%，fixed5（每发都 5）8 发 97.3%、期望 2.75 发 → 固定 rank5。
     */
    public static final int[] PICK_ORDER = {5};

    /** 最多尝试次数（默认 40；UI 目前不可改，改这里即可）。 */
    public static final int MAX_ATTEMPTS_DEFAULT = 40;

    /** exploit 窗口（W1 开始到 W4 完成前）的最长等待：900s（15 分钟；新 profile prepare_max_attempts=6 / prepare_timeout_ms=360000）。窗口期只读本地 RUNLOG，不调用 Shizuku shell。 */
    public static final long WINDOW_TIMEOUT_MS = 900_000L;

    /** 成功判据出现后，等待 su 激活脚本的 ACT_DONE / 超时上限（秒）。 */
    public static final int ACTIVATE_WAIT_SEC = 90;

    /** 激活后探针循环上限（毫秒，约 45s）。 */
    public static final long PROBE_TIMEOUT_MS = 45_000L;

    /** 探针轮询间隔（毫秒）。 */
    public static final long PROBE_INTERVAL_MS = 3_000L;

    /** 等 Shizuku 侧 watcher 完成激活的上限（毫秒，约 90s）；超时/无 marker 后 App 才 fallback 自己 runActivate。 */
    public static final long WATCH_WAIT_MS = 90_000L;

    // ==== 设备 / 内核 ====

    public static final String EXPECT_MODEL = "PEAM00";
    public static final String EXPECT_KERNEL = "4.14.186+";
    public static final String DEVICE_DIR = "/data/local/tmp/lspriv";
    public static final String PICK_FILE = DEVICE_DIR + "/memstart_pick";
    /** Shizuku 侧激活 watcher 的远端脚本路径（App 每个 attempt 启动 exploit 前写入并 chmod 755）。 */
    public static final String WATCH_PATH = DEVICE_DIR + "/watch_activate.sh";

    /**
     * 远端二进制名：旧 /data/local/tmp/lspriv/lsprivilege 路径的 inode 被之前窗口毒过
     * （mv/stat Permission denied，路径不可覆盖），所以部署与运行都用新名字避开旧路径。
     * asset 名仍是 "lsprivilege"，ASSET_MD5 仍按 asset 名索引；远端名带二进制 md5 前 8 位便于核对。
     */
    public static final String REMOTE_LSPRIVILEGE = "lspriv_bin_346a3191";          // 主/自动模式：346a3191（W1 多播 route 稳）
    /** 旧候选 pick=5 兼容模式专用 binary（6fa11120，认 LSPRIVILEGE_STRATEGY=memstart）。 */
    public static final String REMOTE_LSPRIVILEGE_LEGACY = "lspriv_bin_6fa11120";

    /** asset 名 → 远端文件名（lsprivilege 主/自动、lsprivilege_legacy 旧候选模式；其余同名）。 */
    public static String remoteName(String assetName) {
        if ("lsprivilege".equals(assetName)) return REMOTE_LSPRIVILEGE;
        if ("lsprivilege_legacy".equals(assetName)) return REMOTE_LSPRIVILEGE_LEGACY;
        return assetName;
    }

    /** SukiSU manager 里的 liblaapkjdiji.so（$KS debug su 的 su 客户端）。先 test -e，不存在就跳过。 */
    public static final String KS_PATH =
            "/data/app/~~TmCIAFfiAdBrDmsExN8a0A==/com.sukisu.nova-nXGlswg43-MrSuYEh73uww==/lib/arm64/liblaapkjdiji.so";

    // ==== 部署 assets（顺序与 ASSET_MD5 对应） ====

    public static final String[] ASSETS = {
            "lsprivilege",
            "lsprivilege_legacy",
            "profile.bin",
            "bpfread_abs",
            "keyadd",
            "test_cert.der",
            "kernelsu22v-signed.ko",
    };

    public static final String[] ASSET_MD5 = {
            "346a319180c7efe2a6fcc187c5ef8f8e", // lsprivilege 3088904B（主/自动：pre_earlygate_346a3191）
            "6fa1112062ebbac034847a5a353c11fa", // lsprivilege_legacy 3089160B（旧候选模式：当前 native，认 LSPRIVILEGE_STRATEGY=memstart）
            "7dc08d8600dac030c95a3b3c8d959e3c", // profile.bin 1927B (kernel-profiles/4.14.186+.bin；prepare_max_attempts 4→6, prepare_timeout_ms 240000→360000)
            "77bc990ecb62613f4d7c6c816d3b67ce", // bpfread_abs
            "010622c522a31aee68a35ce9a74f7953", // keyadd
            "53453d68b61dba9c8f618e48c5fc4c6e", // test_cert.der
            "64d04ebdf2fdad7783acbc01a271ff83", // kernelsu22v-signed.ko 5129069B
    };

    /** chmod 755 的资产 / 其余 644。 */
    public static final String[] ASSETS_EXEC = {"lsprivilege", "lsprivilege_legacy", "bpfread_abs", "keyadd"};

    // ==== 持久化状态码 ====

    public static final String ST_IDLE = "IDLE";
    public static final String ST_QUEUED = "QUEUED";
    public static final String ST_WAIT_SHIZUKU = "WAIT_SHIZUKU";
    public static final String ST_WAIT_PERM = "WAIT_PERM";
    public static final String ST_DEPLOY = "DEPLOY";
    public static final String ST_RUNNING = "RUNNING";
    public static final String ST_ACTIVATING = "ACTIVATING";
    public static final String ST_PROBING = "PROBING";
    public static final String ST_WAIT_REBOOT = "WAIT_REBOOT";
    public static final String ST_DONE = "DONE";
    public static final String ST_ACT_FAILED = "ACT_FAILED";
    public static final String ST_GAVE_UP = "GAVE_UP";
    public static final String ST_STOPPED = "STOPPED";
    public static final String ST_ERROR = "ERROR";

    public static String stateLabel(String st) {
        if (st == null) return "空闲";
        switch (st) {
            case ST_QUEUED: return "排队中";
            case ST_WAIT_SHIZUKU: return "等待 Shizuku 启动后自动继续";
            case ST_WAIT_PERM: return "等待 Shizuku 授权（请打开 App 允许）";
            case ST_DEPLOY: return "部署 payload 中";
            case ST_RUNNING: return "lsprivilege 运行中（窗口期，只读本地日志）";
            case ST_ACTIVATING: return "激活 KernelSU + LSPosed 中";
            case ST_PROBING: return "探针确认中";
            case ST_WAIT_REBOOT: return "等待设备重启（或请手动重启）";
            case ST_DONE: return "KernelSU + LSPosed 已激活";
            case ST_ACT_FAILED: return "KernelSU 已加载，LSPosed 激活未确认";
            case ST_GAVE_UP: return "达到最大尝试次数，已停止";
            case ST_STOPPED: return "已停止";
            case ST_ERROR: return "出错，已停止（看日志）";
            default: return "空闲";
        }
    }

    // ==== 设备侧脚本（与 driver 保持一致） ====

    /**
     * 只停 zygote（命名 ctl.stop，不碰 adbd/parked child），
     * 重启 zygote 前跑 ksud post-fs-data/services/boot-completed，最后 echo ACT_DONE。
     */
    public static final String ACTIVATE_SCRIPT = ""
            + "/system/bin/stop zygote_secondary\n"
            + "/system/bin/stop zygote\n"
            + "sleep 2\n"
            + "/data/adb/ksud post-fs-data\n"
            + "sleep 1\n"
            + "/system/bin/start zygote\n"
            + "/system/bin/start zygote_secondary\n"
            + "sleep 1\n"
            + "/data/adb/ksud services\n"
            + "/data/adb/ksud boot-completed\n"
            + "echo ACT_DONE";

    /**
     * Shizuku 侧独立激活 watcher（不依赖 App 进程存活；App 被 LMK 杀掉也能在 W5 后自己激活）。
     * 用法：sh watch_activate.sh <runlog> <marker> <KS>
     * 窗口内只用 shell builtin（read/case）读 RUNLOG，等待只 exec /data/adb/ksu/bin/busybox sleep 1
     * （不碰 /system/bin/toybox/sleep，也不占 CPU 忙等）；看到 W5 complete（W4 已完成）后才 exec
     * /system/bin/sleep 与 "$KS" debug su，并写 marker：
     *   WATCH_DONE  = 激活脚本跑完（marker 里同时有 su 输出/ACT_DONE）
     *   WATCH_NO_W5 = runlog 已出现 rc 行但无 W5（失败退出）
     * 启动第一时间把自己的 PID 写到 /data/local/tmp/lspriv/.watch.pid（供 rooted child 的 W 命令把该 pid 的 oom_score_adj 写 -1000）。
     * 读 runlog 的循环包在 [ -r "$LOG" ] 里：runlog 暂时不存在/不可读时不执行重定向（mksh 下 done < 不存在文件会直接退出脚本）。
     */
    public static final String WATCH_SCRIPT = ""
            + "#!/system/bin/sh\n"
            + "LOG=\"$1\"; MARK=\"$2\"; KS=\"$3\"\n"
            + "echo $$ > /data/local/tmp/lspriv/.watch.pid\n"
            + "echo -1000 > /proc/self/oom_score_adj 2>/dev/null\n"
            + "while :; do\n"
            + "  hit=0; ended=0\n"
            + "  if [ -r \"$LOG\" ]; then\n"
            + "    while IFS= read -r line; do\n"
            + "      case \"$line\" in\n"
            + "        *\"W5 complete\"*|*\"KernelSU module loaded and SELinux restored\"*) hit=1;;\n"
            + "        rc=*) ended=1;;\n"
            + "      esac\n"
            + "    done < \"$LOG\"\n"
            + "  fi\n"
            + "  [ \"$hit\" = 1 ] && break\n"
            + "  if [ \"$ended\" = 1 ]; then echo WATCH_NO_W5 > \"$MARK.tmp\"; mv \"$MARK.tmp\" \"$MARK\" 2>/dev/null; exit 0; fi\n"
            + "  /data/adb/ksu/bin/busybox sleep 1\n"
            + "done\n"
            + "{\n"
            + "  printf '%s\\n' \\\n"
            + "    '/system/bin/stop zygote_secondary' \\\n"
            + "    '/system/bin/stop zygote' \\\n"
            + "    '/system/bin/sleep 2' \\\n"
            + "    '/data/adb/ksud post-fs-data' \\\n"
            + "    '/system/bin/sleep 1' \\\n"
            + "    '/system/bin/start zygote' \\\n"
            + "    '/system/bin/start zygote_secondary' \\\n"
            + "    '/system/bin/sleep 1' \\\n"
            + "    '/data/adb/ksud services' \\\n"
            + "    '/data/adb/ksud boot-completed' \\\n"
            + "    'echo ACT_DONE' | \"$KS\" debug su\n"
            + "} > \"$MARK.tmp\" 2>&1\n"
            + "echo WATCH_DONE >> \"$MARK.tmp\"\n"
            + "mv \"$MARK.tmp\" \"$MARK\" 2>/dev/null\n";

    /** 激活后探针：第 1 行 boot_id（完整），第 2 行 kernelsu 模块计数，其余为 ps 匹配行。 */
    public static final String ACTIVATE_PROBE = ""
            + "cat /proc/sys/kernel/random/boot_id 2>/dev/null; "
            + "grep -c kernelsu /proc/modules 2>/dev/null; "
            + "ps -A -o PID,NAME | grep -E 'zygote64|lspd|zygiskd64|zn-zygisk|system_server|systemui'";

    /** lsprivilege 运行命令（末尾由调用方拼上 RUNLOG 重定向与 rc 写入）。mainCpu/consumerCpu/strategy 由调用方在每 attempt 开始前解析/读取。 */
    public static String runCommand(String runlogPath, int mainCpu, int consumerCpu, String strategy) {
        // 双 binary：auto → 主 lspriv_bin_346a3191（W1 多播 route 稳，不认 LSPRIVILEGE_STRATEGY 也无害）；
        // memstart（旧候选 pick=5 兼容模式）→ lspriv_bin_6fa11120 + LSPRIVILEGE_STRATEGY=memstart
        // LSPRIVILEGE_KS：W5 complete 后由 exploit 父进程自己 fork/exec "$KS" debug su 跑激活脚本（App/watcher 被杀也能激活）
        // LSPRIVILEGE_MAIN_CPU / LSPRIVILEGE_CONSUMER_CPU：CPU 核心组（自动时由 RetryService 从 /proc/self/status 解析；下一发生效）
        boolean memstart = "memstart".equals(strategy);
        String strat = memstart ? "memstart" : "auto";
        String bin = memstart ? REMOTE_LSPRIVILEGE_LEGACY : REMOTE_LSPRIVILEGE;
        // 关键：把 lspriv 直接后台起，立刻把它的 PID（$!）写到 .watch.pid（覆盖 watcher 早先写的自身 pid）。
        // 这样 W5 时 rooted child 的 `W` 命令读 .watch.pid 设 oom_score_adj=-1000 保护的就是 exploit 父进程（lspriv），
        // 避免 W4 阶段父进程被 LMK 杀掉导致日志停在 after_align。
        // 注意：这里用 `cd DIR; CMD &`（分号）而不是 `cd DIR && CMD &`——后者在 POSIX/mksh 下可能把整个 AND 列表放进
        // 子 shell，$! 就变成子 shell 而不是 lspriv；`cd DIR; CMD &` 保证后台作业是简单命令，$! 就是 lspriv 进程 PID。
        // wait $LP 后 $? 是 lspriv 的退出码；stdin 对非交互后台作业为 /dev/null（lspriv 用 --load-prebuilt-profile，不读 stdin）。
        return "cd " + DEVICE_DIR
                + "; LSPRIVILEGE_HOME=" + DEVICE_DIR
                + " LSPRIVILEGE_KS='" + KS_PATH + "'"
                + " LSPRIVILEGE_MAIN_CPU=" + mainCpu
                + " LSPRIVILEGE_CONSUMER_CPU=" + consumerCpu
                + " LSPRIVILEGE_STRATEGY=" + strat
                + " " + DEVICE_DIR + "/" + bin + " --load-prebuilt-profile ./profile.bin"
                + " > " + runlogPath + " 2>&1 & LP=$!; echo $LP > " + DEVICE_DIR + "/.watch.pid; wait $LP; echo rc=$? >> " + runlogPath;
    }

    /** su 客户端侧：printf '%s\n' '<脚本>' | '<KS>' debug su */
    public static String activateRemoteCommand() {
        return "printf '%s\\n' '" + ACTIVATE_SCRIPT + "' | '" + KS_PATH + "' debug su";
    }

    public static int pickFor(int attemptNo) {
        int n = PICK_ORDER.length;
        int i = ((attemptNo - 1) % n + n) % n;
        return PICK_ORDER[i];
    }

    public static String shortBoot(String b) {
        if (b == null) return "";
        return b.length() > 8 ? b.substring(0, 8) : b;
    }

    public static boolean isExecAsset(String name) {
        for (String s : ASSETS_EXEC) if (s.equals(name)) return true;
        return false;
    }

    // ==== 本地 boot_id（App 自己 Java 读，不调 shell） ====

    /**
     * 本地直接读内核 boot_id（App 自己 Java FileInputStream 读 /proc/sys/kernel/random/boot_id，不经过 Shizuku）。
     * 真机确认可读、返回完整 uuid；失败或格式不对返回 ""。判重启以这个为唯一判据。
     */
    public static String readBootIdLocal() {
        java.io.FileInputStream in = null;
        try {
            in = new java.io.FileInputStream("/proc/sys/kernel/random/boot_id");
            byte[] buf = new byte[128];
            int n = in.read(buf);
            if (n <= 0) return "";
            String s = new String(buf, 0, n, java.nio.charset.StandardCharsets.UTF_8).trim();
            return s.matches("[0-9a-fA-F\\-]{8,}") ? s : "";
        } catch (Throwable t) {
            return "";
        } finally {
            if (in != null) { try { in.close(); } catch (Throwable ignored) {} }
        }
    }

    // ==== CPU 自动适配（App 自己 Java 读 /proc/self/status 的 Cpus_allowed_list，不调 shell） ====

    /** 读 /proc/self/status 的 Cpus_allowed_list 原始值（如 "0-7" / "0-3,6-7"）；失败返回 ""。 */
    public static String readCpusAllowedList() {
        java.io.FileInputStream in = null;
        try {
            in = new java.io.FileInputStream("/proc/self/status");
            byte[] buf = new byte[8192];
            StringBuilder sb = new StringBuilder();
            int n;
            while ((n = in.read(buf)) > 0) {
                sb.append(new String(buf, 0, n, java.nio.charset.StandardCharsets.UTF_8));
                if (sb.length() > 65536) break;
            }
            for (String line : sb.toString().split("\\r?\\n")) {
                if (line.startsWith("Cpus_allowed_list:")) return line.substring("Cpus_allowed_list:".length()).trim();
            }
        } catch (Throwable ignored) {
        } finally {
            try { if (in != null) in.close(); } catch (Throwable ignored) {}
        }
        return "";
    }

    /** 解析 Cpus_allowed_list（"0-7" / "0-3,6-7"）为 CPU 编号列表；解析失败的部分忽略。 */
    public static java.util.List<Integer> parseCpuList(String s) {
        java.util.List<Integer> out = new java.util.ArrayList<>();
        if (s == null || s.isEmpty()) return out;
        for (String part : s.split(",")) {
            part = part.trim();
            if (part.isEmpty()) continue;
            int dash = part.indexOf('-');
            try {
                if (dash > 0) {
                    int a = Integer.parseInt(part.substring(0, dash).trim());
                    int b = Integer.parseInt(part.substring(dash + 1).trim());
                    if (a > b) { int t = a; a = b; b = t; }
                    for (int i = a; i <= b && out.size() < 64; i++) out.add(i);
                } else {
                    out.add(Integer.parseInt(part));
                }
            } catch (Throwable ignored) {}
        }
        return out;
    }

    /**
     * 自动 CPU 核心组：Cpus_allowed_list 解析后**优先取最后两个（最大编号）CPU**
     * （优先大核/高编号核，实测 W1 多播 race 更稳；当前设备=6,7）；不足 2 个或解析失败回退 0/1。返回 {main, consumer}。
     */
    public static int[] autoCpuPair() {
        return autoCpuPair(readCpusAllowedList());
    }

    /** 由给定的 Cpus_allowed_list 字符串选自动 CPU：优先最后两个（最大编号）不同 CPU；不足 2 个/解析失败回退 0/1。 */
    public static int[] autoCpuPair(String allowedList) {
        java.util.List<Integer> cpus = parseCpuList(allowedList);
        if (cpus.size() >= 2) {
            int last = cpus.get(cpus.size() - 1);
            for (int i = cpus.size() - 2; i >= 0; i--) {
                int prev = cpus.get(i);
                if (prev != last) return new int[]{prev, last};
            }
        }
        return new int[]{0, 1};
    }
}
