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

    // ==== 旧 g4 快速策略（独立 asset 目录 assets/g4/，部署到 /data/local/tmp/cb1；不复用 lspriv 路径） ====

    public static final String G4_DEVICE_DIR = "/data/local/tmp/cb1";
    public static final String[] G4_ASSETS = {
            "g4k250",
            "launch_probe156.sh",
            "profile-peam00.json",
            "bpfread_abs",
            "keyadd",
            "test_cert.der",
            "kernelsu22v-signed.ko",
    };
    public static final String[] G4_ASSET_MD5 = {
            "65cbf38cb8deaa0d137b71fef89ade6e", // g4k250 184232B
            "105cf76f2b7722f224aac3ab0306d271", // launch_probe156.sh 2085B（每次运行唯一 dyn 文件 DYN=/data/local/tmp/cb1/dyn_h27_$$_$(date +%s).txt，chmod 666；G4_DYNH_PATH=$DYN；不再用固定名 dyn_h27.txt，避免 root/unlabeled 删不掉的坑）
            "9fb95c164082d6a9eb4b70795fafff9a", // profile-peam00.json 577B
            "77bc990ecb62613f4d7c6c816d3b67ce", // bpfread_abs 9608B
            "010622c522a31aee68a35ce9a74f7953", // keyadd 9272B
            "53453d68b61dba9c8f618e48c5fc4c6e", // test_cert.der 1305B
            "64d04ebdf2fdad7783acbc01a271ff83", // kernelsu22v-signed.ko 5129069B
    };
    /** chmod 755 的 g4 资产（其余 644）。 */
    public static final String[] G4_ASSETS_EXEC = {"g4k250", "bpfread_abs", "keyadd", "launch_probe156.sh"};

    // ==== g4 专用独立激活（detached 执行；避免 stop zygote 把 App/Shizuku 杀掉导致后半 start zygote 跑不到） ====

    /** g4 专用激活脚本路径（每 attempt 启动前写入并 chmod 755；detached 执行，不经 App 同步等待）。 */
    public static final String G4_ACTIVATE_SH = DEVICE_DIR + "/g4_activate.sh";
    /** g4 专用激活脚本：Tune.ACTIVATE_SCRIPT 步骤 + 开头 G4_ACT_START boot=<boot_id 前 8 位> + 末尾 echo ACT_DONE。 */
    public static final String G4_ACTIVATE_SCRIPT = ""
            + "echo G4_ACT_START boot=$(cut -c1-8 /proc/sys/kernel/random/boot_id)\n"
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
            + "echo ACT_DONE\n";

    private static String boot6(String boot) {
        StringBuilder sb = new StringBuilder();
        String b = shortBoot(boot == null ? "" : boot);
        for (int i = 0; i < b.length(); i++) {
            char c = b.charAt(i);
            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) sb.append(c);
        }
        String x = sb.toString();
        if (x.length() > 6) x = x.substring(0, 6);
        return x.isEmpty() ? "noboot" : x;
    }

    /**
     * g4 zygote 激活唯一日志：<dir>/g4_activate_<attempt>_<boot6>.log（每 attempt / 每 boot 唯一，不复用旧 .auto_activate.log）。
     * dir 由调用方传 App 外部 files 目录（getExternalFilesDir(null) 的绝对路径，动态取、不硬编码包名/用户号）：
     * /data/local/tmp/lspriv 下 root:root 的日志 App(untrusted_app) 被 SELinux 拒读；App 外部 files 目录 root 经 $KS debug su 可写且 App 可读。
     */
    public static String g4ActivateLogPath(String dir, int attempt, String boot) {
        return dir + "/g4_activate_" + attempt + "_" + boot6(boot) + ".log";
    }

    /** g4 soft 激活唯一日志：<dir>/g4_soft_activate_<attempt>_<boot6>.log（dir 同上是 App 外部 files 目录绝对路径）。 */
    public static String g4SoftActivateLogPath(String dir, int attempt, String boot) {
        return dir + "/g4_soft_activate_" + attempt + "_" + boot6(boot) + ".log";
    }

    // ==== permissive 策略（实验，仍会黑屏；strategy=permissive）额外资产与 marker ====

    /**
     * 仅 strategy=permissive 时额外部署（到 /data/local/tmp/lspriv）：
     *   bpfread_wrapper.sh → bpfread_abs（755，覆盖原 bpfread_abs；原 bpfread_abs 在 permissive 下改部署为 bpfread_abs.bin）
     *   注意：bpfread_wrapper.sh 是纯 ELF（不是文本脚本；按字节原样部署，不依赖窗口期 shell/toybox）；
     *   它直接读 policy_perm 写 /sys/fs/selinux/load，然后 execv bpfread_abs.bin；读 LSPRIVILEGE_PERM_ID 写 .policy_loaded_<id>/.policy_load_<id>.log。
     *   libselfattr.so → libselfattr.so（755）
     *   policy_perm → policy_perm（644）
     */
    public static final String[] PERM_ASSETS = {"bpfread_wrapper.sh", "libselfattr.so", "policy_perm"};
    public static final String[] PERM_ASSET_MD5 = {
            "58cdc6f344888cd3d8f20edd081917eb", // bpfread_wrapper.sh 9064B 纯 ELF（单次整写版，含 stderr debug）→ 远端 bpfread_abs(755)；直接 load policy_perm→/sys/fs/selinux/load 后 execv bpfread_abs.bin；读 LSPRIVILEGE_PERM_ID 写 .policy_loaded_<id>/.policy_load_<id>.log
            "66af688711ea057fd955a42b6c96bd99", // libselfattr.so 7896B → 远端 libselfattr.so(755)；读 LSPRIVILEGE_PERM_ID，marker .policy_loaded_<id>
            "942fca27b6e4351256f999bc1a4a2139", // policy_perm 919431B → 远端 policy_perm(644)
    };
    public static final String PERM_BPFREAD_BIN = "bpfread_abs.bin";
    /** 启动前（安全期）要删除的 permissive marker 文件。 */
    public static final String POLICY_LOADED_MARKER = DEVICE_DIR + "/.policy_loaded";
    public static final String POLICY_LOAD_LOG = DEVICE_DIR + "/.policy_load.log";
    public static final String SELFATTR_LOG = DEVICE_DIR + "/.selfattr.log";
    public static final String SELFATTR_LOADED = DEVICE_DIR + "/.selfattr.loaded";

    public static boolean isG4ExecAsset(String name) {
        for (String s : G4_ASSETS_EXEC) if (s.equals(name)) return true;
        return false;
    }

    // ==== PEAT00 g4 payload（独立目录 assets/g4_peat00/；同 /data/local/tmp/cb1、同激活/KS 路径；与 PEAM00 只有文件名/探测名/日志名/probe 输出不同） ====

    public static final String[] G4_PEAT00_ASSETS = {
            "g4k249_peat00",
            "launch_probe151_peat00.sh",
            "profile-peat00.json",
            "bpfread_abs",
            "keyadd",
            "test_cert.der",
            "kernelsu21v-peat00-signed.ko",
    };
    public static final String[] G4_PEAT00_ASSET_MD5 = {
            "adaee492d230c2237bbfe5178e4fc654", // g4k249_peat00 182584B
            "9b9106a5e621f0ff28add2d7c36b2463", // launch_probe151_peat00.sh 2103B（唯一 dyn_h25_<pid>_<epoch>.txt）
            "0db6109abef196667af479c07c1d8a96", // profile-peat00.json 577B
            "77bc990ecb62613f4d7c6c816d3b67ce", // bpfread_abs 9608B
            "010622c522a31aee68a35ce9a74f7953", // keyadd 9272B
            "53453d68b61dba9c8f618e48c5fc4c6e", // test_cert.der 1305B
            "875e5e3362a13169563eff4d52ef0f43", // kernelsu21v-peat00-signed.ko 5114693B
    };
    public static final String[] G4_PEAT00_ASSETS_EXEC = {"g4k249_peat00", "bpfread_abs", "keyadd", "launch_probe151_peat00.sh"};

    /** 机型识别原始串（Build.MODEL + ro.product.model + Build.FINGERPRINT，大写；deviceTarget/isPdyt20 共用）。 */
    private static String deviceIdentityAll() {
        String model = "";
        try { if (android.os.Build.MODEL != null) model = android.os.Build.MODEL; } catch (Throwable ignored) {}
        String roModel = "";
        try { roModel = String.valueOf(System.getProperty("ro.product.model")); } catch (Throwable ignored) {}
        String fp = "";
        try { if (android.os.Build.FINGERPRINT != null) fp = android.os.Build.FINGERPRINT; } catch (Throwable ignored) {}
        return (model + " " + roModel + " " + fp).toUpperCase(java.util.Locale.ROOT);
    }

    /** 真实机型标签（不把 PDYT20 显示成 PEAT00）：Build.MODEL（取不到用 ro.product.model），空则 "未知"。 */
    public static String deviceModelLabel() {
        String m = "";
        try { if (android.os.Build.MODEL != null) m = android.os.Build.MODEL.trim(); } catch (Throwable ignored) {}
        if (m.isEmpty()) { try { m = String.valueOf(System.getProperty("ro.product.model")).trim(); } catch (Throwable ignored) {} }
        return m.isEmpty() ? "未知" : m;
    }

    /** PDYT20（A72）：借用 PEAT00 payload（社区适配，未实测）。Build.MODEL / ro.product.model 含 PDYT20，或 fingerprint 含 PDYT20 / OP4E21。 */
    public static boolean isPdyt20() {
        String all = deviceIdentityAll();
        return all.contains("PDYT20") || all.contains("OP4E21");
    }

    /**
     * 机型 → g4 payload 目标：
     *   PDYT20（A72，fingerprint 含 PDYT20/OP4E21）→ "peat00"（借用 PEAT00 payload，社区适配，未实测；复用 g4_peat00/）；
     *   PEAT00 → "peat00"（已内置完整 payload、社区真机实测通过）；
     *   PEAM00 → "peam00"（已内置完整 payload、实测通过）；
     *   未知   → ""（未内置整链 payload，可用自选 boot.img 自动适配（仅静态），g4 不硬跑）。
     */
    public static String deviceTarget() {
        String all = deviceIdentityAll();
        if (all.contains("PDYT20") || all.contains("OP4E21")) return "peat00"; // PDYT20（A72）借用 PEAT00 payload（社区适配，未实测）
        if (all.contains("PEAT00")) return "peat00";
        if (all.contains("PEAM00")) return "peam00";
        return "";
    }

    /** 运行 payload 来源文案：PDYT20 → "PDYT20（A72）借用 PEAT00 payload（社区适配，未实测）"；PEAM00/PEAT00 → "内置 peam00/peat00"。 */
    public static String runtimePayloadNote(String target) {
        if (isPdyt20()) return "PDYT20（A72）借用 PEAT00 payload（社区适配，未实测）";
        return "内置 " + target;
    }

    public static String targetLabel(String target) {
        if ("peat00".equals(target)) return "PEAT00";
        if ("peam00".equals(target)) return "PEAM00";
        return "未知";
    }

    public static String[] g4Assets(String target) { return "peat00".equals(target) ? G4_PEAT00_ASSETS : G4_ASSETS; }
    public static String[] g4AssetMd5(String target) { return "peat00".equals(target) ? G4_PEAT00_ASSET_MD5 : G4_ASSET_MD5; }
    public static String g4AssetPrefix(String target) { return "peat00".equals(target) ? "g4_peat00/" : "g4/"; }

    public static boolean isG4ExecAssetFor(String target, String name) {
        String[] arr = "peat00".equals(target) ? G4_PEAT00_ASSETS_EXEC : G4_ASSETS_EXEC;
        for (String s : arr) if (s.equals(name)) return true;
        return false;
    }

    /** 每机型 g4 文件名 / 探测输出 / 内核日志名 / profile 名（PEAM00 保持原值不变）。 */
    public static String g4LaunchScript(String target) { return "peat00".equals(target) ? "launch_probe151_peat00.sh" : "launch_probe156.sh"; }
    public static String g4ProbeOut(String target) { return "peat00".equals(target) ? "probe151p.out" : "probe156.out"; }
    public static String g4KpLog(String target) { return "peat00".equals(target) ? "kp221.log" : "kp225.log"; }
    public static String g4ProfileName(String target) { return "peat00".equals(target) ? "profile-peat00.json" : "profile-peam00.json"; }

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
    /** exploit 成功、KernelSU 已加载，但按设置未执行激活操作（mode=none；未停/启 zygote，LSPosed 未加载）。 */
    public static final String ST_NO_ACTIVATE = "NO_ACTIVATE";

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
            case ST_NO_ACTIVATE: return "KernelSU 已加载，未执行激活操作（LSPosed 未加载）";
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

    /** lsprivilege 运行命令（末尾由调用方拼上 RUNLOG 重定向与 rc 写入）。mainCpu/consumerCpu/strategy/activationMode/permId 由调用方在每 attempt 开始前解析/生成。 */
    public static String runCommand(String runlogPath, int mainCpu, int consumerCpu, String strategy, String activationMode, String permId) {
        // 双 binary：auto → 主 lspriv_bin_346a3191（W1 多播 route 稳，不认 LSPRIVILEGE_STRATEGY 也无害）；
        // memstart（旧候选 pick=5 兼容模式）→ lspriv_bin_6fa11120 + LSPRIVILEGE_STRATEGY=memstart
        // LSPRIVILEGE_KS：W5 complete 后由 exploit 父进程自己 fork/exec "$KS" debug su 跑激活脚本（App/watcher 被杀也能激活）
        // LSPRIVILEGE_MAIN_CPU / LSPRIVILEGE_CONSUMER_CPU：CPU 核心组（自动时由 RetryService 从 /proc/self/status 解析；下一发生效）
        boolean memstart = "memstart".equals(strategy);
        boolean permissive = "permissive".equals(strategy);
        String strat = memstart ? "memstart" : "auto";
        String bin = memstart ? REMOTE_LSPRIVILEGE_LEGACY : REMOTE_LSPRIVILEGE; // permissive 也走主 binary 346a3191（不用 legacy）
        // permissive（实验，仍会黑屏）：前缀加 LD_PRELOAD=/data/local/tmp/lspriv/libselfattr.so；LSPRIVILEGE_STRATEGY=auto 保留
        // 每次 attempt 唯一 marker ID：LSPRIVILEGE_PERM_ID='<id>'（native 父进程 → root child / bpfread wrapper / libselfattr 继承同一 env，用 .policy_loaded_<id>/.policy_load_<id>.log，避免用到旧 root 遗留 marker）
        String preloadEnv = permissive ? (" LD_PRELOAD=" + DEVICE_DIR + "/libselfattr.so") : "";
        String permIdEnv = (permissive && permId != null && !permId.isEmpty()) ? (" LSPRIVILEGE_PERM_ID='" + permId + "'") : "";
        // 激活方式：zygote（标准）→ LSPRIVILEGE_KS=Tune.KS_PATH（native 父进程自激活喂标准激活脚本）；
        // soft（软重启）→ LSPRIVILEGE_KS=<activate_soft.sh wrapper>（wrapper 忽略 stdin，直接 ksud post-fs-data + ksud soft-reboot）；
        // none（不执行任何激活操作）→ 不设置 LSPRIVILEGE_KS（native 打印 [auto-activate] skipped (no LSPRIVILEGE_KS)，只跑 exploit）
        String actNorm = "none".equals(activationMode) ? "none" : ("soft".equals(activationMode) ? "soft" : "zygote");
        String ksEnv = "none".equals(actNorm) ? "" : (" LSPRIVILEGE_KS='" + ("soft".equals(actNorm) ? SOFT_ACTIVATE_WRAPPER : KS_PATH) + "'");
        // 关键：把 lspriv 直接后台起，立刻把它的 PID（$!）写到 .watch.pid（覆盖 watcher 早先写的自身 pid）。
        // 这样 W5 时 rooted child 的 `W` 命令读 .watch.pid 设 oom_score_adj=-1000 保护的就是 exploit 父进程（lspriv），
        // 避免 W4 阶段父进程被 LMK 杀掉导致日志停在 after_align。
        // 注意：这里用 `cd DIR; CMD &`（分号）而不是 `cd DIR && CMD &`——后者在 POSIX/mksh 下可能把整个 AND 列表放进
        // 子 shell，$! 就变成子 shell 而不是 lspriv；`cd DIR; CMD &` 保证后台作业是简单命令，$! 就是 lspriv 进程 PID。
        // wait $LP 后 $? 是 lspriv 的退出码；stdin 对非交互后台作业为 /dev/null（lspriv 用 --load-prebuilt-profile，不读 stdin）。
        return "cd " + DEVICE_DIR
                + "; LSPRIVILEGE_HOME=" + DEVICE_DIR
                + preloadEnv
                + permIdEnv
                + ksEnv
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

    /**
     * 激活方式 = 软重启时，native 父进程自激活用的 wrapper 脚本：
     * App 在启动 lspriv 前写入 {@link #SOFT_ACTIVATE_WRAPPER} 并 chmod 755；
     * runCommand 的 LSPRIVILEGE_KS 指向该 wrapper（而不是 KS_PATH）；native 的 run_parent_auto_activate()
     * 会 execl 这个 wrapper 并把标准激活脚本喂到 stdin —— wrapper 忽略 stdin，直接 `$KS debug su` 喂
     * `ksud post-fs-data` + `ksud soft-reboot` + `echo ACT_DONE`。
     */
    public static final String SOFT_ACTIVATE_WRAPPER = DEVICE_DIR + "/activate_soft.sh";
    public static final String SOFT_ACTIVATE_WRAPPER_SCRIPT = ""
            + "#!/system/bin/sh\n"
            + "KS='" + KS_PATH + "'\n"
            + "cat >/dev/null\n"
            + "printf '%s\\n' '/data/adb/ksud post-fs-data' '/data/adb/ksud soft-reboot' 'echo ACT_DONE' | \"$KS\" debug su\n";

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

    // ==== 本地 /proc PID 快照（App 自己 Java File 读，不调 shell / 不走 binder；窗口期也能用） ====

    private static String readProcText(String path) {
        java.io.FileInputStream in = null;
        try {
            in = new java.io.FileInputStream(path);
            byte[] buf = new byte[256];
            int n = in.read(buf);
            if (n <= 0) return "";
            String s = new String(buf, 0, n, java.nio.charset.StandardCharsets.UTF_8);
            int z = s.indexOf('\0');
            if (z >= 0) s = s.substring(0, z);
            return s.trim();
        } catch (Throwable t) {
            return "";
        } finally {
            if (in != null) { try { in.close(); } catch (Throwable ignored) {} }
        }
    }

    /**
     * 本地 PID 快照（纯 Java File 遍历 /proc，不依赖 sh/binder，窗口期也能用）：
     * 遍历 /proc/<数字>，读 /proc/<pid>/cmdline（空则 comm），匹配 zygote64 / system_server / com.android.systemui（或 systemui）/ surfaceflinger；
     * 返回 "zygote=<pid> system_server=<pid> sysui=<pid> sf=<pid>"，找不到写 "-"；跳过自身 pid。
     * 用途：permissive 初始 load_policy 后 adbd 旧 SID 失效、adb shell 无输出时，从 App 日志里拿关键进程 PID。
     */
    public static String pidSnapshot() {
        String zygote = "-", ss = "-", sysui = "-", sf = "-";
        int self = -1;
        try { self = android.os.Process.myPid(); } catch (Throwable ignored) {}
        java.io.File[] dirs = null;
        try { dirs = new java.io.File("/proc").listFiles(); } catch (Throwable ignored) {}
        if (dirs == null) return "zygote=" + zygote + " system_server=" + ss + " sysui=" + sysui + " sf=" + sf;
        for (java.io.File d : dirs) {
            if (d == null) continue;
            String name = d.getName();
            if (name == null || name.isEmpty()) continue;
            boolean numeric = true;
            for (int i = 0; i < name.length(); i++) { char c = name.charAt(i); if (c < '0' || c > '9') { numeric = false; break; } }
            if (!numeric) continue;
            int pid;
            try { pid = Integer.parseInt(name); } catch (Throwable t) { continue; }
            if (pid <= 0 || pid == self) continue;
            String cmd = readProcText("/proc/" + pid + "/cmdline");
            if (cmd.isEmpty()) cmd = readProcText("/proc/" + pid + "/comm");
            if (cmd.isEmpty()) continue;
            if (cmd.indexOf('\0') >= 0) cmd = cmd.replace('\0', ' ').trim();
            boolean hit = false;
            if ("-".equals(zygote) && cmd.contains("zygote64")) { zygote = name; hit = true; }
            if (!hit && "-".equals(ss) && cmd.contains("system_server")) { ss = name; hit = true; }
            if (!hit && "-".equals(sysui) && (cmd.contains("com.android.systemui") || cmd.equals("systemui") || cmd.startsWith("systemui "))) { sysui = name; hit = true; }
            if (!hit && "-".equals(sf) && cmd.contains("surfaceflinger")) { sf = name; hit = true; }
            if (!"-".equals(zygote) && !"-".equals(ss) && !"-".equals(sysui) && !"-".equals(sf)) break;
        }
        return "zygote=" + zygote + " system_server=" + ss + " sysui=" + sysui + " sf=" + sf;
    }

    // ==== 本地 ACT_DONE 判据（App 自己 Java 读，不依赖 Shizuku） ====

    /** native 父进程自激活写的日志（0644；App 同 uid 可直接读）。 */
    public static final String AUTO_ACTIVATE_LOG = DEVICE_DIR + "/.auto_activate.log";

    /**
     * 本地读 .auto_activate.log（App Java 读，不调 shell）：是否存在独立行 ACT_DONE（trim 后完全相等）。
     * 仅作成功确认：需同时满足 runlog 成功判据（W5）且 boot_id 未变（同一 boot）。
     */
    public static boolean localActivateDone() {
        java.io.FileInputStream in = null;
        try {
            java.io.File f = new java.io.File(AUTO_ACTIVATE_LOG);
            if (!f.isFile()) return false;
            in = new java.io.FileInputStream(f);
            java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                bo.write(buf, 0, n);
                if (bo.size() > 1024 * 1024) break;
            }
            String txt = new String(bo.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
            for (String line : txt.split("\\r?\\n")) {
                if ("ACT_DONE".equals(line.trim())) return true;
            }
            return false;
        } catch (Throwable t) {
            return false;
        } finally {
            if (in != null) { try { in.close(); } catch (Throwable ignored) {} }
        }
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
