package com.ksuadapt.lspriv;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

import rikka.shizuku.Shizuku;
import rikka.shizuku.ShizukuRemoteProcess;

/**
 * 重试状态机 + 前台服务。
 *
 * 状态推进约定：
 *  - attemptNo = 当前/下一次 attempt 序号（1-based），pick = PICK_ORDER[(attemptNo-1)%8]
 *  - inFlight  = 该 attempt 已发起、尚未有结论（窗口/激活/探针阶段）；进程被杀/设备重启后据此恢复
 *  - 窗口期（W1 开始到 W4 完成前）绝不调用任何 Shizuku shell/exec；只允许 Java File 读 RUNLOG
 *  - 成功判据：RUNLOG 含 W5 complete / KernelSU module loaded and SELinux restored，且 rc=0 或 rc 行缺失
 *    （包装 sh 可能被 LMK 杀掉、rc 行永远不落盘；rc 非 0 仍算失败/转激活探针）。看到 W5 后再等 2s 尽量让 rc 落盘。
 *  - 判重启：以本地自己读的 /proc/sys/kernel/random/boot_id（App Java 直读，不经过 Shizuku）与开始时 Shizuku 读到的
 *    boot_id 比较为准（唯一判据）；Settings.Global.BOOT_COUNT 真机不可靠（重启后可能不变/延迟写，zygote/system_server 软重启也会涨），
 *    只在本地 boot_id 读不到时才作 fallback。
 *  - 激活：启动 lspriv 前先用 Shizuku 启动 watch_activate.sh（窗口内纯 builtin 读 RUNLOG，W5 后自己跑 su 激活，
 *    写 marker WATCH_DONE/WATCH_NO_W5）；App 存活时只是等 marker/probe，90s 无结果才 fallback runActivate；
 *    App 进程被 LMK 杀了 watcher 仍会完成激活。
 *  - 失败后：同 boot 未成功且 runlog 有内核写/W2+ 标记 → 推进 attemptNo → reboot；无任何内核写标记（prepare/no-leak/W1 前失败）
 *    → 不重启、直接同 boot 下一发；boot 已变 → 推进后直接继续；kernelsu 已载 → 不重启，只激活
 */
public class RetryService extends Service {
    public static final String ACTION_START = "com.ksuadapt.lspriv.action.START";
    public static final String ACTION_STOP = "com.ksuadapt.lspriv.action.STOP";
    private static final String CHANNEL_ID = "lspriv_retry";
    private static final int NOTIF_ID = 0x4c50;
    private static final int R_STOP = 0;
    private static final int R_CONTINUE = 1;
    private static final Pattern LSPD_RE = Pattern.compile("(^|\\s)(lspd|zygiskd64)(\\s|$)");

    private final AtomicBoolean workerRunning = new AtomicBoolean(false);
    /** 当前进程里 RetryService 是否活着（同进程静态标志；MainActivity.onResume 据此判断要不要重新拉起）。 */
    public static volatile boolean alive = false;
    /** 当前 attempt 的 Shizuku 侧 watcher 进程引用（保持引用避免被回收）。 */
    private volatile ShizukuRemoteProcess watchProc;
    private Handler h;
    private Prefs prefs;
    private Shizuku.OnBinderReceivedListener binderListener;
    private Shizuku.OnBinderDeadListener deadListener;

    // ---------------------------------------------------------------- lifecycle

    @Override
    public void onCreate() {
        super.onCreate();
        alive = true;
        h = new Handler(Looper.getMainLooper());
        prefs = new Prefs(this);
        createChannel();
        try { startForeground(NOTIF_ID, buildNotification()); } catch (Throwable ignored) {}
        binderListener = () -> {
            EventLog.append(this, "[shizuku] 已连接（binder received）");
            h.post(this::kickWorker);
            h.post(this::updateNotification);
        };
        deadListener = () -> {
            EventLog.append(this, "[shizuku] 连接断开（Shizuku 已停止；重新启动后会自动重连）");
            h.post(this::updateNotification);
        };
        try {
            Shizuku.addBinderReceivedListenerSticky(binderListener);
            Shizuku.addBinderDeadListener(deadListener);
        } catch (Throwable ignored) {}
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String act = intent == null ? null : intent.getAction();
        if (ACTION_STOP.equals(act)) {
            prefs.setRetryActive(false);
            prefs.setStopRequested(true);
            prefs.setState(Tune.ST_STOPPED);
            EventLog.append(this, "[stop] 收到停止请求（retryActive=false；若在窗口期，不杀远程 lsprivilege 进程）");
            updateNotification();
            h.postDelayed(() -> { try { stopForeground(true); stopSelf(); } catch (Throwable ignored) {} }, 1200);
            return START_NOT_STICKY;
        }
        EventLog.append(this, "[service] onStart action=" + act
                + " retryActive=" + prefs.retryActive()
                + " attempt=" + prefs.attemptNo() + " pick=" + prefs.pickRank()
                + " inFlight=" + prefs.inFlight()
                + " shizuku=" + shizukuWord());
        updateNotification();
        if (prefs.retryActive()) {
            kickWorker();
        } else {
            h.postDelayed(() -> { try { stopForeground(true); stopSelf(); } catch (Throwable ignored) {} }, 600);
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        alive = false;
        try { Shizuku.removeBinderReceivedListener(binderListener); } catch (Throwable ignored) {}
        try { Shizuku.removeBinderDeadListener(deadListener); } catch (Throwable ignored) {}
        if (h != null) h.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) { return null; }

    // ---------------------------------------------------------------- notification

    private void createChannel() {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            NotificationChannel ch = new NotificationChannel(CHANNEL_ID, "TideRoot retry", NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("TideRoot · temporary root retry");
            nm.createNotificationChannel(ch);
        } catch (Throwable ignored) {}
    }

    private Notification buildNotification() {
        int max = Math.max(1, prefs.maxAttempts());
        int n = Math.min(Math.max(1, prefs.attemptNo()), max);
        int pick = prefs.pickRank();
        String label = Tune.stateLabel(prefs.state());
        String text = "第 " + n + "/" + max + " 次尝试 · pick " + pick + " · " + label;
        Intent it = new Intent(this, MainActivity.class);
        it.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE;
        PendingIntent pi = PendingIntent.getActivity(this, 1, it, piFlags);
        Notification.Builder b = new Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_notify_sync)
                .setContentTitle("TideRoot")
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setOngoing(true)
                .setContentIntent(pi);
        return b.build();
    }

    private void updateNotification() {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (prefs.retryActive()) {
                nm.notify(NOTIF_ID, buildNotification());
            } else {
                // 结束/停止后撤掉通知；worker 在 stopSelf 之后才 setState 也不会把通知重新挂出来
                nm.cancel(NOTIF_ID);
            }
        } catch (Throwable ignored) {}
    }

    // ---------------------------------------------------------------- worker plumbing

    private String shizukuWord() {
        if (ShizukuShell.authorized()) return "已授权";
        if (ShizukuShell.ping()) return "未授权";
        return "未运行";
    }

    private void log(String s) {
        EventLog.append(this, s);
        updateNotification();
    }

    private void setState(String st) {
        prefs.setState(st);
        updateNotification();
    }

    private void kickWorker() {
        if (!prefs.retryActive()) { updateNotification(); return; }
        if (ShizukuShell.ready()) {
            ensureWorker();
        } else if (ShizukuShell.ping()) {
            setState(Tune.ST_WAIT_PERM);
        } else {
            setState(Tune.ST_WAIT_SHIZUKU);
        }
        updateNotification();
    }

    private void ensureWorker() {
        if (!prefs.retryActive()) return;
        if (!workerRunning.compareAndSet(false, true)) {
            // 旧 worker 可能刚要退出；稍后再试，避免 binder 回调撞上退出窗口丢唤醒
            h.postDelayed(this::ensureWorker, 800);
            return;
        }
        Thread th = new Thread(this::driveLoop, "lspriv-worker");
        th.setDaemon(true);
        th.start();
    }

    private static void sleepQuiet(long ms) {
        try { Thread.sleep(ms); } catch (InterruptedException ignored) {}
    }

    private int readBootCountLocal() {
        try {
            return Settings.Global.getInt(getContentResolver(), Settings.Global.BOOT_COUNT, -1);
        } catch (Throwable t) { return -1; }
    }

    /**
     * 本地直接读内核 boot_id（委托 Tune.readBootIdLocal()；App 自己 Java 读 /proc/sys/kernel/random/boot_id，不经过 Shizuku）。
     * 判重启以这个为唯一判据；BOOT_COUNT 只在本地 boot_id 读不到时 fallback。
     */
    private static String readBootIdLocal() {
        return Tune.readBootIdLocal();
    }

    // ---------------------------------------------------------------- verdict / probe helpers

    private static class Verdict {
        boolean success;
        Integer rc;
        boolean w5;
        boolean timeout;
        boolean write1Failed;
        boolean childRoot;
        boolean w4;
    }

    private static class Probe {
        boolean ok;
        String boot = "";
        int ksu = -1;
        boolean hasLspd;
        String brief = "";
    }

    private static String readAll(File f) {
        if (f == null || !f.isFile()) return "";
        FileInputStream in = null;
        try {
            in = new FileInputStream(f);
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
            return new String(bos.toByteArray(), StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return "";
        } finally {
            if (in != null) { try { in.close(); } catch (Throwable ignored) {} }
        }
    }

    private static Verdict analyzeFile(File f) {
        Verdict v = new Verdict();
        String txt = readAll(f);
        if (txt.isEmpty()) return v;
        v.w5 = txt.contains("W5 complete") || txt.contains("KernelSU module loaded and SELinux restored");
        v.write1Failed = txt.contains("Write 1 failed");
        v.childRoot = txt.contains("child is root!");
        v.w4 = txt.contains("[W4]");
        String[] ls = txt.split("\\r?\\n");
        String last = "";
        for (int i = ls.length - 1; i >= 0; i--) {
            if (!ls[i].trim().isEmpty()) { last = ls[i].trim(); break; }
        }
        if (last.startsWith("rc=")) {
            try { v.rc = Integer.parseInt(last.substring(3).trim()); } catch (Throwable ignored) {}
        }
        // 成功判据：只要看到 W5 complete 就算成功（rc 行可能因包装 sh 被 LMK 杀掉而永远不落盘；rc 非 0 仍算失败）
        v.success = v.w5 && (v.rc == null || v.rc == 0);
        return v;
    }

    private Probe probe() {
        Probe p = new Probe();
        ShizukuShell.Res r = ShizukuShell.sh(Tune.ACTIVATE_PROBE, 15);
        String out = r.out == null ? "" : r.out;
        String[] ls = out.split("\\r?\\n");
        if (ls.length >= 2) {
            String b = ls[0].trim();
            if (b.matches("[0-9a-fA-F\\-]{8,}")) {
                p.boot = b;
                try { p.ksu = Integer.parseInt(ls[1].trim()); } catch (Throwable t) { p.ksu = -1; }
                StringBuilder sb = new StringBuilder();
                for (int i = 2; i < ls.length; i++) {
                    String l = ls[i].trim();
                    if (l.isEmpty()) continue;
                    sb.append(l).append(" | ");
                    if (LSPD_RE.matcher(l).find()) p.hasLspd = true;
                }
                p.brief = sb.toString();
                p.ok = true;
            }
        }
        return p;
    }

    private static String lastLines(String s, int n) {
        if (s == null) return "";
        String[] ls = s.split("\\r?\\n");
        StringBuilder sb = new StringBuilder();
        int from = Math.max(0, ls.length - n);
        for (int i = from; i < ls.length; i++) {
            String t = ls[i].trim();
            if (t.isEmpty()) continue;
            if (t.length() > 240) t = t.substring(0, 240) + "…";
            if (sb.length() > 0) sb.append(" | ");
            sb.append(t);
        }
        return sb.toString();
    }

    // ---------------------------------------------------------------- attempt accounting

    private boolean advanceAttempt(int N) {
        int next = N + 1;
        int max = prefs.maxAttempts();
        if (next > max) {
            prefs.setInFlight(false);
            prefs.setRetryActive(false);
            prefs.setAttemptNo(max);
            setState(Tune.ST_GAVE_UP);
            log("[上限] 已尝试 " + max + "/" + max + " 次，停止自动重试；日志保留在外部专属目录");
            return false;
        }
        prefs.nextAttempt(next, Tune.pickFor(next));
        return true;
    }

    private void giveUp(int N) {
        prefs.setInFlight(false);
        prefs.setRetryActive(false);
        setState(Tune.ST_GAVE_UP);
        log("[上限] 达到最大尝试次数 " + prefs.maxAttempts() + "，停止自动重试；日志保留");
    }

    private void success(int N) {
        prefs.setInFlight(false);
        prefs.setRetryActive(false);
        setState(Tune.ST_DONE);
        log("[✓] attempt " + N + " 完成：KernelSU + LSPosed 已激活（pick=" + Tune.pickFor(N) + "），未重启设备");
    }

    // ---------------------------------------------------------------- main loop

    private void driveLoop() {
        try {
            while (true) {
                if (!prefs.retryActive()) { setState(Tune.ST_STOPPED); return; }

                // ---- 未决 attempt 的恢复（进程重启 / 设备重启后） ----
                if (prefs.inFlight()) {
                    int r = recoverInFlight();
                    if (r == R_CONTINUE) continue;
                    return;
                }

                int N = prefs.attemptNo();
                int max = prefs.maxAttempts();
                if (N > max) { giveUp(N); return; }

                if (!ShizukuShell.ready()) {
                    setState(ShizukuShell.ping() ? Tune.ST_WAIT_PERM : Tune.ST_WAIT_SHIZUKU);
                    return;
                }
                String bootNow = ShizukuShell.bootId();
                if (bootNow.isEmpty()) { setState(Tune.ST_WAIT_SHIZUKU); return; }
                int ksu = ShizukuShell.ksuCount();
                int pick = Tune.pickFor(N);
                int bc = readBootCountLocal();

                // 当前 boot 已经加载 kernelsu：成功 boot，不跑 exploit、不重启，只做激活/验证
                if (ksu > 0) {
                    prefs.beginAttempt(N, pick, bootNow, System.currentTimeMillis(), bc);
                    log("[已 root] boot=" + Tune.shortBoot(bootNow) + " 已加载 kernelsu；跳过 exploit，直接激活/验证");
                    int r = activateAndProbe(N, bootNow);
                    if (r == R_CONTINUE) continue;
                    return;
                }

                prefs.beginAttempt(N, pick, bootNow, System.currentTimeMillis(), bc);
            log("=== attempt " + N + "/" + max + " · pick=" + pick + " · boot=" + Tune.shortBoot(bootNow)
                    + " · local_boot=" + Tune.shortBoot(readBootIdLocal()) + " ===");

                // ---- 1) 部署 ----
                setState(Tune.ST_DEPLOY);
                if (!Deployer.deployAll(this)) {
                    log("[!] 部署失败，停止自动重试（retryActive=false）；检查后重新点开始");
                    prefs.setInFlight(false);
                    prefs.setRetryActive(false);
                    setState(Tune.ST_ERROR);
                    return;
                }
                if (!prefs.retryActive()) { log("[stop] 部署完成，用户已停止，不启动 exploit"); setState(Tune.ST_STOPPED); return; }
                if (!ShizukuShell.ready()) { setState(Tune.ST_WAIT_SHIZUKU); return; }

                // ---- 2) 写 pick ----
                ShizukuShell.Res wp = ShizukuShell.sh("echo " + pick + " > " + Tune.PICK_FILE + " && cat " + Tune.PICK_FILE, 20);
                String wpOut = wp.out == null ? "" : wp.out.trim();
                if (wp.rc != 0 || !String.valueOf(pick).equals(wpOut)) {
                    log("[!] 写 memstart_pick 失败 rc=" + wp.rc + " out=" + wp.all());
                    int r = handleFailure(N, bootNow, "写 memstart_pick 失败");
                    if (r == R_CONTINUE) continue;
                    return;
                }
                log("[pick] memstart_pick=" + wpOut);

                // ---- 3) 启动 lsprivilege（之后进入窗口期：禁止任何 Shizuku shell） ----
                File ext = getExternalFilesDir(null);
                if (ext == null) {
                    log("[!] 外部专属目录不可用（getExternalFilesDir=null）");
                    prefs.setInFlight(false);
                    prefs.setRetryActive(false);
                    setState(Tune.ST_ERROR);
                    return;
                }
                ext.mkdirs();
                File runlog = new File(ext, "run_" + N + ".log");
                // 窗口前（此刻还不是窗口期）先确认 shell 能写这个外部专属目录；写不了就别启动 exploit
                ShizukuShell.Res wt = ShizukuShell.sh("mkdir -p '" + ext.getAbsolutePath() + "' && echo ok > '" + runlog.getAbsolutePath() + "' && cat '" + runlog.getAbsolutePath() + "'", 20);
                if (wt.rc != 0 || !"ok".equals(wt.out == null ? "" : wt.out.trim())) {
                    log("[!] 外部专属目录 shell 不可写: " + runlog.getAbsolutePath() + " · " + wt.all());
                    prefs.setInFlight(false);
                    prefs.setRetryActive(false);
                    setState(Tune.ST_ERROR);
                    return;
                }
                // 不要 runlog.delete()：保留 shell 刚创建的 runlog（内容 "ok"），watcher 启动第一轮就要读它；
                // mksh 下 `done < "$LOG"` 重定向失败会让 watcher 直接退出（真机保护 watcher errno=2 的根因）。
                // lspriv 启动时的 `> runlog` 会自己截断覆盖。
                // ---- watcher：Shizuku 侧独立激活（App 进程被 LMK 杀了也能在 W5 后自动激活） ----
                File marker = new File(ext, "watch_activate_" + N + ".log");
                if (marker.exists()) marker.delete();
                try {
                    // 覆盖写（writePipe 是 cat > path，不能用追加模式的 writeBase64，否则重复 attempt 会叠加两份）
                    ShizukuShell.sh("rm -f '" + Tune.WATCH_PATH + "'", 20);
                    ShizukuShell.writePipe(Tune.WATCH_PATH, Tune.WATCH_SCRIPT.getBytes(StandardCharsets.UTF_8));
                } catch (Throwable t) {
                    log("[watcher] 写 watch_activate.sh 失败: " + t);
                    prefs.setInFlight(false);
                    prefs.setRetryActive(false);
                    setState(Tune.ST_ERROR);
                    return;
                }
                ShizukuShell.Res wch = ShizukuShell.sh("chmod 755 '" + Tune.WATCH_PATH + "' && test -x '" + Tune.WATCH_PATH + "' && wc -c < '" + Tune.WATCH_PATH + "'; echo WATCH_SH_RC=$?", 20);
                if (wch.out == null || !wch.out.contains("WATCH_SH_RC=0")) {
                    log("[watcher] chmod/校验 watch_activate.sh 失败: " + wch.all());
                    prefs.setInFlight(false);
                    prefs.setRetryActive(false);
                    setState(Tune.ST_ERROR);
                    return;
                }
                log("[watcher] 已写 " + Tune.WATCH_PATH + " (755, " + Tune.WATCH_SCRIPT.getBytes(StandardCharsets.UTF_8).length + "B)；先启动 watcher 再启动 lsprivilege");
                try {
                    watchProc = Shizuku.newProcess(new String[]{"sh", Tune.WATCH_PATH, runlog.getAbsolutePath(), marker.getAbsolutePath(), Tune.KS_PATH}, null, null);
                    log("[watcher] 已启动 watcher（marker=" + marker.getAbsolutePath() + "）；之后直到 attempt 结束不再调用任何 shell 命令");
                } catch (Throwable tw) {
                    watchProc = null;
                    log("[watcher] 启动失败（不致命，App 存活时仍会 fallback runActivate）: " + tw);
                }
                // CPU 核心组：自动 = 每 attempt 启动前由 App 自己 Java 读 /proc/self/status 的 Cpus_allowed_list（不调 shell）；手动 = 预设
                int mainCpu = prefs.mainCpu();
                int consumerCpu = prefs.consumerCpu();
                if (mainCpu < 0 || consumerCpu < 0) {
                    String allowed = Tune.readCpusAllowedList();
                    int[] pair = Tune.autoCpuPair(allowed); // 优先最后两个（最大编号）CPU（大核），不足回退 0/1
                    mainCpu = pair[0];
                    consumerCpu = pair[1];
                    log("[cpu] auto → main=" + mainCpu + " consumer=" + consumerCpu + " (allowed=" + allowed + ")");
                } else {
                    log("[cpu] main=" + mainCpu + " consumer=" + consumerCpu + "（本 attempt 生效）");
                }
                String strategy = "memstart".equals(prefs.strategy()) ? "memstart" : "auto";
                log("[strategy] " + ("memstart".equals(strategy) ? "memstart（旧候选 pick=5 兼容模式，跳过 KASLR）" : "auto（KASLR image 优先，旧候选兜底）"));
                String cmd = Tune.runCommand(runlog.getAbsolutePath(), mainCpu, consumerCpu, strategy);
                setState(Tune.ST_RUNNING);
                long t0 = SystemClock.uptimeMillis();
                ShizukuRemoteProcess proc;
                try {
                    proc = Shizuku.newProcess(new String[]{"sh", "-c", cmd}, null, null);
                } catch (Throwable t) {
                    log("[!] 启动 lsprivilege 失败: " + t);
                    int r = handleFailure(N, bootNow, "启动 lsprivilege 失败: " + t);
                    if (r == R_CONTINUE) continue;
                    return;
                }
                log("[窗口] lsprivilege 已启动（后台，.watch.pid=lspriv PID，rooted child 的 W 命令会保护父进程）；RUNLOG=" + runlog.getAbsolutePath());
                log("[窗口] W1→W4 完成前不调用 Shizuku shell，只用 Java 读 RUNLOG（每 1s）");

                boolean loggedChild = false, loggedW4 = false, loggedW5 = false, loggedWrite1 = false;
                boolean localReboot = false;
                Verdict v = new Verdict();
                while (true) {
                    if (!prefs.retryActive()) {
                        log("[stop] 用户停止；不杀远程 lsprivilege 进程，退出等待");
                        setState(Tune.ST_STOPPED);
                        return;
                    }
                    v = analyzeFile(runlog);
                    long el = SystemClock.uptimeMillis() - t0;
                    if (v.childRoot && !loggedChild) { loggedChild = true; log("[窗口] 里程碑 child is root! (" + (el / 1000) + "s)"); }
                    if (v.w4 && !loggedW4) { loggedW4 = true; log("[窗口] 里程碑 [W4] 出现 (" + (el / 1000) + "s)"); }
                    if (v.w5 && !loggedW5) { loggedW5 = true; log("[窗口] 里程碑 W5 complete (" + (el / 1000) + "s)"); }
                    if (v.write1Failed && !loggedWrite1) { loggedWrite1 = true; log("[窗口] 出现 Write 1 failed (" + (el / 1000) + "s)"); }
                    if (v.w5 && v.rc == null) {
                        // W5 已出现但 rc 行还没落盘：给 2s 尽量让它落盘（只读本地文件），然后按 W5 直接判成功
                        log("[窗口] 已看到 W5 complete，未见 rc 行；等 2s 让 rc 落盘后按 W5 判成功 (" + (el / 1000) + "s)");
                        sleepQuiet(2000);
                        v = analyzeFile(runlog);
                        el = SystemClock.uptimeMillis() - t0;
                    }
                    if (v.success) {
                        log("[成功] RUNLOG 判据满足（W5" + (v.rc != null ? " + rc=0" : "，无 rc 行") + "），耗时 " + (el / 1000) + "s");
                        break;
                    }
                    if (v.rc != null) {
                        log("[失败] lsprivilege 返回 rc=" + v.rc + "，耗时 " + (el / 1000) + "s");
                        break;
                    }
                    String localBid = readBootIdLocal();
                    boolean bidChanged = !localBid.isEmpty() && !localBid.equals(bootNow);
                    int bcNow = readBootCountLocal();
                    boolean bcChanged = bc >= 0 && bcNow >= 0 && bcNow != bc;
                    // boot_id 为唯一判据；只有 local boot_id 读不到时才用 BOOT_COUNT fallback（软重启也会涨 BC）
                    if (bidChanged || (localBid.isEmpty() && bcChanged)) {
                        log("[失败] 窗口期内检测到设备重启（local boot_id=" + Tune.shortBoot(localBid) + " vs 开始时 " + Tune.shortBoot(bootNow)
                                + (bidChanged ? "" : "；BOOT_COUNT " + bc + " → " + bcNow) + "）");
                        localReboot = true;
                        break;
                    }
                    if (el > Tune.WINDOW_TIMEOUT_MS) {
                        v.timeout = true;
                        log("[失败] 窗口超时 " + (el / 1000) + "s");
                        break;
                    }
                    sleepQuiet(1000);
                }

                if (localReboot) {
                    if (!advanceAttempt(N)) return;
                    continue; // 新 boot，外层继续下一 attempt（Shizuku 不可用会转 WAIT_SHIZUKU）
                }
                if (v.success) {
                    int r = activateAndProbe(N, bootNow);
                    if (r == R_CONTINUE) continue;
                    return;
                }
                int r = handleFailure(N, bootNow, v.timeout ? ("超时(" + (Tune.WINDOW_TIMEOUT_MS / 1000) + "s)") : ("rc=" + v.rc));
                if (r == R_CONTINUE) continue;
                return;
            }
        } catch (Throwable t) {
            log("[!] 状态机异常: " + t);
            setState(Tune.ST_ERROR);
        } finally {
            workerRunning.set(false);
            updateNotification();
            if (!prefs.retryActive()) {
                h.postDelayed(() -> { try { stopForeground(true); stopSelf(); } catch (Throwable ignored) {} }, 300);
            }
        }
    }

    // ---------------------------------------------------------------- in-flight recovery

    private int recoverInFlight() {
        int N = prefs.attemptNo();
        String bootBefore = prefs.bootIdBefore();
        File ext = getExternalFilesDir(null);
        File runlog = ext == null ? null : new File(ext, "run_" + N + ".log");
        int bcSaved = prefs.bootCount();
        int bcNow = readBootCountLocal();
        boolean bcChanged = bcSaved >= 0 && bcNow >= 0 && bcNow != bcSaved;
        String localBid = readBootIdLocal();
        boolean bidChanged = !localBid.isEmpty() && !bootBefore.isEmpty() && !localBid.equals(bootBefore);
        // boot_id 为唯一判据；只有 local boot_id 读不到时才用 BOOT_COUNT fallback（软重启也会涨 BOOT_COUNT）
        boolean localReboot = bidChanged || (localBid.isEmpty() && bcChanged);
        log("[恢复] 发现未决 attempt " + N + "（pick=" + Tune.pickFor(N) + "，boot=" + Tune.shortBoot(bootBefore)
                + "，local boot_id=" + (localBid.isEmpty() ? "?" : localBid) + "）"
                + (localReboot ? "；检测到设备已重启（" + (bidChanged ? "boot_id " + Tune.shortBoot(bootBefore) + " → " + Tune.shortBoot(localBid) : "BOOT_COUNT " + bcSaved + " → " + bcNow) + "）"
                              : "；未检测到重启，继续看本地 RUNLOG"));

        if (localReboot) {
            // 设备重启过：该 attempt 作废，窗口随重启结束
            if (!advanceAttempt(N)) return R_STOP;
            if (!ShizukuShell.ready()) {
                setState(ShizukuShell.ping() ? Tune.ST_WAIT_PERM : Tune.ST_WAIT_SHIZUKU);
                return R_STOP;
            }
            return R_CONTINUE;
        }

        Verdict v = analyzeFile(runlog);
        long started = prefs.windowStartedWall();
        long elapsed = started > 0 ? System.currentTimeMillis() - started : 0;

        // RUNLOG 里还没有 rc、也没有 W5：可能窗口仍在进行 → 只读本地 RUNLOG 等，绝不调 shell
        if (v.rc == null && !v.w5 && started > 0 && elapsed < Tune.WINDOW_TIMEOUT_MS) {
            setState(Tune.ST_RUNNING);
            log("[恢复] 窗口可能仍在进行：只读本地 RUNLOG 继续等待（已 " + (elapsed / 1000) + "s / 上限 " + (Tune.WINDOW_TIMEOUT_MS / 1000) + "s）");
            while (true) {
                if (!prefs.retryActive()) { setState(Tune.ST_STOPPED); return R_STOP; }
                v = analyzeFile(runlog);
                elapsed = System.currentTimeMillis() - started;
                if (v.success || v.rc != null) break;
                if (elapsed >= Tune.WINDOW_TIMEOUT_MS) { v.timeout = true; break; }
                String bid2 = readBootIdLocal();
                boolean bid2Changed = !bid2.isEmpty() && !bootBefore.isEmpty() && !bid2.equals(bootBefore);
                int bc2 = readBootCountLocal();
                boolean bc2Changed = bcSaved >= 0 && bc2 >= 0 && bc2 != bcSaved;
                if (bid2Changed || (bid2.isEmpty() && bc2Changed)) {
                    log("[恢复] 等待期间检测到设备重启（" + (bid2Changed ? "local boot_id=" + Tune.shortBoot(bid2) + " vs " + Tune.shortBoot(bootBefore) : "BOOT_COUNT " + bcSaved + " → " + bc2) + "）");
                    if (!advanceAttempt(N)) return R_STOP;
                    if (!ShizukuShell.ready()) {
                        setState(ShizukuShell.ping() ? Tune.ST_WAIT_PERM : Tune.ST_WAIT_SHIZUKU);
                        return R_STOP;
                    }
                    return R_CONTINUE;
                }
                sleepQuiet(1000);
            }
        }

        // 有 W5 但还没看到 rc：给 2s 让 rc 尽量落盘（只读本地文件），然后按 W5 判成功
        if (v.w5 && v.rc == null) {
            sleepQuiet(2000);
            v = analyzeFile(runlog);
        }

        if (v.success) {
            if (!ShizukuShell.ready()) {
                setState(ShizukuShell.ping() ? Tune.ST_WAIT_PERM : Tune.ST_WAIT_SHIZUKU);
                return R_STOP;
            }
            String bootNow = ShizukuShell.bootId();
            if (bootNow.isEmpty()) { setState(Tune.ST_WAIT_SHIZUKU); return R_STOP; }
            if (!bootNow.equals(bootBefore)) {
                log("[失败] RUNLOG 有成功判据，但 boot 已变化 " + Tune.shortBoot(bootBefore) + " → " + Tune.shortBoot(bootNow) + "（KernelSU 已丢失）");
                if (!advanceAttempt(N)) return R_STOP;
                return R_CONTINUE;
            }
            log("[恢复] RUNLOG 已满足成功判据（W5" + (v.rc != null ? " + rc=0" : "，无 rc 行") + "），进入激活验证");
            return activateAndProbe(N, bootBefore);
        }

        String reason = v.timeout ? ("超时(" + (Tune.WINDOW_TIMEOUT_MS / 1000) + "s，恢复判定)") : (v.rc != null ? ("rc=" + v.rc) : "窗口未完成（恢复判定）");
        return handleFailure(N, bootBefore, reason);
    }

    // ---------------------------------------------------------------- failure handling

    /**
     * 失败处理前读 runlog：是否出现过"内核写已发生/进入 W2"标记。
     * 出现任一标记（child is root! / W1: SELinux attack_write / W2: cred / W4 / W5 / Write 1 failed 等）→ 必须走现有重启流程（不允许同 boot 重跑）；
     * 完全没有 → 说明失败发生在内核写之前（prepare/no-leak/W1 之前），可安全同 boot 重试。
     */
    private static boolean hasKernelWriteMarkers(File runlog) {
        String txt = runlog == null ? "" : readAll(runlog);
        if (txt.isEmpty()) return false;
        String[] markers = {
                "child is root!",
                "W1: SELinux",
                "attack_write",
                "W2: cred",
                "W2:",
                "W3:",
                "W4: SELinux restore",
                "[W4]",
                "W4:",
                "W5",
                "Write 1 failed",
                "KernelSU module loaded and SELinux restored",
                "KernelSU loaded",
        };
        for (String m : markers) {
            if (txt.contains(m)) return true;
        }
        return false;
    }

    private int handleFailure(int N, String bootBefore, String reason) {
        log("[失败] attempt " + N + "（pick=" + Tune.pickFor(N) + "）：" + reason);
        if (!ShizukuShell.ready()) {
            setState(ShizukuShell.ping() ? Tune.ST_WAIT_PERM : Tune.ST_WAIT_SHIZUKU);
            return R_STOP; // inFlight 保持 true；binder 重连后 recoverInFlight 再判
        }
        String bootNow = ShizukuShell.bootId();
        if (bootNow.isEmpty()) { setState(Tune.ST_WAIT_SHIZUKU); return R_STOP; }
        int ksu = ShizukuShell.ksuCount();

        // kernelsu 已在当前 boot 加载：成功 boot，绝不重启，转激活验证
        if (bootNow.equals(bootBefore) && ksu > 0) {
            log("[!] kernelsu 已加载 → 不重启，转激活验证");
            return activateAndProbe(N, bootBefore);
        }

        if (!bootNow.equals(bootBefore)) {
            log("[失败] boot 已变化 " + Tune.shortBoot(bootBefore) + " → " + Tune.shortBoot(bootNow) + "（设备已重启过，不再重启）");
            if (!advanceAttempt(N)) return R_STOP;
            return R_CONTINUE; // 新 boot，继续下一 attempt
        }

        // 同 boot 未成功：失败处理前读 runlog，判定是否发生过内核写/进入 W2（child is root! / W2 / attack_write / W4 / W5 等）
        File ext = getExternalFilesDir(null);
        File runlog = ext == null ? null : new File(ext, "run_" + N + ".log");
        if (!hasKernelWriteMarkers(runlog)) {
            // 完全没有内核写标记（prepare/no-leak/W1 之前失败，rc=1、boot 未变）：安全同 boot 重试，不重启设备
            log("[重试] 未发生内核写，不重启设备，直接下一发");
            if (!advanceAttempt(N)) return R_STOP;
            return R_CONTINUE; // 同 boot、同 Shizuku 立即下一发（仍受 maxAttempts 总上限约束）
        }

        // 同 boot 未成功且已发生内核写 → 推进到下一 attempt，然后尝试重启设备
        if (!advanceAttempt(N)) return R_STOP;
        setState(Tune.ST_WAIT_REBOOT);
        log("[reboot] 同 boot 未成功，且 runlog 有内核写/W2+ 标记，尝试重启设备…");
        ShizukuShell.Res rb = ShizukuShell.sh("reboot", 15);
        log("[reboot] reboot 返回 rc=" + rb.rc + (rb.err == null || rb.err.trim().isEmpty() ? "" : " err=" + rb.err.trim()));
        if (rb.rc != 0) log("[!] reboot 失败/未生效，请手动重启设备；重启后自动继续下一 attempt");

        // 等待重启（最多约 90s）；如果设备还活着且 boot 没变，再催两次
        for (int i = 0; i < 30; i++) {
            sleepQuiet(3000);
            if (!prefs.retryActive()) return R_STOP;
            if (!ShizukuShell.ping()) break;
            String bn = ShizukuShell.bootId();
            if (!bn.isEmpty() && !bn.equals(bootBefore)) {
                log("[reboot] 检测到 boot 变化 " + Tune.shortBoot(bootBefore) + " → " + Tune.shortBoot(bn) + "，设备已重启");
                break;
            }
            if (i == 10 || i == 20) {
                log("[reboot] 还没重启，再发一次 reboot");
                ShizukuShell.sh("reboot", 10);
            }
        }
        setState(Tune.ST_WAIT_REBOOT);
        log("[reboot] 若设备未自动重启，请手动重启；重启后会继续下一 attempt（当前等待 Shizuku/BOOT_COMPLETED）");
        return R_STOP;
    }

    // ---------------------------------------------------------------- activation + probe

    /**
     * 激活/确认。顺序（进入这里时 W5 已出现 = W4 已完成，才允许调用 Shizuku shell）：
     *  1) 先 probe：已激活 → success；boot 变了 → afterLostBoot。
     *  2) 等 Shizuku 侧 watcher（最多 Tune.WATCH_WAIT_MS=90s）：每 3s 读 marker + probe。
     *     probe 命中（lspd/zygiskd64）→ success（不重复激活）；
     *     marker=WATCH_DONE 且 probe 命中 → success；WATCH_DONE 后 probe 未命中 → 继续探针确认（不重复激活）；
     *     marker=WATCH_NO_W5 或 90s 内没有 WATCH_DONE → fallback 现有 runActivate。
     *  3) fallback runActivate 后 → 45s 探针循环（probeLoop）。
     */
    private int activateAndProbe(int N, String bootBefore) {
        setState(Tune.ST_ACTIVATING);
        log("[激活] 检查当前状态（期望 boot=" + Tune.shortBoot(bootBefore) + "，先看 watcher marker/probe）");
        File ext = getExternalFilesDir(null);
        File marker = ext == null ? null : new File(ext, "watch_activate_" + N + ".log");

        Probe pr = probe();
        if (pr.ok) {
            if (!pr.boot.equals(bootBefore)) {
                return afterLostBoot(N, bootBefore, pr.boot, "首次探针");
            }
            if (pr.hasLspd) {
                log("[激活] 首次探针已命中 lspd/zygiskd64 → 直接成功，不重复激活");
                success(N);
                return R_STOP;
            }
        } else {
            log("[激活] 首次探针暂不可用（Shizuku 掉线/命令失败），继续等 watcher/probe");
        }

        // ---- 等 Shizuku 侧 watcher 自己激活（App 只是旁观 + probe 确认，不重复激活） ----
        long deadline = SystemClock.uptimeMillis() + Tune.WATCH_WAIT_MS;
        int wi = 0;
        boolean sawDone = false;
        while (SystemClock.uptimeMillis() < deadline) {
            if (!prefs.retryActive()) { setState(Tune.ST_STOPPED); return R_STOP; }
            String m = readAll(marker);
            boolean mDone = m.contains("WATCH_DONE");
            boolean mNoW5 = m.contains("WATCH_NO_W5");
            if (mNoW5) {
                log("[激活] watcher marker=WATCH_NO_W5（runlog 有 rc 但无 W5）→ 转 fallback runActivate");
                break;
            }
            wi++;
            Probe p2 = probe();
            if (p2.ok) {
                if (!p2.boot.equals(bootBefore)) {
                    return afterLostBoot(N, bootBefore, p2.boot, "等 watcher 探针#" + wi);
                }
                if (p2.hasLspd) {
                    log("[激活] 探针#" + wi + " 命中 lspd/zygiskd64（marker=" + (mDone ? "WATCH_DONE" : "未完成") + "）→ 直接成功，不重复激活");
                    success(N);
                    return R_STOP;
                }
                if (wi == 1 || (mDone && !sawDone)) {
                    log("[激活] 等 watcher probe#" + wi + ": boot=" + Tune.shortBoot(p2.boot) + " ksu=" + p2.ksu
                            + " lspd=- marker=" + (mDone ? "WATCH_DONE" : (m.isEmpty() ? "无" : "有但未完成")));
                }
            }
            if (mDone && !sawDone) {
                sawDone = true;
                log("[激活] watcher marker=WATCH_DONE（激活脚本已跑完）；继续探针确认，不再重复激活");
            }
            sleepQuiet(Tune.PROBE_INTERVAL_MS);
        }

        if (sawDone) {
            // watcher 已跑完激活脚本但 90s 内探针还没命中：只继续探针确认，不重复激活
            log("[激活] watcher 已 WATCH_DONE，但 " + (Tune.WATCH_WAIT_MS / 1000) + "s 内探针未命中 → 继续探针确认（不重复激活）");
            return probeLoop(N, bootBefore, Tune.PROBE_TIMEOUT_MS);
        }

        // ---- fallback：watcher 未给出 WATCH_DONE（WATCH_NO_W5 / 90s 无结果 / 没启动）→ 现有 runActivate ----
        log("[激活] watcher 未给出 WATCH_DONE（90s 内无结果或 WATCH_NO_W5）→ fallback 现有 runActivate");
        ShizukuShell.Res ex = ShizukuShell.sh("test -e '" + Tune.KS_PATH + "'; echo KS_EXISTS_RC=$?", 20);
        boolean ksExists = ex.out != null && ex.out.contains("KS_EXISTS_RC=0");
        log("[激活] ks_check: " + (ksExists ? "KS 存在" : "KS 不存在（跳过 su 激活）") + " · " + ex.all());
        if (ksExists) {
            log("[激活] 执行 activate 脚本（只停 zygote_secondary/zygote）；最多等 " + Tune.ACTIVATE_WAIT_SEC + "s 或看到 ACT_DONE");
            runActivate(Tune.activateRemoteCommand());
        }
        return probeLoop(N, bootBefore, Tune.PROBE_TIMEOUT_MS);
    }

    /** 探针循环（最多 timeoutMs，每 PROBE_INTERVAL_MS 一次）；命中 lspd/zygiskd64 → success；超时 → ACT_FAILED（不重启）。 */
    private int probeLoop(int N, String bootBefore, long timeoutMs) {
        setState(Tune.ST_PROBING);
        long deadline = SystemClock.uptimeMillis() + timeoutMs;
        int pi = 0;
        while (SystemClock.uptimeMillis() < deadline) {
            if (!prefs.retryActive()) { setState(Tune.ST_STOPPED); return R_STOP; }
            pi++;
            Probe p2 = probe();
            if (p2.ok) {
                log("[探针#" + pi + "] boot=" + Tune.shortBoot(p2.boot) + " ksu=" + p2.ksu
                        + " lspd=" + (p2.hasLspd ? "✓" : "-") + " | " + p2.brief);
                if (!p2.boot.equals(bootBefore)) {
                    return afterLostBoot(N, bootBefore, p2.boot, "探针#" + pi);
                }
                if (p2.hasLspd) {
                    success(N);
                    return R_STOP;
                }
            } else {
                log("[探针#" + pi + "] 失败（Shizuku 暂不可用）");
            }
            sleepQuiet(Tune.PROBE_INTERVAL_MS);
        }

        // 成功 boot 上激活探针超时：不重启、不重跑 exploit
        prefs.setInFlight(false);
        prefs.setRetryActive(false);
        setState(Tune.ST_ACT_FAILED);
        log("[!] KernelSU 已加载，但 LSPosed 激活探针在 " + (timeoutMs / 1000) + "s 内未确认（未重启；可手动检查后重新点开始）");
        return R_STOP;
    }

    private int afterLostBoot(int N, String bootBefore, String nowDesc, String where) {
        log("[!] " + where + " 发现设备再次重启 boot " + Tune.shortBoot(bootBefore) + " → " + nowDesc + "，KernelSU 丢失");
        if (!advanceAttempt(N)) return R_STOP;
        if (!ShizukuShell.ready()) {
            setState(ShizukuShell.ping() ? Tune.ST_WAIT_PERM : Tune.ST_WAIT_SHIZUKU);
            return R_STOP;
        }
        return R_CONTINUE;
    }

    private void runActivate(String remote) {
        try {
            ShizukuRemoteProcess p = Shizuku.newProcess(new String[]{"sh", "-c", remote}, null, null);
            final StringBuilder sb = new StringBuilder();
            final StringBuilder eb = new StringBuilder();
            Thread t1 = new Thread(() -> copyStream(p.getInputStream(), sb));
            Thread t2 = new Thread(() -> copyStream(p.getErrorStream(), eb));
            t1.setDaemon(true); t2.setDaemon(true);
            t1.start(); t2.start();
            long deadline = SystemClock.uptimeMillis() + Tune.ACTIVATE_WAIT_SEC * 1000L;
            boolean sawDone = false;
            while (SystemClock.uptimeMillis() < deadline) {
                if (sb.toString().contains("ACT_DONE")) { sawDone = true; break; }
                if (!prefs.retryActive()) break;
                try { Thread.sleep(200); } catch (InterruptedException ie) { break; }
            }
            try { Thread.sleep(500); } catch (InterruptedException ignored) {}
            String so = sb.toString();
            String se = eb.toString();
            log("[激活] 输出" + (sawDone ? "含 ACT_DONE（提前结束等待）" : "未等到 ACT_DONE（" + Tune.ACTIVATE_WAIT_SEC + "s 超时，继续探针）") + "；stdout tail: " + lastLines(so, 6));
            if (se != null && !se.trim().isEmpty()) log("[激活] stderr tail: " + lastLines(se, 4));
            // 不 destroy：su 客户端可能不 EOF，留着不影响设备；直接进入探针
        } catch (Throwable t) {
            log("[激活] 启动激活脚本异常: " + t);
        }
    }

    private static void copyStream(java.io.InputStream is, StringBuilder sb) {
        try {
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) > 0) sb.append(new String(buf, 0, n, StandardCharsets.UTF_8));
        } catch (Throwable ignored) {}
    }
}
