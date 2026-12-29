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
    /** 窗口期（W1→W5）内 log() 不调 updateNotification（NotificationManager binder），只写本地 EventLog，避免 system_server 卡顿时阻塞 worker。 */
    private volatile boolean inWindow = false;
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
            maybeRestoreAntiBlackoutAsync();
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
            maybeRestoreAntiBlackoutAsync();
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
        // 窗口期只写本地文件（EventLog / SharedPreferences），不调 NotificationManager（binder）；窗口结束/finally 再 updateNotification
        if (!inWindow) updateNotification();
    }

    /** 本地 /proc PID 快照日志（纯 Java File，不依赖 sh/binder；窗口期内经 log() 只写 EventLog 文件）：tag 例 before / child-root / w5 / vsuccess / after / done / g4-*。 */
    private void logPidSnapshot(String tag) {
        try {
            log("[pid] " + tag + " " + Tune.pidSnapshot());
        } catch (Throwable t) {
            log("[pid] " + tag + " snapshot 失败: " + t);
        }
    }

    private void setState(String st) {
        prefs.setState(st);
        updateNotification();
    }

    private void kickWorker() {
        if (!prefs.retryActive()) { maybeRestoreAntiBlackoutAsync(); updateNotification(); return; }
        // g4 inFlight 且 Shizuku 未就绪也要启动 worker：driveLoop → recoverInFlight → recoverG4InFlight 先本地读 App 外部 files 的唯一激活日志
        // （命中 G4_ACT_START + 独立行 ACT_DONE → g4Done DONE，不依赖 Shizuku；未命中才设 WAIT_SHIZUKU 保持 inFlight 退出，不会死循环）。
        // onStartCommand / onResume(ACTION_START) / onBinderReceived 都走 kickWorker，因此 Shizuku 未运行时也能从本地日志直接恢复 DONE。
        if (ShizukuShell.ready() || (prefs.retryActive() && prefs.inFlight() && "g4".equals(prefs.strategy()))) {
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

    // ---------------------------------------------------------------- anti-blackout（防黑屏：系统设置临时调整）

    /**
     * Shizuku 可用且没有 worker 在跑时，异步恢复上次遗留的防黑屏原值（onBinderReceived → kickWorker、onStart、STOP 路径调用；不阻塞主线程）。
     * 若 worker 正在跑（retryActive=true 或窗口期）这里不调 shell；由 worker 在启动前/结束的 finally 里恢复。
     */
    private void maybeRestoreAntiBlackoutAsync() {
        try {
            if (!prefs.antiBlackoutSaved()) return;
            if (workerRunning.get()) return;
            if (!ShizukuShell.ready()) return;
            Thread th = new Thread(() -> {
                try { restoreAntiBlackout(); } catch (Throwable ignored) {}
                h.post(this::updateNotification);
            }, "lspriv-ab-restore");
            th.setDaemon(true);
            th.start();
        } catch (Throwable ignored) {}
    }

    /** 读一个 settings 值（Shizuku shell `settings get <ns> <key>`）；失败返回 null。 */
    private String settingsGet(String ns, String key) {
        try {
            ShizukuShell.Res r = ShizukuShell.sh("settings get " + ns + " " + key, 15);
            if (r.rc != 0) return null;
            String out = r.out == null ? "" : r.out.trim();
            return out.isEmpty() ? null : out;
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * 应用防黑屏（仅在启动 lspriv 前的安全期调用）：保存三项原值到 Prefs（若尚未保存；不覆盖上次未恢复的原值）
     * + 设置 screen_off_timeout=1800000 / stay_on_while_plugged_in=7 / lockscreen.disabled=1。
     */
    private boolean applyAntiBlackout() {
        try {
            if (!prefs.antiBlackoutSaved()) {
                String oTimeout = settingsGet("system", "screen_off_timeout");
                String oStay = settingsGet("global", "stay_on_while_plugged_in");
                String oLock = settingsGet("secure", "lockscreen.disabled");
                prefs.saveAntiBlackoutOrig(oTimeout, oStay, oLock);
            }
            ShizukuShell.Res r = ShizukuShell.sh(
                    "settings put system screen_off_timeout 1800000; settings put global stay_on_while_plugged_in 7; settings put secure lockscreen.disabled 1; echo AB_DONE=$?", 20);
            String out = r.out == null ? "" : r.out;
            if (!out.contains("AB_DONE=0")) {
                log("[防黑屏] 设置失败: " + (r.all() == null ? "" : r.all()));
                return false;
            }
            log("[防黑屏] 已设置 screen_off_timeout=1800000 / stay_on_while_plugged_in=7 / lockscreen.disabled=1（原值已保存）");
            return true;
        } catch (Throwable t) {
            log("[防黑屏] 设置异常: " + t);
            return false;
        }
    }

    private static void appendRestore(StringBuilder cmd, String ns, String key, String val) {
        if (cmd.length() > 0) cmd.append("; ");
        if (val != null && !val.isEmpty() && !"null".equals(val) && val.matches("[0-9A-Za-z_.-]+")) {
            cmd.append("settings put ").append(ns).append(" ").append(key).append(" ").append(val);
        } else {
            cmd.append("settings delete ").append(ns).append(" ").append(key);
        }
    }

    /**
     * 恢复防黑屏原值（仅当 antiBlackoutSaved=true 且 Shizuku 可用；成功后清 saved 并日志 `[防黑屏] 已恢复原设置`）。
     * 仅可在安全期调用：启动 lspriv 之前、attempt 结束后（worker finally）、或 worker 未运行时的 onStart/binder 回调。
     */
    private boolean restoreAntiBlackout() {
        if (!prefs.antiBlackoutSaved()) return true;
        if (!ShizukuShell.ready()) return false;
        try {
            String t = prefs.antiBlackoutOrigTimeout();
            String st = prefs.antiBlackoutOrigStay();
            String l = prefs.antiBlackoutOrigLock();
            StringBuilder cmd = new StringBuilder();
            appendRestore(cmd, "system", "screen_off_timeout", t);
            appendRestore(cmd, "global", "stay_on_while_plugged_in", st);
            appendRestore(cmd, "secure", "lockscreen.disabled", l);
            cmd.append("; echo AB_RESTORE=$?");
            ShizukuShell.Res r = ShizukuShell.sh(cmd.toString(), 20);
            String out = r.out == null ? "" : r.out;
            if (!out.contains("AB_RESTORE=0")) {
                log("[防黑屏] 恢复失败（保留原值待下次重试）: " + (r.all() == null ? "" : r.all()));
                return false;
            }
            prefs.clearAntiBlackoutSaved();
            log("[防黑屏] 已恢复原设置");
            return true;
        } catch (Throwable t) {
            log("[防黑屏] 恢复异常: " + t);
            return false;
        }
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

    private static Verdict analyzeFile(File f, boolean permissive) {
        Verdict v = new Verdict();
        String txt = readAll(f);
        if (txt.isEmpty()) return v;
        v.w5 = txt.contains("W5 complete") || txt.contains("KernelSU module loaded and SELinux restored");
        v.write1Failed = txt.contains("Write 1 failed");
        v.childRoot = txt.contains("child is root!");
        v.w4 = txt.contains("[W4]");
        // permissive（不黑屏）策略：runlog 可能没有最后 rc=0（成功链日志到 [auto-activate] skipped 为止）；
        // 只要含 `W5 complete: KernelSU loaded`（或 `[W5] KernelSU module loaded and SELinux restored`）且 `W4: result=1` 即算 W5 成功；其它策略保持原判据。
        boolean permW5 = (txt.contains("W5 complete: KernelSU loaded") || txt.contains("KernelSU module loaded and SELinux restored")) && txt.contains("W4: result=1");
        String[] ls = txt.split("\\r?\\n");
        String last = "";
        for (int i = ls.length - 1; i >= 0; i--) {
            if (!ls[i].trim().isEmpty()) { last = ls[i].trim(); break; }
        }
        if (last.startsWith("rc=")) {
            try { v.rc = Integer.parseInt(last.substring(3).trim()); } catch (Throwable ignored) {}
        }
        // 成功判据：只要看到 W5 complete 就算成功（rc 行可能因包装 sh 被 LMK 杀掉而永远不落盘；rc 非 0 仍算失败）
        // permissive：permW5（W5 标记 + W4: result=1）即成功，不要求 rc=0；其它策略保持原判据。
        v.success = (permissive && permW5) || (v.w5 && (v.rc == null || v.rc == 0));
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
        prefs.setConfirmSource("probe");
        log("[✓] attempt " + N + " 完成：KernelSU + LSPosed 已激活（pick=" + Tune.pickFor(N) + "，探针确认），未重启设备");
        logPidSnapshot("done");
    }

    /** 本地 boot_id 与开始时相同（同一 boot；两者都非空）。 */
    private static boolean sameLocalBoot(String bootBefore) {
        String bid = readBootIdLocal();
        return !bid.isEmpty() && bootBefore != null && !bootBefore.isEmpty() && bid.equals(bootBefore);
    }

    /**
     * 本地成功判据（不依赖 Shizuku）：runlog 满足 W5 成功判据 + /data/local/tmp/lspriv/.auto_activate.log 有独立行 ACT_DONE
     * + 同一 boot_id → 置 DONE（确认来源=local）并返回 true。软重启后 Shizuku 掉了也能直接 DONE。
     */
    private boolean localConfirmed(int N, String bootBefore) {
        try {
            final boolean perm = "permissive".equals(prefs.strategy());
            File ext = getExternalFilesDir(null);
            File runlog = ext == null ? null : new File(ext, "run_" + N + ".log");
            Verdict v = analyzeFile(runlog, perm);
            if (!v.success) return false;
            if (!Tune.localActivateDone()) return false;
            if (!sameLocalBoot(bootBefore)) return false;
            localSuccess(N);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /** 本地 ACT_DONE 确认成功（不依赖 Shizuku）：置 DONE；Shizuku 未运行/未探测时日志注明。 */
    private void localSuccess(int N) {
        boolean shizukuReady = ShizukuShell.ready();
        prefs.setInFlight(false);
        prefs.setRetryActive(false);
        setState(Tune.ST_DONE);
        prefs.setConfirmSource("local");
        log("[✓] attempt " + N + " 完成：KernelSU + LSPosed 已激活（本地 ACT_DONE 确认" + (shizukuReady ? "" : "，Shizuku 未运行/未探测") + "），未重启设备");
        logPidSnapshot("done");
    }

    /** mode=none 的 exploit 成功：KernelSU 已加载，按设置不执行任何激活（不 probe / 不等 ACT_DONE / 不停启 zygote）。 */
    private void noActivateSuccess(int N) {
        prefs.setInFlight(false);
        prefs.setRetryActive(false);
        setState(Tune.ST_NO_ACTIVATE);
        prefs.setConfirmSource("none");
        log("[✓] exploit 完成：KernelSU 已加载，按设置未执行激活操作（未停/启 zygote，LSPosed 未加载）");
        logPidSnapshot("done");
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
                // 窗口期判重启以本地 boot_id 为主：只有 local boot_id 读不到时才读 BOOT_COUNT（Settings.Global binder；避免 system_server 卡顿阻塞 worker）
                String localBidPre = readBootIdLocal();
                int bc = localBidPre.isEmpty() ? readBootCountLocal() : -1;

                // 当前 boot 已经加载 kernelsu：成功 boot，不跑 exploit、不重启，只做激活/验证
                if (ksu > 0) {
                    prefs.beginAttempt(N, pick, bootNow, System.currentTimeMillis(), bc);
                    if ("none".equals(prefs.activationMode())) {
                        log("[已 root] boot=" + Tune.shortBoot(bootNow) + " 已加载 kernelsu；mode=none → 不执行激活操作");
                        noActivateSuccess(N);
                        return;
                    }
                    log("[已 root] boot=" + Tune.shortBoot(bootNow) + " 已加载 kernelsu；跳过 exploit，直接激活/验证");
                    int r = activateAndProbe(N, bootNow);
                    if (r == R_CONTINUE) continue;
                    return;
                }

                prefs.beginAttempt(N, pick, bootNow, System.currentTimeMillis(), bc);
            log("=== attempt " + N + "/" + max + " · pick=" + pick + " · boot=" + Tune.shortBoot(bootNow)
                    + " · local_boot=" + Tune.shortBoot(readBootIdLocal()) + " ===");

                // ---- 策略：g4（旧 g4 快速）走独立路径：不复用 lspriv 的部署/watcher/runCommand/auto-activate ----
                if ("g4".equals(prefs.strategy())) {
                    int gr = runG4Attempt(N, bootNow, bc);
                    if (gr == R_CONTINUE) continue;
                    return;
                }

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

                // ---- permissive（不黑屏）：额外部署 wrapper/libselfattr/policy_perm；每次 attempt 生成唯一 marker ID ----
                // 唯一 id（只含 A-Za-z0-9._-）：新库/wrapper 读 LSPRIVILEGE_PERM_ID，用 .policy_loaded_<id>/.policy_load_<id>.log，避免旧 root 遗留 marker 被读到。
                String permId = "";
                if ("permissive".equals(prefs.strategy())) {
                    permId = newPermId(N, bootNow);
                    log("[perm] id=" + permId);
                    if (!Deployer.deployPermExtras(this)) {
                        log("[!] permissive 额外部署失败，停止自动重试（retryActive=false）；检查后重新点开始");
                        prefs.setInFlight(false);
                        prefs.setRetryActive(false);
                        setState(Tune.ST_ERROR);
                        return;
                    }
                    // 旧 marker 清理仅尽力而为（日志记录 rc，不因 rm 失败阻止启动）：旧 .policy_loaded 不再被新库使用（新库按 LSPRIVILEGE_PERM_ID 用唯一路径）
                    ShizukuShell.Res dm = ShizukuShell.sh("rm -f '" + Tune.POLICY_LOADED_MARKER + "' '" + Tune.POLICY_LOAD_LOG + "' '" + Tune.SELFATTR_LOG + "' '" + Tune.SELFATTR_LOADED + "'", 20);
                    log("[perm] 已清理旧 marker（.policy_loaded/.policy_load.log/.selfattr.log/.selfattr.loaded）rc=" + dm.rc + "（仅尽力清理旧标记；新库用 .policy_loaded_" + permId + "/.policy_load_" + permId + ".log，不影响本次 attempt）");
                }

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
                // ---- 防黑屏：启动 lspriv 前（安全期，与激活方式无关，none 模式同样生效；窗口期绝不调 shell）----
                // 上次遗留未恢复的原值先恢复一次（此时 Shizuku 可用）；然后按当前开关保存原值并设置。
                if (prefs.antiBlackoutSaved()) restoreAntiBlackout();
                if (prefs.antiBlackout()) applyAntiBlackout();

                // ---- 激活方式：zygote（标准，默认）/ soft（软重启）/ none（不执行任何激活操作，只跑 exploit）----
                String pm = prefs.activationMode();
                String actMode = "none".equals(pm) ? "none" : ("soft".equals(pm) ? "soft" : "zygote");
                if ("soft".equals(actMode)) {
                    // 软重启：启动 lspriv 前（此刻在安全期，窗口期不调 shell）把 wrapper 写到 activate_soft.sh 并 chmod 755，
                    // 随后 runCommand 的 LSPRIVILEGE_KS 指向该 wrapper（native 父进程自激活会 execl wrapper 并把标准脚本喂到 stdin）。
                    try {
                        ShizukuShell.sh("rm -f '" + Tune.SOFT_ACTIVATE_WRAPPER + "'", 20);
                        ShizukuShell.writePipe(Tune.SOFT_ACTIVATE_WRAPPER, Tune.SOFT_ACTIVATE_WRAPPER_SCRIPT.getBytes(StandardCharsets.UTF_8));
                    } catch (Throwable t) {
                        log("[activate] 写 activate_soft.sh 失败: " + t);
                        prefs.setInFlight(false);
                        prefs.setRetryActive(false);
                        setState(Tune.ST_ERROR);
                        return;
                    }
                    ShizukuShell.Res ach = ShizukuShell.sh("chmod 755 '" + Tune.SOFT_ACTIVATE_WRAPPER + "' && test -x '" + Tune.SOFT_ACTIVATE_WRAPPER + "'; echo SOFT_WRAPPER_RC=$?", 20);
                    if (ach.out == null || !ach.out.contains("SOFT_WRAPPER_RC=0")) {
                        log("[activate] chmod/校验 activate_soft.sh 失败: " + ach.all());
                        prefs.setInFlight(false);
                        prefs.setRetryActive(false);
                        setState(Tune.ST_ERROR);
                        return;
                    }
                    log("[activate] mode=soft（ksud soft-reboot wrapper）");
                } else if ("none".equals(actMode)) {
                    log("[activate] mode=none（不执行任何激活操作：不启动 watcher、不传 LSPRIVILEGE_KS、不调 zygote）");
                } else {
                    log("[activate] mode=zygote（stop/start zygote）");
                }

                if (!"none".equals(actMode)) {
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
                } // end if (!none)：none 模式不写脚本、不启动 watcher（避免 watcher 跑激活脚本）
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
                String strategy = prefs.strategy();
                final boolean perm = "permissive".equals(strategy);
                log("[strategy] " + ("memstart".equals(strategy) ? "memstart（旧候选 pick=5 兼容模式，跳过 KASLR）" : ("g4".equals(strategy) ? "g4（旧 g4 快速，短窗口）" : ("permissive".equals(strategy) ? "实验：permissive 策略（仍会黑屏；LD_PRELOAD=libselfattr.so + policy_perm，主 binary lspriv_bin_346a3191，LSPRIVILEGE_STRATEGY=auto）" : "auto（KASLR image 优先，旧候选兜底）"))));
                if (perm) log("[perm] permissive 策略启动：id=" + permId + " · LD_PRELOAD=" + Tune.DEVICE_DIR + "/libselfattr.so · LSPRIVILEGE_PERM_ID=" + permId + " · 主 binary " + Tune.REMOTE_LSPRIVILEGE + " · wrapper bpfread_abs→bpfread_abs.bin");
                String cmd = Tune.runCommand(runlog.getAbsolutePath(), mainCpu, consumerCpu, strategy, actMode, permId);
                setState(Tune.ST_RUNNING);
                long t0 = SystemClock.uptimeMillis();
                logPidSnapshot("before"); // 启动 lspriv 前：本地 /proc PID 快照（不依赖 sh/binder）
                ShizukuRemoteProcess proc;
                try {
                    proc = Shizuku.newProcess(new String[]{"sh", "-c", cmd}, null, null);
                } catch (Throwable t) {
                    log("[!] 启动 lsprivilege 失败: " + t);
                    int r = handleFailure(N, bootNow, "启动 lsprivilege 失败: " + t);
                    if (r == R_CONTINUE) continue;
                    return;
                }
                inWindow = true; // 进入 exploit 窗口（W1→W5）：循环内只读本地 boot_id/runlog，里程碑日志只写本地文件，不调 binder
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
                    v = analyzeFile(runlog, perm);
                    long el = SystemClock.uptimeMillis() - t0;
                    if (v.childRoot && !loggedChild) { loggedChild = true; log("[窗口] 里程碑 child is root! (" + (el / 1000) + "s)"); logPidSnapshot("child-root"); }
                    if (v.w4 && !loggedW4) { loggedW4 = true; log("[窗口] 里程碑 [W4] 出现 (" + (el / 1000) + "s)"); }
                    if (v.w5 && !loggedW5) { loggedW5 = true; log("[窗口] 里程碑 W5 complete (" + (el / 1000) + "s)"); logPidSnapshot("w5"); }
                    if (v.write1Failed && !loggedWrite1) { loggedWrite1 = true; log("[窗口] 出现 Write 1 failed (" + (el / 1000) + "s)"); }
                    if (v.w5 && v.rc == null) {
                        // W5 已出现但 rc 行还没落盘：给 2s 尽量让它落盘（只读本地文件），然后按 W5 直接判成功
                        log("[窗口] 已看到 W5 complete，未见 rc 行；等 2s 让 rc 落盘后按 W5 判成功 (" + (el / 1000) + "s)");
                        sleepQuiet(2000);
                        v = analyzeFile(runlog, perm);
                        el = SystemClock.uptimeMillis() - t0;
                    }
                    if (v.success) {
                        log("[成功] RUNLOG 判据满足（W5" + (v.rc != null ? " + rc=0" : "，无 rc 行") + "），耗时 " + (el / 1000) + "s");
                        logPidSnapshot("vsuccess");
                        break;
                    }
                    if (v.rc != null) {
                        log("[失败] lsprivilege 返回 rc=" + v.rc + "，耗时 " + (el / 1000) + "s");
                        break;
                    }
                    String localBid = readBootIdLocal();
                    boolean bidChanged = !localBid.isEmpty() && !localBid.equals(bootNow);
                    // 窗口轮询内只读本地文件（/proc/.../boot_id + runlog）：local boot_id 可读时绝不调用 readBootCountLocal()（Settings.Global binder 在 system_server 卡顿时会阻塞 worker）；
                    // 只有 local boot_id 读不到时才用 BOOT_COUNT fallback（软重启也会涨 BC）
                    int bcNow = localBid.isEmpty() ? readBootCountLocal() : -1;
                    boolean bcChanged = localBid.isEmpty() && bc >= 0 && bcNow >= 0 && bcNow != bc;
                    if (bidChanged || bcChanged) {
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
                inWindow = false; // 窗口结束：恢复 updateNotification（binder）
                logPidSnapshot("after"); // 窗口结束：本地 /proc PID 快照

                if (localReboot) {
                    if (!advanceAttempt(N)) return;
                    continue; // 新 boot，外层继续下一 attempt（Shizuku 不可用会转 WAIT_SHIZUKU）
                }
                if (v.success) {
                    // mode=none：只跑 exploit，不激活（不调 activateAndProbe/probe、不等 ACT_DONE）→ ST_NO_ACTIVATE
                    if ("none".equals(prefs.activationMode())) { noActivateSuccess(N); return; }
                    // 本地判据（runlog W5 + .auto_activate.log ACT_DONE + 同一 boot）→ 不依赖 Shizuku 直接 DONE
                    if (localConfirmed(N, bootNow)) return;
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
            inWindow = false;
            // 任何结束路径（DONE / NO_ACTIVATE / ERROR / STOPPED / 放弃）：Shizuku 可用时恢复防黑屏原值；不可用则保留 saved 待下次连接/onStart 恢复
            try {
                if (!prefs.retryActive() && prefs.antiBlackoutSaved()) restoreAntiBlackout();
            } catch (Throwable ignored) {}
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
        // g4 策略：不复用 lspriv runlog 恢复，按 probe156.out 判 all done
        if ("g4".equals(prefs.strategy())) return recoverG4InFlight(N, bootBefore);
        final boolean perm = "permissive".equals(prefs.strategy());
        File ext = getExternalFilesDir(null);
        File runlog = ext == null ? null : new File(ext, "run_" + N + ".log");
        int bcSaved = prefs.bootCount();
        String localBid = readBootIdLocal();
        // local boot_id 可读时不调 readBootCountLocal()（Settings.Global binder）；仅读不到时才用 BOOT_COUNT fallback
        int bcNow = localBid.isEmpty() ? readBootCountLocal() : -1;
        boolean bcChanged = localBid.isEmpty() && bcSaved >= 0 && bcNow >= 0 && bcNow != bcSaved;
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

        Verdict v = analyzeFile(runlog, perm);
        long started = prefs.windowStartedWall();
        long elapsed = started > 0 ? System.currentTimeMillis() - started : 0;

        // RUNLOG 里还没有 rc、也没有 W5：可能窗口仍在进行 → 只读本地 RUNLOG 等，绝不调 shell
        if (v.rc == null && !v.w5 && started > 0 && elapsed < Tune.WINDOW_TIMEOUT_MS) {
            setState(Tune.ST_RUNNING);
            log("[恢复] 窗口可能仍在进行：只读本地 RUNLOG 继续等待（已 " + (elapsed / 1000) + "s / 上限 " + (Tune.WINDOW_TIMEOUT_MS / 1000) + "s）");
            while (true) {
                if (!prefs.retryActive()) { setState(Tune.ST_STOPPED); return R_STOP; }
                v = analyzeFile(runlog, perm);
                elapsed = System.currentTimeMillis() - started;
                if (v.success || v.rc != null) break;
                if (elapsed >= Tune.WINDOW_TIMEOUT_MS) { v.timeout = true; break; }
                String bid2 = readBootIdLocal();
                boolean bid2Changed = !bid2.isEmpty() && !bootBefore.isEmpty() && !bid2.equals(bootBefore);
                // 等待循环内只读本地 boot_id：读得到时不调 Settings binder；读不到才 fallback BOOT_COUNT
                int bc2 = bid2.isEmpty() ? readBootCountLocal() : -1;
                boolean bc2Changed = bid2.isEmpty() && bcSaved >= 0 && bc2 >= 0 && bc2 != bcSaved;
                if (bid2Changed || bc2Changed) {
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
            v = analyzeFile(runlog, perm);
        }

        if (v.success) {
            // mode=none：只跑 exploit 不激活 → runlog W5 成功 + 同 boot → 直接 ST_NO_ACTIVATE（不要求 Shizuku/ACT_DONE）
            if ("none".equals(prefs.activationMode()) && sameLocalBoot(bootBefore)) {
                log("[恢复] RUNLOG 已满足成功判据且 mode=none（同一 boot）→ 按设置不执行激活");
                noActivateSuccess(N);
                return R_STOP;
            }
            // 本地成功判据（不依赖 Shizuku）：runlog W5 + .auto_activate.log 独立行 ACT_DONE + 同一 boot_id → 直接 DONE，不等 Shizuku
            if (Tune.localActivateDone() && sameLocalBoot(bootBefore)) {
                log("[✓] 本地日志确认 ACT_DONE（同一 boot，不依赖 Shizuku）");
                localSuccess(N);
                return R_STOP;
            }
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

    /**
     * permissive 每次 attempt 唯一 marker ID（只含 A-Za-z0-9._-）：a<attempt>_<boot前6位>_<epoch秒>_<随机4hex>。
     * 不复用旧 id：旧 root 遗留的 .policy_loaded=1 在重启后 label unlabeled 清不掉，新库在 constructor 读到会让父进程提前重置 SID；唯一 id 让每次 attempt 用全新 marker。
     */
    private static String newPermId(int N, String bootNow) {
        StringBuilder sb = new StringBuilder();
        String b = Tune.shortBoot(bootNow == null ? "" : bootNow);
        for (int i = 0; i < b.length(); i++) {
            char c = b.charAt(i);
            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) sb.append(c);
        }
        String bs = sb.length() > 6 ? sb.substring(0, 6) : sb.toString();
        if (bs.isEmpty()) bs = "noboot";
        long epoch = System.currentTimeMillis() / 1000L;
        String rnd = java.util.UUID.randomUUID().toString().replace("-", "").substring(0, 4);
        return ("a" + N + "_" + bs + "_" + epoch + "_" + rnd).replaceAll("[^A-Za-z0-9._-]", "_");
    }

    // ---------------------------------------------------------------- g4（旧 g4 快速：独立路径，不复用 lspriv）

    /**
     * g4 策略单次 attempt（独立于 lspriv 路径；不启动 lspriv watcher）：
     * 安全期：防黑屏 apply → 部署 7 个 g4 资产到 /data/local/tmp/cb1 → 启动 launch_probe156.sh
     * → 轮询 probe156.out（每 2.5s 经 Shizuku cat；App 每轮读本地 boot_id；最长约 150s）。
     * boot_id 变（整机重启/崩溃）→ [g4] 失败：boot_id 变化（advanceAttempt + R_CONTINUE，不在同 boot 重试）；
     * probe156.out 含 all done 且含 ka=0、ir=0、mg=0（三项全通过）且 boot_id 未变 → 按当前激活方式收尾（none→NO_ACTIVATE；zygote/soft→激活脚本 + 探针/本地 ACT_DONE 确认）；
     * 只看到 all done 但缺/不等于 ka=0/ir=0/mg=0 → [g4] all done 但 ka/ir/mg 校验未通过（不可误报成功）→ g4HandleFailure；
     * 超时/启动失败 → 保守失败（g4HandleFailure：同 boot → advanceAttempt + reboot；boot 已变 → 直接下一 attempt）。
     */
    private int runG4Attempt(int N, String bootNow, int bc) {
        String target = Tune.deviceTarget();
        if (target.isEmpty()) {
            log("[g4] 未识别机型（Build.MODEL=" + (android.os.Build.MODEL == null ? "?" : android.os.Build.MODEL) + "）：未内置整链 payload，可用自选 boot.img 自动适配（仅静态）；g4 不执行");
            prefs.setInFlight(false);
            prefs.setRetryActive(false);
            setState(Tune.ST_ERROR);
            return R_STOP;
        }
        final String probeName = Tune.g4ProbeOut(target);
        final String launchScript = Tune.g4LaunchScript(target);
        log("[g4] 开始：旧 g4 快速方案（profile=" + target + "，短窗口，运行 payload=" + Tune.runtimePayloadNote(target) + "；自选 boot.img 的 target-autogen 仅静态、不参与运行）");
        // 安全期：防黑屏（与策略/激活方式无关）
        if (prefs.antiBlackoutSaved()) restoreAntiBlackout();
        if (prefs.antiBlackout()) applyAntiBlackout();
        setState(Tune.ST_DEPLOY);
        if (!Deployer.deployG4(this)) {
            log("[!] g4 部署失败，停止自动重试（retryActive=false）；检查后重新点开始");
            prefs.setInFlight(false);
            prefs.setRetryActive(false);
            setState(Tune.ST_ERROR);
            return R_STOP;
        }
        if (!prefs.retryActive()) { log("[stop] g4 部署完成，用户已停止，不启动 exploit"); setState(Tune.ST_STOPPED); return R_STOP; }
        if (!ShizukuShell.ready()) {
            setState(ShizukuShell.ping() ? Tune.ST_WAIT_PERM : Tune.ST_WAIT_SHIZUKU);
            return R_STOP;
        }
        setState(Tune.ST_RUNNING);
        logPidSnapshot("g4-before"); // g4 启动前：本地 /proc PID 快照
        try {
            ShizukuShell.Res lr = ShizukuShell.sh("cd /data/local/tmp/cb1 && sh " + launchScript + " > /data/local/tmp/cb1/launch.log 2>&1", 30);
            log("[g4] launched profile=" + target + "（script=" + launchScript + "）" + (lr.rc == 0 ? "" : "（launch rc=" + lr.rc + " " + lr.all() + "）"));
        } catch (Throwable t) {
            log("[g4] 启动异常: " + t);
            return g4HandleFailure(N, bootNow, "g4 启动异常: " + t);
        }
        // 轮询 probe156.out：每轮本地读 boot_id（不调 shell）；Shizuku cat probe156.out；最长约 150s
        long t0 = SystemClock.uptimeMillis();
        long deadline = t0 + 150_000L;
        boolean g4ok = false;
        int round = 0;
        while (true) {
            if (!prefs.retryActive()) { log("[stop] 用户停止；g4 等待退出（不杀 g4 进程）"); setState(Tune.ST_STOPPED); return R_STOP; }
            round++;
            String lb = readBootIdLocal();
            boolean lbChanged = !lb.isEmpty() && !bootNow.isEmpty() && !lb.equals(bootNow);
            // g4 轮询：local boot_id 可读时不调 readBootCountLocal()（Settings.Global binder）；仅读不到才 fallback BOOT_COUNT
            int bcNow = lb.isEmpty() ? readBootCountLocal() : -1;
            boolean bcChanged = lb.isEmpty() && bc >= 0 && bcNow >= 0 && bcNow != bc;
            if (lbChanged || bcChanged) {
                log("[g4] 失败：boot_id 变化（local " + Tune.shortBoot(lb) + " vs 开始时 " + Tune.shortBoot(bootNow) + "）");
                if (!advanceAttempt(N)) return R_STOP;
                return R_CONTINUE; // 新 boot，下一 attempt（不在同 boot 重试）
            }
            try {
                ShizukuShell.Res pr = ShizukuShell.sh("cat /data/local/tmp/cb1/" + probeName + " 2>/dev/null", 20);
                String out = pr.out == null ? "" : pr.out;
                if (out.contains("all done")) {
                    // g4 成功判据：all done 且 ka=0、ir=0、mg=0 全通过（keyadd / insmod / grep kernelsu 均成功）；缺任一项不得误报成功
                    boolean ka = out.contains("ka=0"), ir = out.contains("ir=0"), mg = out.contains("mg=0");
                    if (ka && ir && mg) {
                        g4ok = true;
                        log("[g4] " + probeName + " 校验通过：all done + ka=0 + ir=0 + mg=0");
                        break;
                    }
                    log("[g4] all done 但 ka/ir/mg 校验未通过（不可误报成功）：ka=0:" + ka + " ir=0:" + ir + " mg=0:" + mg + "；tail: " + lastLines(out, 3));
                    return g4HandleFailure(N, bootNow, "all done 但 ka/ir/mg 校验未通过（ka=0:" + ka + " ir=0:" + ir + " mg=0:" + mg + "）");
                }
                if (round == 1 || round % 8 == 0) {
                    log("[g4] 等待 " + probeName + " 的 all done（第 " + round + " 轮，" + ((SystemClock.uptimeMillis() - t0) / 1000) + "s，tail: " + lastLines(out, 2) + "）");
                }
            } catch (Throwable t) {
                if (round == 1) log("[g4] 读 " + probeName + " 异常（继续等）: " + t);
            }
            if (SystemClock.uptimeMillis() - t0 >= 150_000L) break;
            sleepQuiet(2500);
        }
        if (!g4ok) {
            return g4HandleFailure(N, bootNow, "超时（150s 内 " + probeName + " 未出现 all done）");
        }
        // 成功前再确认本地 boot_id 未变
        String lb2 = readBootIdLocal();
        if (!lb2.isEmpty() && !bootNow.isEmpty() && !lb2.equals(bootNow)) {
            log("[g4] 失败：boot_id 变化（local " + Tune.shortBoot(lb2) + " vs 开始时 " + Tune.shortBoot(bootNow) + "）");
            if (!advanceAttempt(N)) return R_STOP;
            return R_CONTINUE;
        }
        log("[g4] 成功：" + probeName + " 校验通过（all done + ka=0 + ir=0 + mg=0，boot 未变）");
        logPidSnapshot("g4-after");
        return g4AfterExploitSuccess(N, bootNow);
    }

    /**
     * g4 in-flight 恢复（App 被杀 / BOOT_COMPLETED 重拉服务 / Shizuku 重连后）：不复用 lspriv runlog。
     * 顺序（高优，避免在读到激活日志前误判超时而自己 reboot）：
     *  ① 任何超时判失败之前：App Java 本地读本次唯一激活日志（zygote: g4_activate_<N>_<boot6>.log 需 G4_ACT_START + 独立行 ACT_DONE；
     *     soft: g4_soft_activate_<N>_<boot6>.log 需独立行 ACT_DONE）+ sameLocalBoot → g4Done(N,"g4_actlog") 直接 DONE（不依赖 Shizuku，Shizuku 未 ready 也先做）；
     *  ② 本地日志未完成但 Shizuku ready 且 probe156.out 通过 all done + ka=0 + ir=0 + mg=0 + sameLocalBoot → g4ResumeAfterExploit（激活已开始则只等确认、不重复执行）；
     *  ③ 以上都不成立才看超时（started>0 && now-started>=150s → g4HandleFailure 超时）；Shizuku 未 ready 且无本地 ACT_DONE → 保持 WAIT_SHIZUKU/inFlight，不判超时。
     */
    private int recoverG4InFlight(int N, String bootBefore) {
        String target = Tune.deviceTarget();
        if (target.isEmpty()) {
            log("[g4][恢复] 未识别机型：未内置整链 payload，可用自选 boot.img 自动适配（仅静态）；g4 不执行恢复");
            prefs.setInFlight(false);
            prefs.setRetryActive(false);
            setState(Tune.ST_ERROR);
            return R_STOP;
        }
        final String probeName = Tune.g4ProbeOut(target);
        String lb = readBootIdLocal();
        log("[g4][恢复] 发现未决 g4 attempt " + N + "（boot=" + Tune.shortBoot(bootBefore) + "，local boot_id=" + (lb.isEmpty() ? "?" : lb) + "）");
        if (!lb.isEmpty() && !bootBefore.isEmpty() && !lb.equals(bootBefore)) {
            log("[g4][恢复] boot_id 已变（设备已重启）→ 本 attempt 作废，直接下一 attempt");
            if (!advanceAttempt(N)) return R_STOP;
            return R_CONTINUE;
        }
        String mode = prefs.activationMode();
        // ① 先读本次唯一激活日志（纯 Java 本地读，不依赖 Shizuku；在任何超时/等待之前）：命中直接 DONE
        if (g4LocalActLogDone(N, bootBefore, mode)) return R_STOP;
        // ② 本地日志未完成：Shizuku ready 且 probe156.out 通过 all done + ka=0 + ir=0 + mg=0 → g4ResumeAfterExploit
        if (ShizukuShell.ready()) {
            String out = "";
            try {
                ShizukuShell.Res pr = ShizukuShell.sh("cat /data/local/tmp/cb1/" + probeName + " 2>/dev/null", 20);
                out = pr == null || pr.out == null ? "" : pr.out;
            } catch (Throwable ignored) {}
            if (out.contains("all done")) {
                boolean ka = out.contains("ka=0"), ir = out.contains("ir=0"), mg = out.contains("mg=0");
                if (ka && ir && mg) {
                    if (sameLocalBoot(bootBefore)) {
                        log("[g4] 恢复：" + probeName + " 校验通过（all done + ka=0 + ir=0 + mg=0，boot 未变）");
                        return g4ResumeAfterExploit(N, bootBefore);
                    }
                } else {
                    log("[g4] all done 但 ka/ir/mg 校验未通过（不可误报成功）：ka=0:" + ka + " ir=0:" + ir + " mg=0:" + mg + "；tail: " + lastLines(out, 3));
                    return g4HandleFailure(N, bootBefore, "all done 但 ka/ir/mg 校验未通过（ka=0:" + ka + " ir=0:" + ir + " mg=0:" + mg + "）");
                }
            }
        }
        // ③ 以上都不成立才处理超时/等待：Shizuku 未 ready 且无本地 ACT_DONE → 保持 WAIT（inFlight 保留），不判超时
        if (!ShizukuShell.ready()) {
            setState(ShizukuShell.ping() ? Tune.ST_WAIT_PERM : Tune.ST_WAIT_SHIZUKU);
            return R_STOP;
        }
        long started = prefs.windowStartedWall();
        if (started > 0 && System.currentTimeMillis() - started >= 150_000L) {
            return g4HandleFailure(N, bootBefore, "恢复判定：g4 已超时（150s）");
        }
        long deadline = SystemClock.uptimeMillis() + 150_000L;
        while (SystemClock.uptimeMillis() < deadline) {
            if (!prefs.retryActive()) { setState(Tune.ST_STOPPED); return R_STOP; }
            String lb2 = readBootIdLocal();
            if (!lb2.isEmpty() && !bootBefore.isEmpty() && !lb2.equals(bootBefore)) {
                log("[g4] 失败：boot_id 变化（恢复等待中）");
                if (!advanceAttempt(N)) return R_STOP;
                return R_CONTINUE;
            }
            // 每轮先看本地激活日志（不依赖 Shizuku）
            if (g4LocalActLogDone(N, bootBefore, mode)) return R_STOP;
            try {
                ShizukuShell.Res pr = ShizukuShell.sh("cat /data/local/tmp/cb1/" + probeName + " 2>/dev/null", 20);
                String out = pr.out == null ? "" : pr.out;
                if (out.contains("all done")) {
                    boolean ka = out.contains("ka=0"), ir = out.contains("ir=0"), mg = out.contains("mg=0");
                    if (!(ka && ir && mg)) {
                        log("[g4] all done 但 ka/ir/mg 校验未通过（不可误报成功）：ka=0:" + ka + " ir=0:" + ir + " mg=0:" + mg + "；tail: " + lastLines(out, 3));
                        return g4HandleFailure(N, bootBefore, "all done 但 ka/ir/mg 校验未通过（ka=0:" + ka + " ir=0:" + ir + " mg=0:" + mg + "）");
                    }
                    if (sameLocalBoot(bootBefore)) {
                        log("[g4] 恢复：" + probeName + " 校验通过（all done + ka=0 + ir=0 + mg=0，boot 未变）");
                        return g4ResumeAfterExploit(N, bootBefore);
                    }
                }
            } catch (Throwable ignored) {}
            sleepQuiet(2500);
        }
        return g4HandleFailure(N, bootBefore, "恢复等待超时（150s 内 " + probeName + " 未出现 all done）");
    }

    /**
     * g4 本次唯一激活日志是否已完成（App Java 本地读，不依赖 Shizuku）：
     *  zygote → g4_activate_<N>_<boot6>.log 同时含 G4_ACT_START + 独立行 ACT_DONE；soft → g4_soft_activate_<N>_<boot6>.log 含独立行 ACT_DONE；
     *  且 sameLocalBoot(bootBefore) → g4Done(N,"g4_actlog",…) 并返回 true。
     */
    private boolean g4LocalActLogDone(int N, String bootBefore, String mode) {
        String actLogPath = g4ActLogPath(N, bootBefore, mode);
        String actLog = readG4ActLog(actLogPath);
        if (actLog.isEmpty()) return false;
        if (!hasStandaloneActDone(actLog)) return false;
        if (!"soft".equals(mode) && !actLog.contains("G4_ACT_START")) return false;
        if (!sameLocalBoot(bootBefore)) return false;
        String actLogName = actLogPath.substring(actLogPath.lastIndexOf('/') + 1);
        log("[g4][恢复] 激活日志确认（" + actLogName + ("soft".equals(mode) ? " 含独立行 ACT_DONE" : " 含 G4_ACT_START + 独立行 ACT_DONE") + "，同一 boot）→ DONE（不依赖 Shizuku）");
        g4Done(N, "g4_actlog", "激活日志确认（" + actLogName + ("soft".equals(mode) ? " ACT_DONE" : " G4_ACT_START + ACT_DONE") + "，恢复判定）");
        return true;
    }

    /**
     * g4 exploit 成功后按当前激活方式收尾：
     *  none  → g4NoActivateSuccess（ST_NO_ACTIVATE，不执行激活）；
     *  zygote → detached 执行独立脚本 g4_activate.sh：`$KS debug su` 管道里 `setsid /system/bin/sh g4_activate.sh > 唯一日志 2>&1 < /dev/null &`，
     *           该 shell 命令迅速返回；日志 /data/local/tmp/lspriv/g4_activate_<N>_<boot6>.log（含 G4_ACT_START + 末尾独立行 ACT_DONE）；
     *           脚本用 setsid 脱离会话，stop zygote 把 App/Shizuku 杀掉也不会中断后半段 start zygote；
     *  soft  → 同样 detached 执行 activate_soft.sh（唯一日志 g4_soft_activate_<N>_<boot6>.log）；
     * 然后进入 g4ConfirmActivation（读唯一激活日志 / 探针确认；不误报 DONE）。
     */
    private int g4AfterExploitSuccess(int N, String bootBefore) {
        String mode = prefs.activationMode();
        if ("none".equals(mode)) {
            log("[g4] activation=none → 不执行任何激活操作");
            g4NoActivateSuccess(N);
            return R_STOP;
        }
        if ("zygote".equals(mode)) {
            String actLog = g4ActLogPath(N, bootBefore, "zygote");
            log("[g4] activation=zygote（detached：$KS debug su → setsid /system/bin/sh " + Tune.G4_ACTIVATE_SH + " > " + actLog + " 2>&1 < /dev/null &）");
            try {
                // 先写 g4 专用激活脚本（Tune.ACTIVATE_SCRIPT 步骤 + 开头 G4_ACT_START + 末尾 echo ACT_DONE）并 chmod 755
                ShizukuShell.sh("rm -f '" + Tune.G4_ACTIVATE_SH + "'", 20);
                ShizukuShell.writePipe(Tune.G4_ACTIVATE_SH, Tune.G4_ACTIVATE_SCRIPT.getBytes(StandardCharsets.UTF_8));
                ShizukuShell.Res ach = ShizukuShell.sh("chmod 755 '" + Tune.G4_ACTIVATE_SH + "' && test -x '" + Tune.G4_ACTIVATE_SH + "'; echo G4_SH_RC=$?", 20);
                if (ach.out == null || !ach.out.contains("G4_SH_RC=0")) {
                    log("[g4] 写/校验 g4_activate.sh 失败: " + ach.all());
                    return g4ActivationFailed(N, bootBefore, "写/校验 g4_activate.sh 失败");
                }
                // detached 启动（$KS debug su 喂一条后台命令即返回；setsid 脱离会话，脚本自己跑完 stop/start zygote + ACT_DONE）
                String inner = "setsid /system/bin/sh " + Tune.G4_ACTIVATE_SH + " > " + actLog + " 2>&1 < /dev/null &";
                String cmd = "printf '%s\\n' '" + inner + "' | '" + Tune.KS_PATH + "' debug su";
                ShizukuShell.Res ar = ShizukuShell.sh(cmd, 30);
                String ao = ar == null || ar.out == null ? "" : ar.out;
                log("[g4] zygote activation 已 detached 启动（$KS debug su 返回 rc=" + (ar == null ? -1 : ar.rc) + (ao.trim().isEmpty() ? "" : " out=" + lastLines(ao, 2)) + "）；等待确认日志 " + actLog);
            } catch (Throwable t) {
                log("[g4] activation=zygote detached 启动异常: " + t);
                return g4ActivationFailed(N, bootBefore, "zygote detached 启动异常: " + t);
            }
        } else {
            // soft（ksud soft-reboot wrapper）：同样 detached 执行 activate_soft.sh（唯一日志 g4_soft_activate_<N>_<boot6>.log）
            String actLog = g4ActLogPath(N, bootBefore, "soft");
            log("[g4] activation=soft（detached：$KS debug su → setsid /system/bin/sh " + Tune.SOFT_ACTIVATE_WRAPPER + " > " + actLog + " 2>&1 < /dev/null &）");
            try {
                ShizukuShell.sh("rm -f '" + Tune.SOFT_ACTIVATE_WRAPPER + "'", 20);
                ShizukuShell.writePipe(Tune.SOFT_ACTIVATE_WRAPPER, Tune.SOFT_ACTIVATE_WRAPPER_SCRIPT.getBytes(StandardCharsets.UTF_8));
                ShizukuShell.Res ach = ShizukuShell.sh("chmod 755 '" + Tune.SOFT_ACTIVATE_WRAPPER + "' && test -x '" + Tune.SOFT_ACTIVATE_WRAPPER + "'; echo SOFT_WRAPPER_RC=$?", 20);
                if (ach.out == null || !ach.out.contains("SOFT_WRAPPER_RC=0")) {
                    log("[g4] 写/校验 activate_soft.sh 失败: " + ach.all());
                    return g4ActivationFailed(N, bootBefore, "写/校验 activate_soft.sh 失败");
                }
                String inner = "setsid /system/bin/sh " + Tune.SOFT_ACTIVATE_WRAPPER + " > " + actLog + " 2>&1 < /dev/null &";
                String cmd = "printf '%s\\n' '" + inner + "' | '" + Tune.KS_PATH + "' debug su";
                ShizukuShell.Res ar = ShizukuShell.sh(cmd, 30);
                String ao = ar == null || ar.out == null ? "" : ar.out;
                log("[g4] soft activation 已 detached 启动（$KS debug su 返回 rc=" + (ar == null ? -1 : ar.rc) + (ao.trim().isEmpty() ? "" : " out=" + lastLines(ao, 2)) + "）；等待确认日志 " + actLog);
            } catch (Throwable t) {
                log("[g4] activation=soft detached 启动异常: " + t);
                return g4ActivationFailed(N, bootBefore, "soft detached 启动异常: " + t);
            }
        }
        return g4ConfirmActivation(N, bootBefore, mode);
    }

    /** 独立行 ACT_DONE（trim 后整行相等）。 */
    private static boolean hasStandaloneActDone(String txt) {
        if (txt == null || txt.isEmpty()) return false;
        for (String line : txt.split("\\r?\\n")) {
            if ("ACT_DONE".equals(line.trim())) return true;
        }
        return false;
    }

    /** 读 g4 激活唯一日志（App Java 直接读 App 外部 files 目录下文件，不依赖 Shizuku；读不到返回 ""）。 */
    private static String readG4ActLog(String path) {
        return readAll(new File(path));
    }

    /**
     * g4 激活唯一日志路径：App 外部 files 目录（getExternalFilesDir(null) 的绝对路径，动态取；不硬编码包名/用户号）。
     * 原因：/data/local/tmp/lspriv 下的日志 App(untrusted_app) 被 SELinux 拒读；root 经 $KS debug su 可写 App 外部 files 目录且属主变 app uid，App 用 File 直接可读。
     */
    private String g4ActLogPath(int N, String bootBefore, String mode) {
        File ext = getExternalFilesDir(null);
        String dir;
        if (ext != null) {
            try { ext.mkdirs(); } catch (Throwable ignored) {}
            dir = ext.getAbsolutePath();
        } else {
            dir = Tune.DEVICE_DIR; // 极端兜底（正常走 App 外部 files 目录）
        }
        return "soft".equals(mode) ? Tune.g4SoftActivateLogPath(dir, N, bootBefore) : Tune.g4ActivateLogPath(dir, N, bootBefore);
    }

    /** 本次 g4 激活是否已开始（唯一激活日志已存在且内容匹配）：zygote 需含 G4_ACT_START；soft 日志非空即可。 */
    private boolean g4ActLogStarted(int N, String bootBefore, String mode) {
        String path = g4ActLogPath(N, bootBefore, mode);
        String txt = readG4ActLog(path);
        if (txt.isEmpty()) return false;
        if ("soft".equals(mode)) return true;
        return txt.contains("G4_ACT_START");
    }

    /**
     * g4 exploit 已成功后的恢复入口（App 被杀/服务重启后走 recoverG4InFlight）：
     * none → g4NoActivateSuccess；zygote/soft：若本次唯一激活日志已存在（激活已开始）→ 只等确认、不重复执行激活脚本；否则才执行一次（detached）。
     */
    private int g4ResumeAfterExploit(int N, String bootBefore) {
        String mode = prefs.activationMode();
        if ("none".equals(mode)) {
            log("[g4] activation=none → 不执行任何激活操作");
            g4NoActivateSuccess(N);
            return R_STOP;
        }
        if (g4ActLogStarted(N, bootBefore, mode)) {
            log("[g4][恢复] 本次激活已开始（唯一激活日志已存在）→ 只等确认，不重复执行激活脚本");
            return g4ConfirmActivation(N, bootBefore, mode);
        }
        return g4AfterExploitSuccess(N, bootBefore);
    }

    /**
     * g4 成功后的激活确认（zygote/soft，最多 ~90s）：
     *  ① 本次唯一激活日志（/data/local/tmp/lspriv/g4_activate_<N>_<boot6>.log 或 g4_soft_activate_<N>_<boot6>.log，App Java 直接读）：
     *     zygote 需同时含 `G4_ACT_START` 与独立行 `ACT_DONE`；soft 需独立行 `ACT_DONE`；且本地 boot_id 未变（同一 boot）。
     *     不再使用旧 .auto_activate.log 的 ACT_DONE（可能来自旧 boot/旧 attempt，不能当本次确认）。
     *  ② Shizuku 探针 lspd/zygiskd64（Shizuku 可用时）。
     * 命中 → DONE（confirmSource=g4_actlog / g4_probe）；超时/失败 → 不误报 DONE，保持可重试（g4ActivationFailed）。
     */
    private int g4ConfirmActivation(int N, String bootBefore, String mode) {
        long deadline = SystemClock.uptimeMillis() + 90_000L;
        int pi = 0;
        String actLogPath = g4ActLogPath(N, bootBefore, mode);
        String actLogName = actLogPath.substring(actLogPath.lastIndexOf('/') + 1);
        while (SystemClock.uptimeMillis() < deadline) {
            if (!prefs.retryActive()) { setState(Tune.ST_STOPPED); return R_STOP; }
            String lb = readBootIdLocal();
            if (!lb.isEmpty() && !bootBefore.isEmpty() && !lb.equals(bootBefore)) {
                log("[g4] 失败：激活确认期间 boot_id 变化（local " + Tune.shortBoot(lb) + " vs 开始时 " + Tune.shortBoot(bootBefore) + "）");
                if (!advanceAttempt(N)) return R_STOP;
                return R_CONTINUE;
            }
            // ① 本次唯一激活日志（不复用旧 .auto_activate.log）
            String actLog = readG4ActLog(actLogPath);
            if (sameLocalBoot(bootBefore)) {
                boolean doneLine = hasStandaloneActDone(actLog);
                if ("soft".equals(mode)) {
                    if (doneLine) {
                        log("[g4] 激活日志确认（" + actLogName + " 含独立行 ACT_DONE，同一 boot）→ DONE");
                        g4Done(N, "g4_actlog", "激活日志确认（" + actLogName + " ACT_DONE）");
                        return R_STOP;
                    }
                } else if (actLog.contains("G4_ACT_START") && doneLine) {
                    log("[g4] 激活日志确认（" + actLogName + " 含 G4_ACT_START + 独立行 ACT_DONE，同一 boot）→ DONE");
                    g4Done(N, "g4_actlog", "激活日志确认（" + actLogName + " G4_ACT_START + ACT_DONE）");
                    return R_STOP;
                }
            }
            // ② Shizuku 探针（Shizuku 可用时）
            if (ShizukuShell.ready()) {
                pi++;
                Probe p2 = probe();
                if (p2.ok) {
                    if (!p2.boot.equals(bootBefore)) {
                        return afterLostBoot(N, bootBefore, p2.boot, "g4 探针#" + pi);
                    }
                    log("[g4] 探针#" + pi + " boot=" + Tune.shortBoot(p2.boot) + " ksu=" + p2.ksu + " lspd=" + (p2.hasLspd ? "✓" : "-") + " | " + p2.brief);
                    if (p2.hasLspd) {
                        g4Done(N, "g4_probe", "探针确认 lspd/zygiskd64");
                        return R_STOP;
                    }
                } else {
                    log("[g4] 探针#" + pi + " 暂不可用（Shizuku 掉线/命令失败），继续等");
                }
            }
            sleepQuiet(3000);
        }
        return g4ActivationFailed(N, bootBefore, "激活确认超时（" + ("soft".equals(mode) ? "soft-reboot" : "zygote") + " 后 90s 内唯一激活日志未确认且探针未命中 lspd）");
    }

    /** g4 exploit 成功 + 激活已确认（zygote/soft）：DONE；confirmSource=g4_probe/g4_local（与 lspriv 区分）。 */
    private void g4Done(int N, String src, String desc) {
        prefs.setInFlight(false);
        prefs.setRetryActive(false);
        setState(Tune.ST_DONE);
        prefs.setConfirmSource(src);
        log("[✓] attempt " + N + " 完成：g4 exploit + KernelSU + LSPosed 已激活（" + desc + "，未重启设备）");
        logPidSnapshot("g4-done");
    }

    /** g4 exploit 成功 + activationMode=none：ST_NO_ACTIVATE（confirmSource=g4_none），不执行激活。 */
    private void g4NoActivateSuccess(int N) {
        prefs.setInFlight(false);
        prefs.setRetryActive(false);
        setState(Tune.ST_NO_ACTIVATE);
        prefs.setConfirmSource("g4_none");
        log("[✓] g4 exploit 完成：KernelSU 已加载，按设置未执行激活操作（未停/启 zygote，LSPosed 未加载）");
        logPidSnapshot("g4-done");
    }

    /** g4 激活失败/未确认：记录错误、不误报 DONE；保守按现有失败/重试/重启逻辑。 */
    private int g4ActivationFailed(int N, String bootBefore, String reason) {
        log("[g4] 激活失败/未确认：" + reason + "（不误报 DONE，保持可重试）");
        return g4HandleFailure(N, bootBefore, "g4 激活未确认: " + reason);
    }

    /** g4 失败（同 boot/超时/启动失败/激活失败）：advanceAttempt + reboot（boot 已变 → 直接下一 attempt；Shizuku 不可用 → WAIT 保留 inFlight）。 */
    private int g4HandleFailure(int N, String bootBefore, String reason) {
        log("[g4] 失败：" + reason);
        if (!ShizukuShell.ready()) {
            setState(ShizukuShell.ping() ? Tune.ST_WAIT_PERM : Tune.ST_WAIT_SHIZUKU);
            return R_STOP;
        }
        String bootNow = ShizukuShell.bootId();
        if (bootNow.isEmpty()) { setState(Tune.ST_WAIT_SHIZUKU); return R_STOP; }
        if (!bootNow.equals(bootBefore)) {
            log("[g4] boot 已变化 " + Tune.shortBoot(bootBefore) + " → " + Tune.shortBoot(bootNow) + "（设备已重启过，不再重启）");
            if (!advanceAttempt(N)) return R_STOP;
            return R_CONTINUE;
        }
        if (!advanceAttempt(N)) return R_STOP;
        setState(Tune.ST_WAIT_REBOOT);
        log("[g4] [reboot] 同 boot 未成功（旧 g4 快速方案），尝试重启设备…");
        ShizukuShell.Res rb = ShizukuShell.sh("reboot", 15);
        log("[reboot] reboot 返回 rc=" + rb.rc + (rb.err == null || rb.err.trim().isEmpty() ? "" : " err=" + rb.err.trim()));
        if (rb.rc != 0) log("[!] reboot 失败/未生效，请手动重启设备；重启后自动继续下一 attempt");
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
        // 本地成功判据（不依赖 Shizuku）：runlog W5 + .auto_activate.log ACT_DONE + 同一 boot → 直接 DONE
        if (localConfirmed(N, bootBefore)) return R_STOP;
        if (!ShizukuShell.ready()) {
            // Shizuku 未运行/未授权（软重启后 Shizuku 会掉）：读本地日志等 ACT_DONE 出现 → 直接 DONE；超时保持 WAIT（inFlight 保留）
            log("[激活] Shizuku 未就绪 → 读本地日志等 ACT_DONE（不依赖 Shizuku）");
            long dl = SystemClock.uptimeMillis() + Tune.WATCH_WAIT_MS;
            while (SystemClock.uptimeMillis() < dl) {
                if (!prefs.retryActive()) { setState(Tune.ST_STOPPED); return R_STOP; }
                if (localConfirmed(N, bootBefore)) return R_STOP;
                if (ShizukuShell.ready()) break; // Shizuku 起来了 → 继续原 probe 流程
                sleepQuiet(1000);
            }
            if (localConfirmed(N, bootBefore)) return R_STOP;
            if (!ShizukuShell.ready()) {
                setState(ShizukuShell.ping() ? Tune.ST_WAIT_PERM : Tune.ST_WAIT_SHIZUKU);
                log("[激活] 等本地 ACT_DONE 超时/未出现且 Shizuku 未就绪 → 保持 WAIT（inFlight=true；Shizuku 启动或 App 重开后再判）");
                return R_STOP;
            }
            setState(Tune.ST_ACTIVATING);
        }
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
            if ((!p2.ok || !p2.hasLspd) && localConfirmed(N, bootBefore)) return R_STOP;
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
            if (localConfirmed(N, bootBefore)) return R_STOP;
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
