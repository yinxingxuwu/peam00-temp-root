package com.ksuadapt.rootapp;

import android.animation.ArgbEvaluator;
import android.animation.ValueAnimator;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.Intent;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

import rikka.shizuku.Shizuku;
import rikka.shizuku.ShizukuRemoteProcess;

public class MainActivity extends Activity {
    private static final int REQ = 100;
    private static final String DIR = "/data/local/tmp/cb1";
    private static final String[] PAYLOAD = {
            "g4k246", "bpfread_abs", "keyadd", "test_cert.der",
            "kernelsu21v-signed.ko", "launch_probe151.sh"
    };
    private static final String WARM = "id >/dev/null; getenforce >/dev/null; env >/dev/null; insmod 2>/dev/null; " +
            "ls /data/local/tmp/cb1 >/dev/null; grep -c . /proc/version >/dev/null; sed -n 1p /proc/version >/dev/null; " +
            "cat /proc/version >/dev/null; toybox | head -1 >/dev/null; ps -A >/dev/null; ls /system/bin >/dev/null; sync";

    private static final int C_BG = 0xFFFFF6F2;
    private static final int C_PINK = 0xFFF4C2D0;
    private static final int C_DEEP = 0xFF6E3A51;
    private static final int C_MINT = 0xFF94D3B8;
    private static final int C_TERM_BG = 0xFF2B2530;
    private static final int C_TERM_FG = 0xFFEFE4EA;
    private static final int C_TERM_DIM = 0xFFB79EA9;

    private final Handler h = new Handler(Looper.getMainLooper());
    private final ArrayList<String> lines = new ArrayList<>();
    private TextView term;
    private ScrollView termScroll;
    private TextView status;
    private TextView chipShizuku, chipAdb, glitch, startBtn, note;
    private String mode = "shizuku";
    private volatile boolean busy = false;
    private volatile boolean pendingStart = false;
    private volatile boolean lastBinderOk = false;
    private int stepNo = 0;

    private final Shizuku.OnBinderReceivedListener binderListener = new Shizuku.OnBinderReceivedListener() {
        @Override public void onBinderReceived() {
            h.post(() -> {
                boolean wasOk = lastBinderOk;
                refresh();
                if (!wasOk) { lastBinderOk = true; appendPlain("[shizuku] 已连接"); }
                if (pendingStart && !busy) { pendingStart = false; appendPlain("[shizuku] 已重连，继续「开始」流程"); onStartClick(); }
            });
        }
    };
    private final Shizuku.OnBinderDeadListener deadListener = new Shizuku.OnBinderDeadListener() {
        @Override public void onBinderDead() {
            lastBinderOk = false;
            h.post(() -> { refresh(); appendPlain("[shizuku] 连接断开（Shizuku 已停止；重新启动后会自动重连）"); });
        }
    };
    private final Shizuku.OnRequestPermissionResultListener permListener = new Shizuku.OnRequestPermissionResultListener() {
        @Override public void onRequestPermissionResult(int requestCode, int grantResult) {
            appendPlain("Shizuku 授权结果: code=" + requestCode + " grant=" + grantResult);
            refresh();
        }
    };

    private final Runnable glitchTick = new Runnable() {
        @Override public void run() {
            try {
                String[] g = {"▯", "▯ ▯", "░", "▯"};
                glitch.setText(g[(int) (Math.random() * g.length)]);
                glitch.setAlpha(0.85f);
                h.postDelayed(() -> glitch.setText(""), 90);
            } catch (Throwable ignored) {}
            h.postDelayed(this, 4500 + (long) (Math.random() * 5000));
        }
    };

    private int dp(float v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setStatusBarColor(C_BG);
        getWindow().setNavigationBarColor(C_BG);
        getWindow().getDecorView().setSystemUiVisibility(
                View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);

        ScrollView rootSv = new ScrollView(this);
        rootSv.setFillViewport(true);
        rootSv.setBackgroundColor(C_BG);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(C_BG);
        root.setPadding(dp(22), dp(10), dp(22), dp(18));

        FrameLayout head = new FrameLayout(this);
        TextView title = new TextView(this);
        title.setText("临时 Root");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 30);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        title.setTextColor(C_DEEP);
        title.setGravity(Gravity.CENTER);
        title.setOnLongClickListener(v -> { showDebug(); return true; });
        head.addView(title, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        glitch = new TextView(this);
        glitch.setTextColor(C_DEEP);
        glitch.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        glitch.setTypeface(Typeface.MONOSPACE);
        FrameLayout.LayoutParams glp = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        glp.gravity = Gravity.END | Gravity.CENTER_VERTICAL;
        head.addView(glitch, glp);
        root.addView(head);
        h.postDelayed(glitchTick, 4000);

        LinearLayout modeRow = new LinearLayout(this);
        modeRow.setOrientation(LinearLayout.HORIZONTAL);
        chipShizuku = makeChip("Shizuku");
        chipAdb = makeChip("无线调试");
        LinearLayout.LayoutParams ml1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        ml1.setMargins(0, dp(14), dp(5), 0);
        LinearLayout.LayoutParams ml2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        ml2.setMargins(dp(5), dp(14), 0, 0);
        modeRow.addView(chipShizuku, ml1);
        modeRow.addView(chipAdb, ml2);
        root.addView(modeRow);
        chipShizuku.setOnClickListener(v -> selectMode("shizuku"));
        chipAdb.setOnClickListener(v -> selectMode("adb"));
        styleChips();

        note = new TextView(this);
        note.setTextColor(C_DEEP);
        note.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        note.setGravity(Gravity.CENTER);
        note.setPadding(0, dp(6), 0, 0);
        root.addView(note);
        updateNote();

        startBtn = new TextView(this);
        startBtn.setText("开 始");
        startBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 26);
        startBtn.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        startBtn.setTextColor(C_DEEP);
        startBtn.setGravity(Gravity.CENTER);
        startBtn.setPadding(0, dp(16), 0, dp(16));
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        slp.setMargins(0, dp(16), 0, dp(8));
        root.addView(startBtn, slp);
        startBtn.setOnClickListener(v -> onStartClick());
        final ValueAnimator va = ValueAnimator.ofFloat(0f, 1f);
        va.setDuration(1300);
        va.setRepeatCount(ValueAnimator.INFINITE);
        va.setRepeatMode(ValueAnimator.REVERSE);
        final ArgbEvaluator ev = new ArgbEvaluator();
        va.addUpdateListener(a -> {
            float f = (Float) a.getAnimatedValue();
            int c = (Integer) ev.evaluate(f, 0xFFEFB3C6, 0xFFFBD9E5);
            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(dp(30));
            bg.setColor(c);
            startBtn.setBackground(bg);
        });
        va.start();

        status = new TextView(this);
        status.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        status.setTextColor(C_DEEP);
        status.setGravity(Gravity.CENTER);
        root.addView(status);
        status.setOnClickListener(v -> showShizukuHelp());

        LinearLayout termBox = new LinearLayout(this);
        termBox.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable tbg = new GradientDrawable();
        tbg.setColor(C_TERM_BG);
        tbg.setCornerRadius(dp(18));
        termBox.setBackground(tbg);
        termBox.setPadding(dp(14), dp(10), dp(14), dp(10));
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(320));
        tlp.setMargins(0, dp(8), 0, 0);
        root.addView(termBox, tlp);

        LinearLayout termHead = new LinearLayout(this);
        termHead.setOrientation(LinearLayout.HORIZONTAL);
        termHead.setGravity(Gravity.CENTER_VERTICAL);
        for (int c : new int[]{C_PINK, C_MINT, C_DEEP}) {
            View dot = new View(this);
            GradientDrawable dg = new GradientDrawable();
            dg.setShape(GradientDrawable.OVAL);
            dg.setColor(c);
            dot.setBackground(dg);
            LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(dp(9), dp(9));
            dlp.setMargins(0, 0, dp(5), 0);
            termHead.addView(dot, dlp);
        }
        TextView lt = new TextView(this);
        lt.setText("日志");
        lt.setTextColor(C_TERM_DIM);
        lt.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        lt.setTypeface(Typeface.MONOSPACE);
        lt.setPadding(dp(8), 0, 0, 0);
        termHead.addView(lt);
        termBox.addView(termHead);

        termScroll = new ScrollView(this);
        term = new TextView(this);
        term.setTypeface(Typeface.MONOSPACE);
        term.setTextColor(C_TERM_FG);
        term.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        term.setLineSpacing(dp(2), 1f);
        term.setTextIsSelectable(true);
        termScroll.addView(term);
        LinearLayout.LayoutParams tsl = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        tsl.setMargins(0, dp(6), 0, 0);
        termBox.addView(termScroll, tsl);

        TextView hint = new TextView(this);
        hint.setText("长按标题打开调试面板");
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        hint.setTextColor(0x886E3A51);
        hint.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hlp.setMargins(0, dp(8), 0, 0);
        root.addView(hint, hlp);

        rootSv.addView(root);
        setContentView(rootSv);
        Shizuku.addBinderReceivedListenerSticky(binderListener);
        Shizuku.addBinderDeadListener(deadListener);
        Shizuku.addRequestPermissionResultListener(permListener);
        try {
            File inf = new File(getFilesDir(), "inflight");
            if (inf.exists()) { inf.delete(); appendPlain("[!] 上次流程未完成（可能设备崩溃重启）→ 已重置，可重新点「开始」"); }
        } catch (Throwable ignored) {}
        appendPlain("就绪 · 选择通道后点「开始」");
        refresh();
    }

    // ---------- mode chips ----------
    private TextView makeChip(String text) {
        TextView t = new TextView(this);
        t.setText(text);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        t.setGravity(Gravity.CENTER);
        t.setPadding(dp(8), dp(11), dp(8), dp(11));
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        return t;
    }
    private void styleChips() { styleChip(chipShizuku, "shizuku".equals(mode)); styleChip(chipAdb, "adb".equals(mode)); }
    private void styleChip(TextView t, boolean on) {
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(dp(18));
        if (on) { g.setColor(C_DEEP); t.setTextColor(Color.WHITE); }
        else { g.setColor(0x00FFFFFF); g.setStroke(dp(1.5f), C_PINK); t.setTextColor(C_DEEP); }
        t.setBackground(g);
    }
    private void selectMode(String m) {
        mode = m;
        styleChips();
        updateNote();
        if ("adb".equals(m)) showAdbGuide();
    }
    private void updateNote() {
        if ("adb".equals(mode)) note.setText("无线调试：未实现（点此查看引导）");
        else note.setText("Shizuku 通道：通过已启动的 Shizuku 服务执行");
        note.setOnClickListener(v -> { if ("adb".equals(mode)) showAdbGuide(); });
    }
    private void showAdbGuide() {
        new AlertDialog.Builder(this)
                .setTitle("无线调试（未实现）")
                .setMessage("本 App 暂未实现 Android 11+ 无线调试配对（SPAKE2 + TLS + adb 认证），只是保留了入口。\n\n可用方式：\n1) 安装并启动 Shizuku（可用无线调试启动它）；\n2) 回到本 App 选择「Shizuku」，点「开始」。\n\n也可在 系统设置 → 开发者选项 → 无线调试 查看端口与配对码。")
                .setPositiveButton("知道了", null)
                .setNeutralButton("开发者选项", (d, w) -> { try { startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)); } catch (Throwable ignored) {} })
                .show();
    }

    // ---------- terminal / steps ----------
    private String ts() { return new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date()); }

    private void renderTerm() {
        final String s = TextUtils.join("\n", lines);
        h.post(() -> { term.setText(s); termScroll.post(() -> termScroll.fullScroll(View.FOCUS_DOWN)); });
    }
    private void log(String s) { appendPlain(s); }
    private void appendPlain(String s) {
        lines.add(s);
        renderTerm();
        try {
            File f = new File(getFilesDir(), "e2e.log");
            FileOutputStream fo = new FileOutputStream(f, true);
            fo.write((s + "\n").getBytes(StandardCharsets.UTF_8));
            fo.close();
        } catch (Throwable ignored) {}
    }
    private int stepAdd(String name) {
        stepNo++;
        lines.add(String.format(Locale.US, "[%02d] %s …  %s", stepNo, name, ts()));
        renderTerm();
        return stepNo;
    }
    private void stepSet(int idx, String name, String mark, String detail) {
        String d = (detail == null || detail.isEmpty()) ? "" : " " + detail;
        lines.set(idx - 1, String.format(Locale.US, "[%02d] %s %s%s  %s", idx, name, mark, d, ts()));
        renderTerm();
    }
    private void stepTick(int idx, String name, String suffix) {
        lines.set(idx - 1, String.format(Locale.US, "[%02d] %s … %s  %s", idx, name, suffix, ts()));
        renderTerm();
    }
    private static String shortBoot(String b) { return (b == null) ? "" : (b.length() > 8 ? b.substring(0, 8) : b); }

    // ---------- shizuku ----------
    private void refresh() {
        try {
            if (!Shizuku.pingBinder()) {
                lastBinderOk = false;
                status.setText("Shizuku：未运行  ·  点此查看怎么启动 ▸");
                return;
            }
            lastBinderOk = true;
            int perm = Shizuku.checkSelfPermission();
            status.setText("Shizuku：运行中  ·  " + (perm == 0 ? "已授权" : "未授权（点此授权）"));
        } catch (Throwable t) { status.setText("Shizuku：不可用  ·  点此查看怎么启动 ▸"); }
    }

    private void showShizukuHelp() {
        final String msg = "设备崩溃重启后，Shizuku 服务会消失（没有 root 时不能自启）。\n\n"
                + "重新启动 Shizuku：\n"
                + "1. 系统设置 → 开发者选项 → 打开「无线调试」\n"
                + "2. 打开 Shizuku App，用「无线调试 / 配对」启动服务\n"
                + "3. 启动完成后回到本 App（点了「打开 Shizuku」的话，连上会自动接着跑）\n\n"
                + "若 Shizuku 已经在运行，这里会自动重连。";
        new AlertDialog.Builder(this)
                .setTitle("Shizuku 未运行")
                .setMessage(msg)
                .setPositiveButton("打开 Shizuku", (d, w) -> {
                    pendingStart = true;
                    appendPlain("[!] Shizuku 未运行：打开 Shizuku，等待连接后自动继续…");
                    Intent i = null;
                    try { i = getPackageManager().getLaunchIntentForPackage("moe.shizuku.privileged.api"); } catch (Throwable ignored) {}
                    if (i != null) {
                        try { i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK); startActivity(i); return; } catch (Throwable ignored) {}
                    }
                    try { startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)); } catch (Throwable ignored) {}
                })
                .setNeutralButton("开发者选项", (d, w) -> {
                    pendingStart = false;
                    try { startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)); } catch (Throwable ignored) {}
                })
                .setNegativeButton("取消", (d, w) -> { pendingStart = false; })
                .show();
    }
    private void requestPerm() {
        try {
            if (!Shizuku.pingBinder()) { log("Shizuku 未运行，无法请求权限"); return; }
            if (Shizuku.checkSelfPermission() == 0) { log("已有权限"); return; }
            Shizuku.requestPermission(REQ);
            log("已发出 requestPermission(" + REQ + ")");
        } catch (Throwable t) { log("requestPerm ERR: " + t); }
    }

    private static class Res { int rc; String out; }

    private static void copy(InputStream is, StringBuilder sb) {
        try { byte[] buf = new byte[8192]; int n; while ((n = is.read(buf)) > 0) sb.append(new String(buf, 0, n, StandardCharsets.UTF_8)); } catch (Throwable ignored) {}
    }

    private Res sh(String cmd) throws Exception {
        ShizukuRemoteProcess p = Shizuku.newProcess(new String[]{"sh", "-c", cmd}, null, null);
        final StringBuilder sb = new StringBuilder();
        final StringBuilder eb = new StringBuilder();
        Thread t1 = new Thread(() -> copy(p.getInputStream(), sb));
        Thread t2 = new Thread(() -> copy(p.getErrorStream(), eb));
        t1.start(); t2.start();
        boolean fin = p.waitForTimeout(90, TimeUnit.SECONDS);
        t1.join(2000); t2.join(2000);
        Res r = new Res();
        r.rc = fin ? p.exitValue() : -999;
        r.out = sb.toString().trim() + (eb.length() > 0 ? "\n[err] " + eb.toString().trim() : "");
        return r;
    }

    private byte[] readAsset(String name) throws Exception {
        InputStream is = getAssets().open(name);
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[65536]; int n;
        while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
        is.close();
        return bos.toByteArray();
    }

    private static String md5hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] d = md.digest(data);
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format(Locale.US, "%02x", b));
            return sb.toString();
        } catch (Throwable t) { return ""; }
    }

    private boolean md5TmpOk(String name, String want) {
        try {
            Res r = sh("md5sum " + DIR + "/" + name + ".tmp 2>/dev/null");
            return r.rc == 0 && r.out.startsWith(want);
        } catch (Throwable t) { return false; }
    }

    private void writePipe(String name, byte[] data) throws Exception {
        sh("rm -f " + DIR + "/" + name + ".tmp");
        ShizukuRemoteProcess p = Shizuku.newProcess(new String[]{"sh", "-c", "cat > " + DIR + "/" + name + ".tmp"}, null, null);
        try {
            OutputStream os = p.getOutputStream();
            os.write(data); os.flush(); os.close();
        } catch (Throwable tw) {
            try { p.destroy(); } catch (Throwable ignored) {}
            throw new Exception("pipe write: " + tw);
        }
        p.waitForTimeout(60, TimeUnit.SECONDS);
        StringBuilder sb = new StringBuilder();
        copy(p.getInputStream(), sb);
        copy(p.getErrorStream(), sb);
        int rc = -1;
        try { rc = p.exitValue(); } catch (Throwable ignored) {}
        if (rc != 0) throw new Exception("cat rc=" + rc + " " + sb);
    }

    private void writeBase64(String name, byte[] data) throws Exception {
        sh("rm -f " + DIR + "/" + name + ".tmp");
        String b64 = android.util.Base64.encodeToString(data, android.util.Base64.NO_WRAP);
        int chunk = 60000;
        for (int off = 0; off < b64.length(); off += chunk) {
            String part = b64.substring(off, Math.min(off + chunk, b64.length()));
            Res r = sh("printf '%s' '" + part + "' | base64 -d >> " + DIR + "/" + name + ".tmp");
            if (r.rc != 0) throw new Exception("chunk rc=" + r.rc + " out=" + r.out);
        }
    }

    private int deployAll() throws Exception {
        int ok = 0;
        sh("mkdir -p " + DIR);
        for (String n : PAYLOAD) {
            byte[] data = readAsset(n);
            String want = md5hex(data);
            boolean good = false;
            String via = "";
            for (int tryNo = 0; tryNo < 2 && !good; tryNo++) {
                try { writePipe(n, data); } catch (Throwable tw) { appendPlain("deploy " + n + " pipe 失败: " + tw.getMessage()); }
                good = md5TmpOk(n, want); via = "pipe";
                if (!good) {
                    try { writeBase64(n, data); } catch (Throwable tb) { appendPlain("deploy " + n + " base64 失败: " + tb.getMessage()); }
                    good = md5TmpOk(n, want); via = "base64";
                }
                if (!good) appendPlain("deploy " + n + " md5 不匹配，重写 (try " + (tryNo + 1) + ")");
            }
            if (good) {
                Res mv = sh("mv -f " + DIR + "/" + n + ".tmp " + DIR + "/" + n);
                if (mv.rc == 0) ok++;
            } else appendPlain("deploy " + n + " FAILED（md5 仍不对）");
            appendPlain("deploy " + n + " md5=" + (good ? "✓(" + via + ")" : "✗"));
        }
        sh("cd " + DIR + " && chmod 755 g4k246 bpfread_abs keyadd launch_probe151.sh && chmod 644 test_cert.der kernelsu21v-signed.ko");
        return ok;
    }

    private String launchPoll(String boot0, int stepIdx) throws Exception {
        Res lr = sh("cd " + DIR + " && sh launch_probe151.sh 2>&1");
        for (int k = 0; k < 30; k++) {
            Thread.sleep(5000);
            stepTick(stepIdx, "窗口链/轮询", ((k + 1) * 5) + "s");
            String b1 = sh("cat /proc/sys/kernel/random/boot_id 2>/dev/null").out.trim();
            if (b1.isEmpty() || !b1.equals(boot0)) return "设备崩溃重启（boot_id 变了）";
            String ad = sh("grep -c 'all done' " + DIR + "/probe151.out 2>/dev/null").out.trim();
            if (!ad.isEmpty() && !ad.equals("0")) {
                Thread.sleep(3000);
                String b2 = sh("cat /proc/sys/kernel/random/boot_id 2>/dev/null").out.trim();
                if (!b2.equals(boot0)) return "done 后崩溃重启";
                return "done";
            }
        }
        return "超时";
    }

    private boolean openManagerNow() {
        try {
            String comp = sh("cmd package resolve-activity --brief com.sukisu.nova 2>/dev/null | tail -n 1").out.trim();
            if (!comp.contains("/")) return false;
            Res r = sh("am start -n '" + comp + "' 2>&1");
            return r.out.contains("Starting");
        } catch (Throwable t) { return false; }
    }

    private void onStartClick() {
        if (busy) { appendPlain("[!] 正在运行中…"); return; }
        if ("adb".equals(mode)) {
            showAdbGuide();
            stepNo = 0; lines.clear(); renderTerm();
            int s = stepAdd("检查环境");
            stepSet(s, "检查环境", "✗", "无线调试方式未实现，请改选 Shizuku");
            return;
        }
        boolean up = false;
        try { up = Shizuku.pingBinder(); } catch (Throwable ignored) {}
        if (!up) { showShizukuHelp(); return; }
        busy = true;
        new Thread(this::runE2E).start();
    }

    private void runE2E() {
        try {
            try { new File(getFilesDir(), "inflight").createNewFile(); } catch (Throwable ignored) {}
            stepNo = 0; lines.clear(); renderTerm();
            int s1 = stepAdd("检查环境");
            String boot0;
            try {
                if (!Shizuku.pingBinder()) { stepSet(s1, "检查环境", "✗", "Shizuku 未运行，请先启动 Shizuku"); return; }
                if (Shizuku.checkSelfPermission() != 0) {
                    h.post(() -> { try { Shizuku.requestPermission(REQ); } catch (Throwable ignored) {} });
                    stepSet(s1, "检查环境", "✗", "未授权，已弹出 Shizuku 授权框，允许后再点开始");
                    return;
                }
                boot0 = sh("cat /proc/sys/kernel/random/boot_id 2>/dev/null").out.trim();
                stepSet(s1, "检查环境", "✓", "boot=" + shortBoot(boot0));
            } catch (Throwable t) { stepSet(s1, "检查环境", "✗", "" + t); return; }
            try { refresh(); } catch (Throwable ignored) {}

            int s2 = stepAdd("部署 payload");
            try {
                int ok = deployAll();
                stepSet(s2, "部署 payload", ok >= PAYLOAD.length ? "✓" : "✗", ok + "/" + PAYLOAD.length);
                if (ok < PAYLOAD.length) return;
            } catch (Throwable t) { stepSet(s2, "部署 payload", "✗", "" + t); return; }

            int s3 = stepAdd("warm");
            try {
                Res w = sh(WARM);
                stepSet(s3, "warm", w.rc == 0 ? "✓" : "✗", w.rc == 0 ? "" : "rc=" + w.rc);
                if (w.rc != 0) return;
            } catch (Throwable t) { stepSet(s3, "warm", "✗", "" + t); return; }

            int s4 = stepAdd("窗口链/轮询");
            String res;
            try { res = launchPoll(boot0, s4); } catch (Throwable t) { res = "" + t; }
            if (!"done".equals(res)) { stepSet(s4, "窗口链/轮询", "✗", res); return; }
            stepSet(s4, "窗口链/轮询", "✓", "all done");

            int s5 = stepAdd("su 验证");
            Res su = sh("su -c id 2>&1");
            boolean ok = su.out.contains("uid=0");
            stepSet(s5, "su 验证", ok ? "✓" : "✗", ok ? "uid=0" : su.out);
            if (!ok) return;

            int s6 = stepAdd("打开 SukiSU");
            boolean mo = openManagerNow();
            stepSet(s6, "打开 SukiSU", mo ? "✓" : "✗", mo ? "" : "resolve/am start 失败");
        } catch (Throwable t) {
            appendPlain("[!] 流程异常: " + t);
        } finally { busy = false; try { new File(getFilesDir(), "inflight").delete(); } catch (Throwable ignored) {} }
    }

    // ---------- debug helpers (kept in 调试面板) ----------
    private void runId() {
        new Thread(() -> {
            try {
                ShizukuRemoteProcess p = Shizuku.newProcess(new String[]{"sh", "-c", "id; cat /proc/self/attr/current"}, null, null);
                BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
                BufferedReader e = new BufferedReader(new InputStreamReader(p.getErrorStream(), StandardCharsets.UTF_8));
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = r.readLine()) != null) sb.append(line).append('\n');
                while ((line = e.readLine()) != null) sb.append("[err] ").append(line).append('\n');
                int rc = p.waitFor();
                log("rc=" + rc + "\n" + sb.toString().trim());
            } catch (Throwable t) { log("runId ERR: " + t); }
        }).start();
    }

    private void deploy() {
        new Thread(() -> {
            try { log("deploy ok=" + deployAll() + "/" + PAYLOAD.length); }
            catch (Throwable t) { log("deploy ERR: " + t); }
        }).start();
    }

    private void testPipe() {
        new Thread(() -> {
            try {
                ShizukuRemoteProcess p = Shizuku.newProcess(new String[]{"sh", "-c", "cat > /data/local/tmp/cb1/_pipetest; echo rc=$?; ls -la /data/local/tmp/cb1/_pipetest"}, null, null);
                OutputStream os = p.getOutputStream();
                try { os.write("HELLO_PIPE\n".getBytes(StandardCharsets.UTF_8)); os.flush(); os.close(); log("testPipe write ok"); }
                catch (Throwable tw) { log("testPipe write ERR: " + tw); }
                p.waitForTimeout(10, TimeUnit.SECONDS);
                StringBuilder sb = new StringBuilder();
                BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
                String line; while ((line = r.readLine()) != null) sb.append(line).append('\n');
                log("testPipe out: " + sb.toString().trim());
            } catch (Throwable t) { log("testPipe ERR: " + t); }
        }).start();
    }

    private void warm() {
        new Thread(() -> {
            try { Res r = sh(WARM); log("warm rc=" + r.rc + (r.out.isEmpty() ? "" : " out=" + r.out)); }
            catch (Throwable t) { log("warm ERR: " + t); }
        }).start();
    }

    private void tailProbe() {
        new Thread(() -> {
            try { log("probe151 tail:\n" + sh("tail -n 15 " + DIR + "/probe151.out 2>/dev/null").out); }
            catch (Throwable t) { log("tail ERR: " + t); }
        }).start();
    }

    private void suCheck() {
        new Thread(() -> { try { suCheckNow(); } catch (Throwable t) { log("su ERR: " + t); } }).start();
    }

    private void openManagerBtn() {
        new Thread(() -> { try { log("openManager ok=" + openManagerNow()); } catch (Throwable t) { log("openManager ERR: " + t); } }).start();
    }

    private boolean suCheckNow() {
        try {
            Res r = sh("su -c id 2>&1");
            log("su rc=" + r.rc + " out=" + r.out);
            return r.out.contains("uid=0");
        } catch (Throwable t) { log("su ERR: " + t); return false; }
    }

    private void launchAndPoll() {
        new Thread(() -> {
            try {
                String b0 = sh("cat /proc/sys/kernel/random/boot_id").out.trim();
                log("boot_id0=" + b0);
                String res = launchPoll(b0, 0);
                log("poll result=" + res);
                if ("done".equals(res)) { if (suCheckNow()) { boolean mo = openManagerNow(); log("openManager ok=" + mo); } }
                else log("probe151 tail:\n" + sh("tail -n 12 " + DIR + "/probe151.out 2>/dev/null").out);
            } catch (Throwable t) { log("chain ERR: " + t); }
        }).start();
    }

    private void showDebug() {
        String[] names = {"刷新 Shizuku 状态", "请求 Shizuku 权限", "跑 id + attr", "部署 payload", "warm",
                "启动窗口链+轮询", "su -c id 验证", "重新跑一键流程", "看 probe151.out 尾部", "测试 stdin pipe", "打开 SukiSU 管理器"};
        Runnable[] rs = {this::refresh, this::requestPerm, this::runId, this::deploy, this::warm,
                this::launchAndPoll, this::suCheck, this::onStartClick, this::tailProbe, this::testPipe, this::openManagerBtn};
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(16), dp(8), dp(16), dp(8));
        final AlertDialog[] dlg = new AlertDialog[1];
        for (int i = 0; i < names.length; i++) {
            final int idx = i;
            TextView b = new TextView(this);
            b.setText((i + 1) + ". " + names[i]);
            b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
            b.setTextColor(C_DEEP);
            b.setPadding(dp(4), dp(12), dp(4), dp(12));
            b.setOnClickListener(v -> { try { dlg[0].dismiss(); } catch (Throwable ignored) {} rs[idx].run(); });
            box.addView(b);
        }
        ScrollView sv = new ScrollView(this);
        sv.addView(box);
        dlg[0] = new AlertDialog.Builder(this).setTitle("调试面板").setView(sv).setNegativeButton("关闭", null).create();
        dlg[0].show();
    }

    @Override protected void onResume() { super.onResume(); refresh(); }

    @Override protected void onDestroy() {
        try {
            Shizuku.removeBinderReceivedListener(binderListener);
            Shizuku.removeBinderDeadListener(deadListener);
            Shizuku.removeRequestPermissionResultListener(permListener);
        } catch (Throwable ignored) {}
        super.onDestroy();
    }
}
