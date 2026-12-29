package com.ksuadapt.rootapp;

import android.animation.ArgbEvaluator;
import android.animation.ValueAnimator;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.style.ForegroundColorSpan;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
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

import com.ksuadapt.rootapp.autoport.AutoTarget;
import com.ksuadapt.rootapp.autoport.BootImg;
import com.ksuadapt.rootapp.autoport.Kallsyms;

public class MainActivity extends Activity {
    private static final int REQ = 100;
    private static final int REQ_BOOT = 1001;
    private static final String DIR = "/data/local/tmp/cb1";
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
    private static final int ST_IDLE = 0, ST_DISABLED = 1, ST_RUNNING = 2, ST_SUCCESS = 3, ST_FAIL = 4;

    private final Handler h = new Handler(Looper.getMainLooper());
    private final ArrayList<String> lines = new ArrayList<>();
    private TextView term;
    private ScrollView termScroll;
    private TextView status;
    private TextView profileTv;
    private TextView chipShizuku, chipAdb, glitch, startBtn, note;
    private TextView rootTv, kernelTv, statusPill, progText;
    private ProgressBar progBar;
    private ValueAnimator startVa;
    private volatile int runState = ST_IDLE;
    private int progTotal = 6;
    private String rootState = "检测中…";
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
        root.setPadding(dp(18), dp(10), dp(18), dp(18));

        // ---- header ----
        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.setPadding(dp(4), dp(4), dp(4), dp(4));
        LinearLayout headCol = new LinearLayout(this);
        headCol.setOrientation(LinearLayout.VERTICAL);
        TextView overline = new TextView(this);
        overline.setText("TEMP ROOT · 免解 BL 临时提权");
        overline.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        overline.setLetterSpacing(0.12f);
        overline.setTextColor(0x996E3A51);
        headCol.addView(overline);
        TextView title = new TextView(this);
        title.setText("临时 Root");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 28);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        title.setTextColor(C_DEEP);
        title.setOnLongClickListener(v -> { showDebug(); return true; });
        headCol.addView(title);
        head.addView(headCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        glitch = new TextView(this);
        glitch.setTextColor(C_DEEP);
        glitch.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        glitch.setTypeface(Typeface.MONOSPACE);
        head.addView(glitch);
        root.addView(head);
        h.postDelayed(glitchTick, 4000);

        // ---- status card ----
        LinearLayout card1 = makeCard();
        LinearLayout.LayoutParams c1lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        c1lp.setMargins(0, dp(8), 0, 0);
        root.addView(card1, c1lp);

        LinearLayout stHead = new LinearLayout(this);
        stHead.setOrientation(LinearLayout.HORIZONTAL);
        stHead.setGravity(Gravity.CENTER_VERTICAL);
        TextView stLab = new TextView(this);
        stLab.setText("设备状态");
        stLab.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        stLab.setLetterSpacing(0.08f);
        stLab.setTextColor(0x996E3A51);
        stHead.addView(stLab, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        statusPill = new TextView(this);
        statusPill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        statusPill.setPadding(dp(9), dp(4), dp(9), dp(4));
        stHead.addView(statusPill);
        card1.addView(stHead);

        rootTv = new TextView(this);
        rootTv.setText(rootState);
        addStatRow(card1, "Root", rootTv, false);
        profileTv = new TextView(this);
        addStatRow(card1, "机型", profileTv, false);
        profileTv.setOnClickListener(v -> showDeviceInfo());
        kernelTv = new TextView(this);
        kernelTv.setText(String.valueOf(System.getProperty("os.version")));
        addStatRow(card1, "内核", kernelTv, false);
        status = new TextView(this);
        addStatRow(card1, "通道", status, true);
        status.setOnClickListener(v -> showShizukuHelp());
        card1.setOnClickListener(v -> showDeviceInfo());

        // ---- autoport entry ----
        TextView autoTv = new TextView(this);
        autoTv.setText("自选 boot.img 自动适配  ›");
        autoTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        autoTv.setTextColor(C_DEEP);
        autoTv.setGravity(Gravity.CENTER);
        autoTv.setPadding(dp(10), dp(11), dp(10), dp(11));
        GradientDrawable ag = new GradientDrawable();
        ag.setCornerRadius(dp(18));
        ag.setColor(0xFFFFF1F6);
        ag.setStroke(dp(1), 0xFFF4C2D0);
        autoTv.setBackground(ag);
        LinearLayout.LayoutParams alp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        alp.setMargins(0, dp(10), 0, 0);
        root.addView(autoTv, alp);
        autoTv.setOnClickListener(v -> pickBootImage());

        // ---- channel card ----
        LinearLayout card2 = makeCard();
        LinearLayout.LayoutParams c2lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        c2lp.setMargins(0, dp(10), 0, 0);
        root.addView(card2, c2lp);

        TextView chLab = new TextView(this);
        chLab.setText("通道");
        chLab.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        chLab.setLetterSpacing(0.08f);
        chLab.setTextColor(0x996E3A51);
        card2.addView(chLab);

        LinearLayout modeRow = new LinearLayout(this);
        modeRow.setOrientation(LinearLayout.HORIZONTAL);
        chipShizuku = makeChip("Shizuku");
        chipAdb = makeChip("无线调试");
        LinearLayout.LayoutParams ml1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        ml1.setMargins(0, dp(8), dp(5), 0);
        LinearLayout.LayoutParams ml2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        ml2.setMargins(dp(5), dp(8), 0, 0);
        modeRow.addView(chipShizuku, ml1);
        modeRow.addView(chipAdb, ml2);
        card2.addView(modeRow);
        chipShizuku.setOnClickListener(v -> selectMode("shizuku"));
        chipAdb.setOnClickListener(v -> selectMode("adb"));
        styleChips();

        note = new TextView(this);
        note.setTextColor(0xAA6E3A51);
        note.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        note.setGravity(Gravity.CENTER);
        note.setPadding(0, dp(6), 0, 0);
        card2.addView(note);
        updateNote();

        startBtn = new TextView(this);
        startBtn.setText("开 始");
        startBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 25);
        startBtn.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        startBtn.setTextColor(C_DEEP);
        startBtn.setGravity(Gravity.CENTER);
        startBtn.setPadding(0, dp(15), 0, dp(15));
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        slp.setMargins(0, dp(12), 0, dp(10));
        card2.addView(startBtn, slp);
        startBtn.setOnClickListener(v -> onStartClick());
        startVa = ValueAnimator.ofFloat(0f, 1f);
        startVa.setDuration(1300);
        startVa.setRepeatCount(ValueAnimator.INFINITE);
        startVa.setRepeatMode(ValueAnimator.REVERSE);
        final ArgbEvaluator ev = new ArgbEvaluator();
        startVa.addUpdateListener(a -> {
            if (runState != ST_IDLE) return;
            float f = (Float) a.getAnimatedValue();
            int c = (Integer) ev.evaluate(f, 0xFFEFB3C6, 0xFFFBD9E5);
            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(dp(30));
            bg.setColor(c);
            startBtn.setBackground(bg);
        });
        startVa.start();

        progText = new TextView(this);
        progText.setText("步骤 0/" + progTotal);
        progText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        progText.setTextColor(0xAA6E3A51);
        card2.addView(progText);
        progBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progBar.setMax(progTotal);
        progBar.setProgress(0);
        progBar.setProgressTintList(ColorStateList.valueOf(C_DEEP));
        progBar.setProgressBackgroundTintList(ColorStateList.valueOf(0xFFF1E1E8));
        LinearLayout.LayoutParams pblp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(6));
        pblp.setMargins(0, dp(4), 0, 0);
        card2.addView(progBar, pblp);

        // ---- log card ----
        LinearLayout termBox = new LinearLayout(this);
        termBox.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable tbg = new GradientDrawable();
        tbg.setColor(C_TERM_BG);
        tbg.setCornerRadius(dp(20));
        termBox.setBackground(tbg);
        termBox.setPadding(dp(14), dp(10), dp(14), dp(10));
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(330));
        tlp.setMargins(0, dp(10), 0, 0);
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
        termHead.addView(new View(this), new LinearLayout.LayoutParams(0, 1, 1f));
        TextView clr = new TextView(this);
        clr.setText("清空");
        clr.setTextColor(C_TERM_DIM);
        clr.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        clr.setPadding(dp(8), dp(2), dp(2), dp(2));
        clr.setOnClickListener(v -> { if (!busy) { lines.clear(); renderTerm(); } });
        termHead.addView(clr);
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
        try { detectProfile(); } catch (Throwable ignored) {}
        refresh();
        setRunState(ST_IDLE);
        detectRoot();
    }

    // ---------- UI helpers ----------
    private LinearLayout makeCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(0xFFFFFFFF);
        bg.setCornerRadius(dp(22));
        bg.setStroke(dp(1), 0x146E3A51);
        card.setBackground(bg);
        card.setPadding(dp(16), dp(12), dp(16), dp(12));
        card.setElevation(dp(2));
        return card;
    }

    private void addStatRow(LinearLayout card, String label, TextView value, boolean last) {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setGravity(Gravity.CENTER_VERTICAL);
        r.setPadding(0, dp(6), 0, dp(6));
        TextView l = new TextView(this);
        l.setText(label);
        l.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        l.setTextColor(0x996E3A51);
        r.addView(l, new LinearLayout.LayoutParams(dp(56), ViewGroup.LayoutParams.WRAP_CONTENT));
        value.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        value.setTextColor(C_DEEP);
        value.setGravity(Gravity.END);
        r.addView(value, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        card.addView(r);
        if (!last) {
            View d = new View(this);
            d.setBackgroundColor(0x0F6E3A51);
            card.addView(d, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, dp(0.5f))));
        }
    }

    private void updateStatusPill() {
        if (statusPill == null) return;
        String t; int bg; int fg;
        if (busy) { t = "● 进行中"; bg = 0xFFF7DCE8; fg = C_DEEP; }
        else if (runState == ST_SUCCESS) { t = "● 完成"; bg = 0xFFDFF3E8; fg = 0xFF1E5C45; }
        else if (runState == ST_FAIL) { t = "● 未完成"; bg = 0xFFFBE3E3; fg = 0xFF8A2E2E; }
        else if (rootState.contains("已 Root")) { t = "● 已 Root"; bg = 0xFFDFF3E8; fg = 0xFF1E5C45; }
        else { t = "● 待机"; bg = 0xFFF3E7EC; fg = C_DEEP; }
        statusPill.setText(t);
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(dp(20));
        g.setColor(bg);
        statusPill.setBackground(g);
        statusPill.setTextColor(fg);
    }

    private void setRunState(final int st) {
        runState = st;
        h.post(() -> {
            if (startBtn == null) return;
            if (st == ST_IDLE) {
                startBtn.setText("开 始");
                startBtn.setTextColor(C_DEEP);
            } else {
                GradientDrawable g = new GradientDrawable();
                g.setCornerRadius(dp(30));
                if (st == ST_RUNNING) { g.setColor(0xFFC79CB2); startBtn.setText("运行中…"); startBtn.setTextColor(0xFFFDF6F9); }
                else if (st == ST_SUCCESS) { g.setColor(0xFF9FD9BF); startBtn.setText("✓ 已完成"); startBtn.setTextColor(0xFF1E5C45); }
                else if (st == ST_FAIL) { g.setColor(0xFFF3C0C0); startBtn.setText("重试"); startBtn.setTextColor(0xFF8A2E2E); }
                else { g.setColor(0xFFEADFE4); startBtn.setText("开 始"); startBtn.setTextColor(0xFFA8909C); }
                startBtn.setBackground(g);
            }
            updateStatusPill();
        });
    }

    private void setProgressTotal(final int total) {
        progTotal = total;
        h.post(() -> {
            if (progBar != null) { progBar.setMax(total); progBar.setProgress(Math.min(stepNo, total)); }
            if (progText != null) progText.setText("步骤 " + Math.min(stepNo, total) + "/" + total);
        });
    }

    private void setProgressCur(final int cur, final String label) {
        h.post(() -> {
            if (progBar != null) progBar.setProgress(cur);
            if (progText != null) progText.setText(label != null ? label : ("步骤 " + cur + "/" + progTotal));
        });
    }

    private void setRootState(final String s) {
        rootState = s;
        h.post(() -> { if (rootTv != null) rootTv.setText(s); updateStatusPill(); });
    }

    private void detectRoot() {
        new Thread(() -> {
            try {
                String s = "";
                try {
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    InputStream in = new java.io.FileInputStream("/proc/modules");
                    byte[] b = new byte[65536]; int n;
                    while ((n = in.read(b)) > 0) bos.write(b, 0, n);
                    in.close();
                    s = new String(bos.toByteArray(), StandardCharsets.UTF_8);
                } catch (Throwable ignored) {}
                if (!s.isEmpty()) {
                    setRootState(s.contains("kernelsu") ? "已 Root（kernelsu 已载）" : "未 Root");
                    return;
                }
                try {
                    if (Shizuku.pingBinder() && Shizuku.checkSelfPermission() == 0) {
                        Res r = sh("su -c id 2>&1");
                        setRootState(r.out != null && r.out.contains("uid=0") ? "已 Root（su 可用）" : "未 Root");
                        return;
                    }
                } catch (Throwable ignored) {}
                setRootState("未知（Shizuku 未就绪）");
            } catch (Throwable t) { setRootState("未知"); }
        }).start();
    }

    // ---------- device profile detection ----------
    private String devProfileInfo = "";
    private String profileId = "";
    private boolean profileMatched = false;

    private static String jstr(String json, String key) {
        String pat = "\"" + key + "\"";
        int i = json.indexOf(pat);
        if (i < 0) return "";
        i = json.indexOf(':', i + pat.length());
        if (i < 0) return "";
        i++;
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) i++;
        if (i >= json.length() || json.charAt(i) != '"') return "";
        StringBuilder sb = new StringBuilder();
        i++;
        while (i < json.length()) {
            char c = json.charAt(i);
            if (c == '\\' && i + 1 < json.length()) { sb.append(json.charAt(i + 1)); i += 2; continue; }
            if (c == '"') break;
            sb.append(c); i++;
        }
        return sb.toString();
    }

    private static boolean jbool(String json, String key) {
        String pat = "\"" + key + "\"";
        int i = json.indexOf(pat);
        if (i < 0) return false;
        i = json.indexOf(':', i + pat.length());
        if (i < 0) return false;
        i++;
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) i++;
        return json.startsWith("true", i);
    }

    private String readProcVersion() {
        try {
            java.io.FileInputStream fis = new java.io.FileInputStream("/proc/version");
            byte[] b = new byte[2048]; int n = fis.read(b); fis.close();
            if (n <= 0) return "";
            return new String(b, 0, n, StandardCharsets.UTF_8).trim();
        } catch (Throwable t) { return ""; }
    }

    private void detectProfile() {
        String model = String.valueOf(Build.MODEL);
        String dev = String.valueOf(Build.DEVICE);
        String fp = String.valueOf(Build.FINGERPRINT);
        String disp = String.valueOf(Build.DISPLAY);
        String rel = String.valueOf(Build.VERSION.RELEASE);
        String osv = String.valueOf(System.getProperty("os.version"));
        String ver = readProcVersion();
        String bestLabel = ""; String bestId = ""; boolean bestVerified = false; int bestScore = 0;
        try {
            String[] names = getAssets().list("devices");
            if (names != null) for (String fn : names) {
                if (!fn.endsWith(".json")) continue;
                String js;
                try {
                    InputStream is = getAssets().open("devices/" + fn);
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    byte[] buf = new byte[4096]; int n;
                    while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
                    is.close();
                    js = new String(bos.toByteArray(), StandardCharsets.UTF_8);
                } catch (Throwable t) { continue; }
                String pver = jstr(js, "version");
                String pf = jstr(js, "fingerprint");
                String prel = jstr(js, "release");
                String pmodel = jstr(js, "model");
                String pdev = jstr(js, "device");
                String plabel = jstr(js, "label");
                int score = 0;
                if (!pver.isEmpty() && ver.equals(pver)) score = 100;
                else if (!pf.isEmpty() && fp.equals(pf)) score = 90;
                else if (!prel.isEmpty() && prel.equals(osv) && !pmodel.isEmpty() && pmodel.equals(model)) score = 70;
                else if (!prel.isEmpty() && prel.equals(osv) && !pdev.isEmpty() && pdev.equals(dev)) score = 60;
                if (score > bestScore) { bestScore = score; bestLabel = plabel; bestId = jstr(js, "id"); bestVerified = jbool(js, "verified"); }
            }
        } catch (Throwable ignored) {}
        StringBuilder info = new StringBuilder();
        info.append("model=").append(model).append('\n');
        info.append("device=").append(dev).append('\n');
        info.append("release=").append(rel).append('\n');
        info.append("display=").append(disp).append('\n');
        info.append("fingerprint=").append(fp).append('\n');
        info.append("uname=").append(osv).append('\n');
        info.append("proc_version=").append(ver).append('\n');
        profileMatched = bestScore >= 60;
        profileId = profileMatched ? bestId : "";
        if (profileMatched) {
            info.append("profile=").append(bestId).append(bestVerified ? "" : " (static only)");
            devProfileInfo = info.toString();
            profileTv.setText(bestLabel + (bestVerified ? " · 已实测" : " · 未实测"));
            appendPlain("机型探测: 已适配 " + bestLabel + " (" + model + " · " + osv + ")");
        } else {
            info.append("profile=(none)");
            devProfileInfo = info.toString();
            profileTv.setText(model + " · 未适配");
            appendPlain("机型探测: 未适配 " + model + " | " + dev + " | " + osv + " | " + fp);
        }
        try { refresh(); } catch (Throwable ignored) {}
    }

    private void showDeviceInfo() {
        final String info = devProfileInfo;
        new AlertDialog.Builder(this)
                .setTitle("机型探测")
                .setMessage(info)
                .setPositiveButton("复制", (d, w) -> {
                    try {
                        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                        cm.setPrimaryClip(ClipData.newPlainText("device", info));
                        appendPlain("[device] 信息已复制到剪贴板");
                    } catch (Throwable t) { appendPlain("[device] 复制失败: " + t); }
                })
                .setNeutralButton("导出", (d, w) -> {
                    try {
                        File f = new File(getFilesDir(), "device_profile.txt");
                        FileOutputStream fo = new FileOutputStream(f, false);
                        fo.write(info.getBytes(StandardCharsets.UTF_8));
                        fo.close();
                        appendPlain("[device] 已导出 " + f.getAbsolutePath());
                    } catch (Throwable t) { appendPlain("[device] 导出失败: " + t); }
                })
                .setNegativeButton("关闭", null)
                .show();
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

    private static int lineColor(String l) {
        if (l == null) return C_TERM_FG;
        if (l.contains("✗") || l.contains("ERR") || l.contains("失败") || l.contains("[!]") || l.contains("异常")) return 0xFFFF9E9E;
        if (l.contains("✓") || l.contains("all done") || l.contains("已 root") || l.contains("已保存") || l.contains("已复制")) return 0xFF9FE0BE;
        if (l.contains("…") || l.contains("...")) return 0xFFD8C6D2;
        if (l.startsWith("[shizuku]")) return 0xFFA9C8E8;
        if (l.contains("autoport")) return 0xFFC8B9F0;
        return C_TERM_FG;
    }
    private void renderTerm() {
        final SpannableStringBuilder sb = new SpannableStringBuilder();
        final String[] arr;
        synchronized (lines) { arr = lines.toArray(new String[0]); }
        for (int i = 0; i < arr.length; i++) {
            String l = arr[i];
            int st = sb.length();
            sb.append(l);
            int c = lineColor(l);
            if (c != C_TERM_FG) sb.setSpan(new ForegroundColorSpan(c), st, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            if (i < arr.length - 1) sb.append('\n');
        }
        h.post(() -> { term.setText(sb); termScroll.post(() -> termScroll.fullScroll(View.FOCUS_DOWN)); });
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
        setProgressCur(stepNo, null);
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
        boolean ready = false;
        try {
            if (!Shizuku.pingBinder()) {
                lastBinderOk = false;
                status.setText("未运行 · 点此查看怎么启动 ▸");
            } else {
                lastBinderOk = true;
                int perm = Shizuku.checkSelfPermission();
                if (perm == 0) { ready = true; status.setText("运行中 · 已授权"); }
                else status.setText("运行中 · 未授权（点此授权）");
            }
        } catch (Throwable t) { status.setText("不可用 · 点此查看怎么启动 ▸"); }
        try {
            if (!busy && (runState == ST_IDLE || runState == ST_DISABLED)) {
                setRunState((ready && profileMatched) ? ST_IDLE : ST_DISABLED);
            }
        } catch (Throwable ignored) {}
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

    private String[] payloadNames() {
        if ("peat00".equals(profileId)) return new String[]{
                "bpfread_abs", "keyadd", "test_cert.der", "g4k249_peat00",
                "kernelsu21v-peat00-signed.ko", "launch_probe151_peat00.sh", "profile-peat00.json"};
        return new String[]{
                "bpfread_abs", "keyadd", "test_cert.der", "g4k250",
                "kernelsu22v-signed.ko", "launch_probe156.sh", "profile-peam00.json"};
    }

    private String assetPathFor(String name) {
        if (name.equals("bpfread_abs") || name.equals("keyadd") || name.equals("test_cert.der")) return name;
        return "payloads/" + ("peat00".equals(profileId) ? "peat00" : "peam00") + "/" + name;
    }

    private String g4Name() { return "peat00".equals(profileId) ? "g4k249_peat00" : "g4k250"; }

    private String launchScriptName() { return "peat00".equals(profileId) ? "launch_probe151_peat00.sh" : "launch_probe156.sh"; }

    private String probeOutName() { return "peat00".equals(profileId) ? "probe151p.out" : "probe156.out"; }

    private int deployAll() throws Exception {
        int ok = 0;
        sh("mkdir -p " + DIR);
        String[] pay = payloadNames();
        for (String n : pay) {
            byte[] data = readAsset(assetPathFor(n));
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
        sh("cd " + DIR + " && chmod 755 " + g4Name() + " bpfread_abs keyadd " + launchScriptName() + " && chmod 644 test_cert.der *.ko profile-*.json 2>/dev/null; true");
        return ok;
    }

    private String launchPoll(String boot0, int stepIdx) throws Exception {
        Res lr = sh("cd " + DIR + " && sh " + launchScriptName() + " 2>&1");
        for (int k = 0; k < 30; k++) {
            Thread.sleep(5000);
            stepTick(stepIdx, "窗口链/轮询", ((k + 1) * 5) + "s");
            String b1 = sh("cat /proc/sys/kernel/random/boot_id 2>/dev/null").out.trim();
            if (b1.isEmpty() || !b1.equals(boot0)) return "设备崩溃重启（boot_id 变了）";
            String ad = sh("grep -c 'all done' " + DIR + "/" + probeOutName() + " 2>/dev/null").out.trim();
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
            // 管理器若在 kernelsu 装载前就活着，进程不会重新走 setresuid → 拿不到 [ksu_driver] fd，
            // 界面会显示「未安装」。先 force-stop 再冷启动，强制它走一次 setuid_hook 安装 fd。
            sh("am force-stop com.sukisu.nova 2>/dev/null; true");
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
        if (!profileMatched) {
            appendPlain("[!] 未适配机型：" + Build.MODEL + " · " + System.getProperty("os.version") + "，点「机型探测」可导出信息");
            return;
        }
        busy = true;
        setRunState(ST_RUNNING);
        new Thread(this::runE2E).start();
    }

    private void runE2E() {
        try {
            try { new File(getFilesDir(), "inflight").createNewFile(); } catch (Throwable ignored) {}
            stepNo = 0; lines.clear(); renderTerm();
            setProgressTotal(6); setProgressCur(0, "步骤 0/6");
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

            // 已 root（kernelsu 已载）时跳过 deploy/warm/窗口链，直接 su 验证 → 开管理器
            boolean ksuLoaded = false;
            try {
                Res km = sh("grep -c kernelsu /proc/modules 2>/dev/null");
                String kmo = km.out == null ? "" : km.out.trim();
                ksuLoaded = !kmo.isEmpty() && !kmo.equals("0");
            } catch (Throwable ignored) {}
            if (ksuLoaded) {
                stepSet(s1, "检查环境", "✓", "boot=" + shortBoot(boot0) + " · kernelsu 已载");
                setProgressTotal(3);
                setRootState("已 Root（kernelsu 已载）");
                try { refresh(); } catch (Throwable ignored) {}
                appendPlain("[已 root] kernelsu 已载，跳过部署/窗口链");
                int sA = stepAdd("su 验证");
                Res su0 = sh("su -c id 2>&1");
                boolean ok0 = su0.out.contains("uid=0");
                stepSet(sA, "su 验证", ok0 ? "✓" : "✗", ok0 ? "uid=0 · 已 root" : su0.out);
                if (!ok0) return;
                int sB = stepAdd("打开 SukiSU");
                boolean mo0 = openManagerNow();
                stepSet(sB, "打开 SukiSU", mo0 ? "✓" : "✗", mo0 ? "" : "resolve/am start 失败");
                setProgressCur(3, "完成 · 3/3");
                return;
            }

            if (!profileMatched) {
                stepSet(s1, "检查环境", "✗", "未适配机型：" + Build.MODEL + " · " + System.getProperty("os.version"));
                appendPlain("[!] 未适配机型，停止（不部署）");
                return;
            }
            int s2 = stepAdd("部署 payload");
            try {
                int wantN = payloadNames().length;
                int ok = deployAll();
                stepSet(s2, "部署 payload", ok >= wantN ? "✓" : "✗", ok + "/" + wantN);
                if (ok < wantN) return;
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
            setRootState("已 Root（su 可用）");

            int s6 = stepAdd("打开 SukiSU");
            boolean mo = openManagerNow();
            stepSet(s6, "打开 SukiSU", mo ? "✓" : "✗", mo ? "" : "resolve/am start 失败");
            setProgressCur(6, "完成 · 6/6");
        } catch (Throwable t) {
            appendPlain("[!] 流程异常: " + t);
        } finally {
            busy = false;
            boolean fail = false, succ = false;
            synchronized (lines) {
                for (String l : lines) {
                    if (l.contains("✗")) fail = true;
                    if (l.contains("[!]") && !l.contains("上次流程")) fail = true;
                    if (l.contains("✓")) succ = true;
                }
            }
            setRunState(fail ? ST_FAIL : (succ ? ST_SUCCESS : ST_FAIL));
            updateStatusPill();
            try { new File(getFilesDir(), "inflight").delete(); } catch (Throwable ignored) {}
        }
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
            try { log("deploy ok=" + deployAll() + "/" + payloadNames().length); }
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
            try { log("probe tail:\n" + sh("tail -n 15 " + DIR + "/" + probeOutName() + " 2>/dev/null").out); }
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
                else log("probe tail:\n" + sh("tail -n 12 " + DIR + "/" + probeOutName() + " 2>/dev/null").out);
            } catch (Throwable t) { log("chain ERR: " + t); }
        }).start();
    }

    // ---------- 自选 boot.img 自动适配（自动产 target 常量，纯离线） ----------
    private void pickBootImage() {
        try {
            Intent it = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            it.addCategory(Intent.CATEGORY_OPENABLE);
            it.setType("*/*");
            startActivityForResult(it, REQ_BOOT);
        } catch (Throwable t) { log("autoport 打开选择器失败: " + t); }
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_BOOT && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final Uri uri = data.getData();
            new Thread(() -> {
                try {
                    long size = -1;
                    try (android.os.ParcelFileDescriptor pfd = getContentResolver().openFileDescriptor(uri, "r")) {
                        if (pfd != null) size = pfd.getStatSize();
                    } catch (Throwable ignored) {}
                    log("autoport: 文件 " + (size >= 0 ? size : "?") + " 字节，流式读取中…");
                    byte[] img = BootImg.extractKernel(() -> {
                        InputStream s = getContentResolver().openInputStream(uri);
                        if (s == null) throw new java.io.IOException("无法打开输入流");
                        return s;
                    }, size);
                    runAutoTarget(img);
                } catch (OutOfMemoryError oom) {
                    log("autoport ERR: 镜像太大，内存不足");
                    h.post(() -> new AlertDialog.Builder(this)
                            .setTitle("自动适配失败").setMessage("镜像太大，内存不足")
                            .setPositiveButton("关闭", null).show());
                } catch (Throwable t) { log("autoport ERR: " + t); }
            }).start();
        }
    }

    private void runAutoTarget(byte[] img) {
        try {
            long t0 = System.currentTimeMillis();
            log("autoport: 内核镜像 " + img.length + " 字节，解析 kallsyms…");
            Kallsyms ks = Kallsyms.parse(img);
            String release = ks.versionNumber;
            try {
                String v = ks.versionString;
                int p = v.indexOf("Linux version ");
                if (p >= 0) {
                    int s = p + "Linux version ".length();
                    int e = s;
                    while (e < v.length() && !Character.isWhitespace(v.charAt(e))) e++;
                    if (e > s) release = v.substring(s, e);
                }
            } catch (Throwable ignored) {}
            AutoTarget.Result r = AutoTarget.derive(img, ks, release);
            if (!r.supported) {
                final String umsg = AutoTarget.unsupportedMessage(release) + "\n\n"
                        + "内核 release: " + release + "\n\n未生成 target 文件。";
                log("autoport: 不支持的 release=" + release + "（仅支持 4.14 内核）");
                h.post(() -> new AlertDialog.Builder(this)
                        .setTitle("不支持的机型")
                        .setMessage(umsg)
                        .setPositiveButton("关闭", null).show());
                return;
            }
            String json = AutoTarget.toJson(r);
            String hdr = AutoTarget.toHeader(r, release);
            long ms = System.currentTimeMillis() - t0;
            log("autoport: release=" + release + " syms=" + ks.numSyms + " derived=" + r.derived.size()
                    + " unknown=" + r.unknown.size() + " 用时 " + ms + "ms");
            if (!r.unknown.isEmpty()) log("autoport: 无法推导: " + r.unknown);

            File dir = new File(getFilesDir(), "autoport");
            if (!dir.exists()) dir.mkdirs();
            File fj = new File(dir, "target-autogen.json");
            File fh = new File(dir, "target-autogen.h");
            FileOutputStream fo = new FileOutputStream(fj); fo.write(json.getBytes(StandardCharsets.UTF_8)); fo.close();
            fo = new FileOutputStream(fh); fo.write(hdr.getBytes(StandardCharsets.UTF_8)); fo.close();

            StringBuilder sb = new StringBuilder();
            sb.append("内核 release: ").append(release).append('\n');
            sb.append("符号数: ").append(ks.numSyms).append('\n');
            sb.append("image_base: 0x").append(Long.toHexString(r.base)).append('\n');
            sb.append("stext: 0x").append(Long.toHexString(r.stext)).append('\n');
            sb.append("可推导: ").append(r.derived.size()).append(" 项\n");
            if (r.unknown.isEmpty()) sb.append("无法推导: 无\n");
            else sb.append("无法推导: ").append(r.unknown).append('\n');
            sb.append("\n已保存:\n").append(fj.getAbsolutePath()).append('\n').append(fh.getAbsolutePath());
            final String msg = sb.toString();
            final String js = json;
            h.post(() -> {
                new AlertDialog.Builder(this)
                        .setTitle("自动适配结果")
                        .setMessage(msg)
                        .setPositiveButton("复制 JSON", (d, w) -> {
                            try {
                                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                                cm.setPrimaryClip(ClipData.newPlainText("target-autogen", js));
                                log("autoport: JSON 已复制到剪贴板");
                            } catch (Throwable t) { log("autoport 复制失败: " + t); }
                        })
                        .setNeutralButton("看 JSON", (d, w) -> new AlertDialog.Builder(this)
                                .setTitle("target-autogen.json").setMessage(js)
                                .setPositiveButton("关闭", null).show())
                        .setNegativeButton("关闭", null).show();
            });
        } catch (OutOfMemoryError oom) {
            log("autoport ERR: 镜像太大，内存不足");
            h.post(() -> new AlertDialog.Builder(this)
                    .setTitle("自动适配失败").setMessage("镜像太大，内存不足")
                    .setPositiveButton("关闭", null).show());
        } catch (Throwable t) {
            final String err = String.valueOf(t);
            log("autoport ERR: " + err);
            h.post(() -> new AlertDialog.Builder(this)
                    .setTitle("自动适配失败").setMessage(err)
                    .setPositiveButton("关闭", null).show());
        }
    }

    private void showDebug() {
        String[] names = {"刷新 Shizuku 状态", "请求 Shizuku 权限", "跑 id + attr", "部署 payload", "warm",
                "启动窗口链+轮询", "su -c id 验证", "重新跑一键流程", "看 probe 输出尾部", "测试 stdin pipe", "打开 SukiSU 管理器",
                "自选 boot.img 自动适配"};
        Runnable[] rs = {this::refresh, this::requestPerm, this::runId, this::deploy, this::warm,
                this::launchAndPoll, this::suCheck, this::onStartClick, this::tailProbe, this::testPipe, this::openManagerBtn,
                this::pickBootImage};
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
