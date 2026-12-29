package com.ksuadapt.lspriv;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import rikka.shizuku.Shizuku;

/**
 * 界面层：外观参考原版 LSPrivilege App（浅灰白底 / 大标题 / 薄荷绿状态卡 / 白色信息卡 / 底部蓝色「执行」）。
 * 状态机在 RetryService（前台服务）里；这里只读 SharedPreferences + 本地日志文件，保留开始/停止、常亮、权限请求、日志数据源。
 * 日志默认收起在「运行详情」对话框里，只有对话框显示时才刷新日志 TextView。
 */
public class MainActivity extends Activity {
    private static final int REQ_PERM = 100;
    private static final int REQ_NOTIF = 101;
    private static final int REQ_BOOT = 102; // autoport：系统文件选择器选 boot.img / raw Image / gz

    // ---- 配色（源码 LSPrivilegeUI.kt 的 Color(0x...) / dp / sp + Miuix 0.9.4 lightColorScheme 默认值） ----
    private static final int C_BG = 0xFFF7F7F7;            // Miuix surface（Scaffold 默认 containerColor）
    private static final int C_CARD = 0xFFFFFFFF;          // Miuix surfaceContainer（CardDefaults.defaultColors）
    private static final int C_TEXT = 0xFF000000;          // onSurface / onBackground / onSurfaceContainer
    private static final int C_TEXT_SUMMARY = 0x99000000;  // onSurfaceVariantSummary（控制行小字）
    private static final int C_TEXT_VALUE = 0xAD000000;    // onSurface.copy(alpha = 0.68f)（设备值）
    private static final int C_ARROW = 0xFF8C93B0;         // onBackgroundVariant
    private static final int C_BLUE = 0xFF3482FF;          // Miuix primary（textButtonColorsPrimary）
    private static final int C_STOP = 0xFF5F6368;          // 运行中「停止重试」按钮（我们的映射，非原版）
    private static final int C_GREEN_BG = 0xFFDFFAE4, C_GREEN_FG = 0xFF36D167;    // ready 分支（LSPrivilegeUI.kt L999/L1073）
    private static final int C_ORANGE_BG = 0xFFFFF0DB, C_ORANGE_FG = 0xFFF72727;  // else 分支 + ErrorOutline（L1015/L1075）
    private static final int C_RED_BG = 0xFFFFE0E0, C_RED_FG = 0xFFE53935;        // dirtyReboot 分支（L979/L1071）
    private static final int C_MISSING_BG = 0xFFFDF6F4, C_MISSING_FG = 0xFFF5A623; // errorContainer（Miuix light）+ RemoveCircleOutline（L1074）
    private static final int C_BLUE_BG = 0xFFDCEEFF, C_BLUE_FG = 0xFF2196F3;      // generic 分支（L989/L1072）
    private static final int C_SWITCH_ON = 0xFF3482FF, C_SWITCH_OFF = 0xFFE6E6E6;
    private static final int C_LOG_BG = 0xFF0B1220;        // LogPanel 背景（L1239）
    private static final int C_LOG_FG = 0xFFD1D5DB;        // LogPanel 默认行色（L1269）

    // 内核版本前缀 → profile 文件名（可扩展 map；目前只有 4.14.186+ ↔ profile.bin）
    private static final Map<String, String> KERNEL_PROFILE_MAP = new LinkedHashMap<String, String>();
    static {
        KERNEL_PROFILE_MAP.put("4.14.186", "profile.bin");
    }

    private final Handler h = new Handler(Looper.getMainLooper());
    private Prefs prefs;

    // 主屏控件
    private FrameLayout statusCard;
    private TextView tvStatusTitle, tvStatusSummary;
    private BadgeView badge;
    private TextView tvDeviceVal, tvSocVal, tvKernelVal;
    private Switch swAuto, swAntiBlack;
    private TextView tvShizukuStatus;
    private TextView tvMgrSummary;
    private TextView tvCpuValue;
    private TextView tvStrategyValue;
    private TextView tvActModeValue;
    private volatile boolean mgrChecking = false;
    private long lastMgrCheckMs = 0;
    private String mgrSummary = null;
    private TextView btnRun;
    private boolean suppressSwitch = false;

    // 运行详情对话框（默认收起，不在主屏）
    private AlertDialog logDialog;
    private TextView tvAdvState, tvAdvAttempt, tvAdvPick, tvAdvBoot, tvAdvConfig, tvAdvConfirm, tvLog;
    private ScrollView logScroll;
    private int lastLogHash = 0;

    private final Runnable tick = new Runnable() {
        @Override public void run() {
            try { refreshUi(); } catch (Throwable ignored) {}
            h.postDelayed(this, 1000);
        }
    };

    private final Shizuku.OnBinderReceivedListener binderListener = new Shizuku.OnBinderReceivedListener() {
        @Override public void onBinderReceived() {
            h.post(new Runnable() { @Override public void run() { refreshUi(); } });
        }
    };
    private final Shizuku.OnBinderDeadListener deadListener = new Shizuku.OnBinderDeadListener() {
        @Override public void onBinderDead() {
            h.post(new Runnable() { @Override public void run() { refreshUi(); } });
        }
    };
    private final Shizuku.OnRequestPermissionResultListener permListener =
            new Shizuku.OnRequestPermissionResultListener() {
                @Override public void onRequestPermissionResult(int requestCode, int grantResult) {
                    EventLog.append(MainActivity.this, "[shizuku] 授权结果 code=" + requestCode + " grant=" + grantResult);
                    h.post(new Runnable() { @Override public void run() { refreshUi(); } });
                }
            };

    private int dp(float v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }

    // ---------------------------------------------------------------- 状态图标（圆环 + 对勾/叹号）

    private static class BadgeView extends View {
        static final int TYPE_CHECK = 0;
        static final int TYPE_WARN = 1;
        private int color = C_GREEN_FG;
        private int type = TYPE_CHECK;
        private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);

        BadgeView(Context c) { super(c); }

        void set(int color, int type) {
            if (this.color == color && this.type == type) return;
            this.color = color;
            this.type = type;
            invalidate();
        }

        @Override protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float w = getWidth(), h = getHeight();
            if (w <= 0 || h <= 0) return;
            float stroke = Math.min(w, h) * 0.085f;
            p.setColor(color);
            p.setStyle(Paint.Style.STROKE);
            p.setStrokeWidth(stroke);
            p.setStrokeCap(Paint.Cap.ROUND);
            p.setStrokeJoin(Paint.Join.ROUND);
            float cx = w / 2f, cy = h / 2f;
            float r = Math.min(w, h) / 2f - stroke * 0.9f;
            canvas.drawCircle(cx, cy, r, p);
            if (type == TYPE_CHECK) {
                Path path = new Path();
                path.moveTo(cx - r * 0.48f, cy + r * 0.04f);
                path.lineTo(cx - r * 0.12f, cy + r * 0.40f);
                path.lineTo(cx + r * 0.50f, cy - r * 0.34f);
                canvas.drawPath(path, p);
            } else {
                canvas.drawLine(cx, cy - r * 0.50f, cx, cy + r * 0.10f, p);
                p.setStyle(Paint.Style.FILL);
                canvas.drawCircle(cx, cy + r * 0.42f, stroke * 0.62f, p);
            }
        }
    }

    // ---------------------------------------------------------------- onCreate / 构建界面

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = new Prefs(this);
        getWindow().setStatusBarColor(C_BG);
        getWindow().setNavigationBarColor(C_BG);
        getWindow().getDecorView().setSystemUiVisibility(
                View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);

        // 整体：上方可滚动内容 + 底部固定按钮区
        LinearLayout screen = new LinearLayout(this);
        screen.setOrientation(LinearLayout.VERTICAL);
        screen.setBackgroundColor(C_BG);

        ScrollView rootSv = new ScrollView(this);
        rootSv.setFillViewport(true);
        rootSv.setBackgroundColor(C_BG);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setBackgroundColor(C_BG);
        int screenWdp = getResources().getConfiguration().screenWidthDp;
        int horizPad = Math.max(12, (screenWdp - 800) / 2); // pageContentPadding：((windowWidth-800dp)/2).coerceAtLeast(12dp)
        col.setPadding(dp(horizPad), dp(8), dp(horizPad), dp(12)); // top = 8.dp，bottom = 12.dp

        // ---- 大标题（左对齐，原版 TopAppBar 大标题样式） ----
        TextView title = new TextView(this);
        title.setText("TideRoot");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 32);
        title.setTextColor(C_TEXT);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        title.setPadding(dp(14), dp(16), dp(14), dp(14));
        col.addView(title);

        // ---- 状态大卡片（圆角 24dp，薄荷绿底，左侧两行文字 + 右侧大对勾） ----
        statusCard = new FrameLayout(this);
        statusCard.setBackground(roundRect(C_GREEN_BG, 16)); // CardDefaults.CornerRadius = 16.dp
        statusCard.setMinimumHeight(dp(110));
        statusCard.setClipChildren(true);
        statusCard.setOnClickListener(v -> onStatusCardClick());
        LinearLayout stTexts = new LinearLayout(this);
        stTexts.setOrientation(LinearLayout.VERTICAL);
        stTexts.setPadding(dp(16), dp(14), dp(110), dp(14));
        tvStatusTitle = new TextView(this);
        tvStatusTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        tvStatusTitle.setTextColor(C_TEXT);
        tvStatusTitle.setTypeface(Typeface.create(Typeface.DEFAULT, 600, false)); // SemiBold
        stTexts.addView(tvStatusTitle);
        tvStatusSummary = new TextView(this);
        tvStatusSummary.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        tvStatusSummary.setTextColor(C_TEXT);
        LinearLayout.LayoutParams stlp2 = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        stlp2.topMargin = dp(1);
        stTexts.addView(tvStatusSummary, stlp2);
        statusCard.addView(stTexts, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        badge = new BadgeView(this);
        FrameLayout.LayoutParams blp = new FrameLayout.LayoutParams(dp(112), dp(112));
        blp.gravity = Gravity.BOTTOM | Gravity.END;
        blp.rightMargin = -dp(27);   // offset(x = 27.dp)
        blp.bottomMargin = -dp(31);  // offset(y = 31.dp)
        statusCard.addView(badge, blp);
        LinearLayout.LayoutParams sclp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        col.addView(statusCard, sclp);

        // ---- 设备信息白卡 ----
        LinearLayout devCard = makeCard();
        LinearLayout.LayoutParams devLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        devLp.topMargin = dp(12);
        col.addView(devCard, devLp);
        tvDeviceVal = addDeviceItem(devCard, "设备", "", true);
        tvSocVal = addDeviceItem(devCard, "芯片", "", false);
        tvKernelVal = addDeviceItem(devCard, "内核", "", false);

        // ---- 设置白卡（行式：左标题+小字，右控件/值/›） ----
        LinearLayout setCard = makeCard();
        setCard.setPadding(0, 0, 0, 0);
        LinearLayout.LayoutParams setLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        setLp.topMargin = dp(12);
        col.addView(setCard, setLp);

        // 根管理器 ›（通用：SukiSU-Nova/KernelSU/KernelSU Next/Magisk/APatch/Kitsune；副标题动态显示检测结果）
        TextView arrowMgr = makeArrow();
        LinearLayout rowMgr = addSettingRow(setCard, "根管理器", "自动（推荐）", arrowMgr);
        tvMgrSummary = (TextView) rowMgr.getTag(); // addSettingRow 把副标题 TextView 存进 tag
        rowMgr.setOnClickListener(v -> openRootManager());

        // CPU 核心组 ›（预设单选：main/consumer；下一发生效）
        tvCpuValue = new TextView(this);
        tvCpuValue.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        tvCpuValue.setTextColor(C_TEXT_SUMMARY);
        LinearLayout cpuRight = new LinearLayout(this);
        cpuRight.setOrientation(LinearLayout.HORIZONTAL);
        cpuRight.setGravity(Gravity.CENTER_VERTICAL);
        cpuRight.addView(tvCpuValue);
        TextView cpuArrow = makeArrow();
        LinearLayout.LayoutParams calp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        calp.leftMargin = dp(4);
        cpuRight.addView(cpuArrow, calp);
        LinearLayout rowCpu = addSettingRow(setCard, "CPU 核心组", null, cpuRight);
        rowCpu.setOnClickListener(v -> showCpuPicker());

        // 执行策略 ›（自动 / 旧候选 pick=5 兼容模式；下一发生效）
        tvStrategyValue = new TextView(this);
        tvStrategyValue.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        tvStrategyValue.setTextColor(C_TEXT_SUMMARY);
        LinearLayout stratRight = new LinearLayout(this);
        stratRight.setOrientation(LinearLayout.HORIZONTAL);
        stratRight.setGravity(Gravity.CENTER_VERTICAL);
        stratRight.addView(tvStrategyValue);
        TextView stratArrow = makeArrow();
        LinearLayout.LayoutParams salp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        salp.leftMargin = dp(4);
        stratRight.addView(stratArrow, salp);
        LinearLayout rowStrat = addSettingRow(setCard, "执行策略", null, stratRight);
        rowStrat.setOnClickListener(v -> showStrategyPicker());

        // 激活方式 ›（标准 zygote / 软重启 ksud soft-reboot / 不执行任何激活操作（只跑 exploit）；下一发生效）
        tvActModeValue = new TextView(this);
        tvActModeValue.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        tvActModeValue.setTextColor(C_TEXT_SUMMARY);
        LinearLayout actRight = new LinearLayout(this);
        actRight.setOrientation(LinearLayout.HORIZONTAL);
        actRight.setGravity(Gravity.CENTER_VERTICAL);
        actRight.addView(tvActModeValue);
        TextView actArrow = makeArrow();
        LinearLayout.LayoutParams aalp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        aalp.leftMargin = dp(4);
        actRight.addView(actArrow, aalp);
        LinearLayout rowAct = addSettingRow(setCard, "激活方式", null, actRight);
        rowAct.setOnClickListener(v -> showActivationPicker());

        // 自选 boot.img 自动适配 ›（autoport：系统文件选择器选 boot.img/raw Image/gz → BootImg/Kallsyms/AutoTarget 静态推导；仅 4.14.x）
        LinearLayout rowAutoPort = addSettingRow(setCard, "自选 boot.img 自动适配", "boot.img / raw Image / gz · 4.14 静态推导（不会替换运行时 payload）", makeArrow());
        rowAutoPort.setOnClickListener(v -> pickBootImage());

        // 自动重试 —— Switch 绑定 retryActive（开=开始/继续，关=停止）
        swAuto = makeSwitch(false, true);
        LinearLayout rowAuto = addSettingRow(setCard, "自动重试", "失败后自动重启并接续", swAuto);
        rowAuto.setOnClickListener(v -> swAuto.toggle());
        swAuto.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (suppressSwitch) return;
            if (isChecked) {
                if (!prefs.retryActive()) onStartClick();
            } else {
                if (prefs.retryActive()) onStopClick();
            }
        });

        // 防黑屏 —— Switch 绑定 antiBlackout（默认开；开始前拉长息屏/插电常亮/临时禁锁屏，结束后恢复）
        swAntiBlack = makeSwitch(true, true);
        LinearLayout rowAnti = addSettingRow(setCard, "防黑屏", "开始前拉长息屏/插电常亮/临时禁锁屏，结束后恢复", swAntiBlack);
        rowAnti.setOnClickListener(v -> swAntiBlack.toggle());
        swAntiBlack.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (suppressSwitch) return;
            prefs.setAntiBlackout(isChecked);
            EventLog.append(this, "[ui] 防黑屏 " + (isChecked ? "已开启" : "已关闭") + "（下一 attempt 起生效；已应用的原值在结束时/下次连接时恢复）");
        });

        // 通过 Shizuku 执行 —— 真实可点的状态行：右侧动态显示 Shizuku 状态，点击走 handleShizukuRow()
        tvShizukuStatus = new TextView(this);
        tvShizukuStatus.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        tvShizukuStatus.setTextColor(C_TEXT_SUMMARY);
        LinearLayout rowShizuku = addSettingRow(setCard, "通过 Shizuku 执行", "必需：Shizuku 需运行并授权", tvShizukuStatus);
        rowShizuku.setOnClickListener(v -> handleShizukuRow());

        // ---- 运行详情白卡（点击弹出日志/状态对话框；主屏默认不显示日志） ----
        LinearLayout advCard = makeCard();
        advCard.setPadding(0, 0, 0, 0);
        LinearLayout.LayoutParams advLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        advLp.topMargin = dp(12);
        col.addView(advCard, advLp);
        LinearLayout rowAdv = addSettingRow(advCard, "运行详情", "运行状态、调试日志与停止重试", makeArrow());
        rowAdv.setOnClickListener(v -> showAdvancedDialog());

        rootSv.addView(col);
        screen.addView(rootSv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        // ---- 底部固定按钮 + 提示 ----
        LinearLayout bottomBar = new LinearLayout(this);
        bottomBar.setOrientation(LinearLayout.VERTICAL);
        bottomBar.setBackgroundColor(C_BG);
        bottomBar.setPadding(dp(12), dp(6), dp(12), dp(10));
        btnRun = new TextView(this);
        btnRun.setText("执行");
        btnRun.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17); // TextStyles.getButton() = 17.sp
        btnRun.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        btnRun.setTextColor(Color.WHITE);
        btnRun.setGravity(Gravity.CENTER);
        btnRun.setBackground(roundRect(C_BLUE, 16)); // ButtonDefaults.CornerRadius = 16.dp
        btnRun.setOnClickListener(v -> {
            if (prefs.retryActive()) onStopClick();
            else onStartClick();
        });
        bottomBar.addView(btnRun, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)));
        TextView hint = new TextView(this);
        hint.setText("成功后不重启设备（仅重启 zygote 加载 LSPosed）；仅失败重试才重启");
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        hint.setTextColor(0xFF7C7C7C);
        hint.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hlp.topMargin = dp(8);
        bottomBar.addView(hint, hlp);
        screen.addView(bottomBar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        // 底部留系统导航栏 padding（默认 fit system windows + 额外 10dp）
        screen.setFitsSystemWindows(true);

        setContentView(screen);

        try {
            Shizuku.addBinderReceivedListenerSticky(binderListener);
            Shizuku.addBinderDeadListener(deadListener);
            Shizuku.addRequestPermissionResultListener(permListener);
        } catch (Throwable ignored) {}
        EventLog.append(this, "[ui] MainActivity 打开（retryActive=" + prefs.retryActive() + " attempt=" + prefs.attemptNo()
                + " pick=" + prefs.pickRank() + " state=" + prefs.state() + "）");
        askNotificationPermissionIfNeeded();
        refreshUi();
    }

    private void askNotificationPermissionIfNeeded() {
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                if (checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED) {
                    requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, REQ_NOTIF);
                }
            }
        } catch (Throwable ignored) {}
    }

    // ---------------------------------------------------------------- 控件 helpers

    private GradientDrawable roundRect(int color, int radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(radiusDp));
        return g;
    }

    private LinearLayout makeCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundRect(C_CARD, 16)); // CardDefaults.CornerRadius = 16.dp，底色 surfaceContainer(白)
        card.setPadding(dp(16), dp(16), dp(16), dp(16)); // DeviceInfoCard insideMargin = 16.dp
        return card;
    }

    private TextView addDeviceItem(LinearLayout card, String label, String value, boolean first) {
        TextView t = new TextView(this);
        t.setText(label);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        t.setTextColor(C_TEXT);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        if (!first) tlp.topMargin = dp(20);
        card.addView(t, tlp);
        TextView v = new TextView(this);
        v.setText(value);
        v.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        v.setTextColor(C_TEXT_VALUE); // onSurface.copy(alpha = 0.68f)
        LinearLayout.LayoutParams vlp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        vlp.topMargin = dp(2);
        card.addView(v, vlp);
        return v;
    }

    private TextView makeArrow() {
        TextView t = new TextView(this);
        t.setText("›");
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 26);
        t.setTextColor(C_ARROW);
        t.setTypeface(Typeface.create("sans-serif-light", Typeface.NORMAL));
        return t;
    }

    private Switch makeSwitch(boolean checked, boolean enabled) {
        Switch sw = new Switch(this);
        int[][] states = new int[][]{
                new int[]{android.R.attr.state_checked},
                new int[]{}
        };
        sw.setThumbTintList(new ColorStateList(states, new int[]{Color.WHITE, Color.WHITE}));
        sw.setTrackTintList(new ColorStateList(states, new int[]{C_SWITCH_ON, C_SWITCH_OFF}));
        sw.setShowText(false);
        sw.setChecked(checked);
        sw.setEnabled(enabled);
        return sw;
    }

    private LinearLayout addSettingRow(LinearLayout card, String title, String sub, View right) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(16), dp(12), dp(16), dp(12)); // 行式卡片：内边距 16dp（水平）/ 12dp（垂直）
        LinearLayout left = new LinearLayout(this);
        left.setOrientation(LinearLayout.VERTICAL);
        TextView tt = new TextView(this);
        tt.setText(title);
        tt.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        tt.setTextColor(C_TEXT);
        tt.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        left.addView(tt);
        if (sub != null && !sub.isEmpty()) {
            TextView st = new TextView(this);
            st.setText(sub);
            st.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
            st.setTextColor(C_TEXT_SUMMARY); // onSurfaceVariantSummary
            LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            slp.topMargin = dp(3);
            left.addView(st, slp);
            row.setTag(st); // 供调用方拿动态副标题（根管理器）
        }
        row.addView(left, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        if (right != null) {
            LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            rlp.leftMargin = dp(12);
            row.addView(right, rlp);
        }
        card.addView(row);
        return row;
    }

    // ---------------------------------------------------------------- refresh

    private void refreshUi() {
        // retry 进行期间保持屏幕常亮，让 App 留在前台、降低被 LMK 杀掉的概率；结束/停止后清除
        try {
            if (prefs.retryActive()) {
                getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            } else {
                getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            }
        } catch (Throwable ignored) {}

        String model = Build.MODEL == null ? "" : Build.MODEL;
        String kernel = kernelDisplay();
        String matchKey = matchKernelProfile(kernel);
        boolean kernelOk = matchKey != null;
        String matchLabel = kernelOk ? (matchKey + "+") : "";
        // 机型识别：PEAM00/PEAT00 已内置整链 payload；未知 → 未内置整链 payload，可用自选 boot.img 自动适配（仅静态），g4 不硬跑
        String target = Tune.deviceTarget();
        boolean modelOk = !target.isEmpty();

        boolean ping = false, auth = false;
        try { ping = Shizuku.pingBinder(); } catch (Throwable ignored) {}
        try { if (ping) auth = Shizuku.checkSelfPermission() == 0; } catch (Throwable ignored) {}

        String state = prefs.state();
        boolean active = prefs.retryActive();
        int max = Math.max(1, prefs.maxAttempts());
        int n = Math.min(Math.max(1, prefs.attemptNo()), max);
        int pick = prefs.pickRank();

        // ---- 状态卡 ----
        String stTitle, stSummary;
        int stBg, stFg, stIcon;
        if (Tune.ST_DONE.equals(state) && !active) {
            stTitle = "已激活"; stSummary = "KernelSU + LSPosed";
            stBg = C_GREEN_BG; stFg = C_GREEN_FG; stIcon = BadgeView.TYPE_CHECK;
        } else if (Tune.ST_NO_ACTIVATE.equals(state) && !active) {
            stTitle = "已加载 KernelSU"; stSummary = "未执行激活操作（LSPosed 未加载）";
            stBg = C_GREEN_BG; stFg = C_GREEN_FG; stIcon = BadgeView.TYPE_CHECK;
        } else if (Tune.ST_ERROR.equals(state) || Tune.ST_ACT_FAILED.equals(state) || Tune.ST_GAVE_UP.equals(state)) {
            stTitle = "需要处理"; stSummary = "点开运行详情看日志";
            stBg = C_RED_BG; stFg = C_RED_FG; stIcon = BadgeView.TYPE_WARN;
        } else if (!kernelOk) {
            stTitle = "未适配"; stSummary = "当前内核 " + kernel + " 没有对应配置";
            stBg = C_MISSING_BG; stFg = C_MISSING_FG; stIcon = BadgeView.TYPE_WARN;
        } else if (!modelOk) {
            stTitle = "未内置整链 payload"; stSummary = "可用自选 boot.img 自动适配（仅静态）";
            stBg = C_MISSING_BG; stFg = C_MISSING_FG; stIcon = BadgeView.TYPE_WARN;
        } else if (!ping) {
            stTitle = "需要 Shizuku"; stSummary = "点此启动";
            stBg = C_ORANGE_BG; stFg = C_ORANGE_FG; stIcon = BadgeView.TYPE_WARN;
        } else if (!auth) {
            stTitle = "需要授权"; stSummary = "请允许 Shizuku";
            stBg = C_ORANGE_BG; stFg = C_ORANGE_FG; stIcon = BadgeView.TYPE_WARN;
        } else if (active) {
            stTitle = "运行中"; stSummary = "第 " + n + "/" + max + " 次 · pick " + pick;
            stBg = C_BLUE_BG; stFg = C_BLUE_FG; stIcon = BadgeView.TYPE_CHECK;
        } else {
            stTitle = "受支持"; stSummary = "配置已就绪 · 已匹配 " + matchLabel + " 配置 · 运行 payload=" + Tune.runtimePayloadNote(target);
            stBg = C_GREEN_BG; stFg = C_GREEN_FG; stIcon = BadgeView.TYPE_CHECK;
        }
        statusCard.setBackground(roundRect(stBg, 16));
        tvStatusTitle.setText(stTitle);
        tvStatusSummary.setText(stSummary);
        badge.set(stFg, stIcon);

        // ---- 设备信息卡（动态：设备 / 芯片 / 内核） ----
        tvDeviceVal.setText(deviceDisplayName());
        if (tvSocVal != null) tvSocVal.setText(socDisplayName());
        tvKernelVal.setText(kernel);

        // ---- 通过 Shizuku 执行 状态行（动态状态文本） ----
        if (!ping) {
            tvShizukuStatus.setText("未运行");
            tvShizukuStatus.setTextColor(C_RED_FG);
        } else if (!auth) {
            tvShizukuStatus.setText("未授权");
            tvShizukuStatus.setTextColor(C_MISSING_FG);
        } else {
            tvShizukuStatus.setText("已授权");
            tvShizukuStatus.setTextColor(C_BLUE);
        }

        // ---- CPU 核心组当前选择（只读 Prefs，不调 shell；下一发生效） ----
        if (tvCpuValue != null) tvCpuValue.setText(cpuPairText());
        if (tvStrategyValue != null) tvStrategyValue.setText(strategyValueLabel());
        if (tvActModeValue != null) tvActModeValue.setText(activationValueLabel());

        // ---- 根管理器副标题（本地安装检测 + 节流的 Shizuku 检测；窗口期绝不调 shell） ----
        refreshManagerSummary(ping, auth);

        // ---- 自动重试开关 / 防黑屏开关 ----
        suppressSwitch = true;
        swAuto.setChecked(active);
        if (swAntiBlack != null) swAntiBlack.setChecked(prefs.antiBlackout());
        suppressSwitch = false;

        // ---- 底部按钮 ----
        if (active) {
            btnRun.setText("停止重试");
            btnRun.setBackground(roundRect(C_STOP, 16));
        } else {
            btnRun.setText("执行");
            btnRun.setBackground(roundRect(C_BLUE, 16));
        }

        // ---- 运行详情对话框（只在显示时更新日志文本，默认收起不读日志） ----
        if (logDialog != null && logDialog.isShowing()) {
            updateAdvDialog();
        }
    }

    private File currentRunlog(File ext) {
        int n = prefs.attemptNo();
        File f = new File(ext, "run_" + n + ".log");
        if (!f.isFile()) {
            File f2 = new File(ext, "run_" + (n - 1) + ".log");
            if (n - 1 >= 1 && f2.isFile()) return f2;
            File f3 = new File(ext, "run_" + (n + 1) + ".log");
            if (f3.isFile()) return f3;
        }
        return f;
    }

    /** 运行详情对话框里的日志刷新：事件日志最后 20 行 + RUNLOG 最后 20 行（只在对话框可见时调用）。 */
    private void refreshLog() {
        if (tvLog == null || logDialog == null || !logDialog.isShowing()) return;
        File ext = EventLog.dir(this);
        File ev = new File(ext, "app_events.log");
        File run = currentRunlog(ext);
        StringBuilder sb = new StringBuilder();
        sb.append("== 事件日志（最后 20 行）==\n");
        List<String> evl = EventLog.tail(ev, 20, 64 * 1024);
        if (evl.isEmpty()) sb.append("（暂无）\n");
        else for (String l : evl) sb.append(l).append('\n');
        sb.append("\n== ").append(run.isFile() ? run.getName() : "lsprivilege RUNLOG").append("（最后 20 行）==\n");
        List<String> rl = EventLog.tail(run, 20, 128 * 1024);
        if (rl.isEmpty()) sb.append("（还没有 RUNLOG）");
        else for (String l : rl) sb.append(l).append('\n');
        String txt = sb.toString();
        int hash = txt.hashCode();
        if (hash != lastLogHash) {
            lastLogHash = hash;
            tvLog.setText(txt);
            logScroll.post(new Runnable() { @Override public void run() {
                try { logScroll.fullScroll(View.FOCUS_DOWN); } catch (Throwable ignored) {}
            }});
        }
    }

    private void updateAdvDialog() {
        if (logDialog == null || !logDialog.isShowing()) return;
        int max = Math.max(1, prefs.maxAttempts());
        int n = Math.min(Math.max(1, prefs.attemptNo()), max);
        if (tvAdvState != null) tvAdvState.setText("状态：" + Tune.stateLabel(prefs.state()));
        if (tvAdvAttempt != null) tvAdvAttempt.setText("尝试：" + n + " / " + max);
        if (tvAdvPick != null) tvAdvPick.setText("当前 pick：" + prefs.pickRank());
        if (tvAdvBoot != null) {
            String bid = prefs.bootIdBefore();
            tvAdvBoot.setText("boot：" + (bid == null || bid.isEmpty() ? "—（未发起 attempt）" : Tune.shortBoot(bid)));
        }
        if (tvAdvConfig != null) {
            String k = kernelDisplay();
            String mk = matchKernelProfile(k);
            tvAdvConfig.setText(mk != null ? ("配置：已匹配 " + mk + "+ 配置（" + KERNEL_PROFILE_MAP.get(mk) + "）") : ("配置：未适配（当前内核 " + k + " 没有对应配置）"));
        }
        if (tvAdvConfirm != null) {
            String src = prefs.confirmSource();
            String txt;
            if ("local".equals(src)) txt = "确认：本地 ACT_DONE（同一 boot，不依赖 Shizuku）";
            else if ("probe".equals(src)) txt = "确认：探针（lspd/zygiskd64）";
            else if ("none".equals(src)) txt = "确认：未执行激活（按设置）";
            else if ("g4_probe".equals(src)) txt = "确认：g4 快速方案 · 探针（lspd/zygiskd64）";
            else if ("g4_local".equals(src)) txt = "确认：g4 快速方案 · 本地 ACT_DONE（同一 boot）";
            else if ("g4_none".equals(src)) txt = "确认：g4 快速方案 · 未执行激活（按设置）";
            else txt = "确认：—";
            tvAdvConfirm.setText(txt);
        }
        refreshLog();
    }

    /** 运行详情对话框：状态 + 尝试次数/当前 pick + 日志（等宽小字）+ 停止按钮；主屏默认不显示日志。 */
    private void showAdvancedDialog() {
        if (logDialog != null && logDialog.isShowing()) return;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(8), dp(20), dp(4));

        tvAdvState = new TextView(this);
        tvAdvState.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        tvAdvState.setTextColor(C_TEXT);
        tvAdvAttempt = new TextView(this);
        tvAdvAttempt.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        tvAdvAttempt.setTextColor(C_TEXT_SUMMARY);
        tvAdvPick = new TextView(this);
        tvAdvPick.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        tvAdvPick.setTextColor(C_TEXT_SUMMARY);
        tvAdvBoot = new TextView(this);
        tvAdvBoot.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        tvAdvBoot.setTextColor(C_TEXT_SUMMARY);
        tvAdvConfig = new TextView(this);
        tvAdvConfig.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        tvAdvConfig.setTextColor(C_TEXT_SUMMARY);
        tvAdvConfirm = new TextView(this);
        tvAdvConfirm.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        tvAdvConfirm.setTextColor(C_TEXT_SUMMARY);
        box.addView(tvAdvState);
        box.addView(tvAdvAttempt, topMarginLp(3));
        box.addView(tvAdvPick, topMarginLp(2));
        box.addView(tvAdvBoot, topMarginLp(2));
        box.addView(tvAdvConfig, topMarginLp(2));
        box.addView(tvAdvConfirm, topMarginLp(2));

        LinearLayout logBox = new LinearLayout(this);
        logBox.setOrientation(LinearLayout.VERTICAL);
        logBox.setBackground(roundRect(C_LOG_BG, 8)); // LogPanel：RoundedCornerShape(8.dp) + 背景 0xFF0B1220
        logBox.setPadding(dp(12), dp(12), dp(12), dp(12));
        logScroll = new ScrollView(this);
        tvLog = new TextView(this);
        tvLog.setTypeface(Typeface.MONOSPACE);
        tvLog.setTextColor(C_LOG_FG);
        tvLog.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12); // LogPanel fontSize = 12.sp
        tvLog.setLineSpacing(dp(4), 1f);                   // lineHeight = 16.sp（12sp + 4dp）
        tvLog.setTextIsSelectable(true);
        logScroll.addView(tvLog);
        logBox.addView(logScroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        LinearLayout.LayoutParams logLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(300));
        logLp.topMargin = dp(8);
        box.addView(logBox, logLp);

        AlertDialog dlg = new AlertDialog.Builder(this)
                .setTitle("运行详情")
                .setView(box)
                .setNeutralButton("复制日志", (d, w) -> copyLogs())
                .setPositiveButton("停止重试", (d, w) -> onStopClick())
                .setNegativeButton("关闭", null)
                .create();
        dlg.setOnDismissListener(d -> {
            logDialog = null;
            tvLog = null;
            logScroll = null;
            tvAdvState = tvAdvAttempt = tvAdvPick = tvAdvBoot = tvAdvConfig = tvAdvConfirm = null;
        });
        logDialog = dlg;
        lastLogHash = 0;
        dlg.show();
        updateAdvDialog();
    }

    private LinearLayout.LayoutParams topMarginLp(int dpTop) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(dpTop);
        return lp;
    }

    // ---------------------------------------------------------------- actions（保留原逻辑）

    private void onStatusCardClick() {
        boolean ping = false, auth = false;
        try { ping = Shizuku.pingBinder(); } catch (Throwable ignored) {}
        try { if (ping) auth = Shizuku.checkSelfPermission() == 0; } catch (Throwable ignored) {}
        if (!ping) { showShizukuHelp(); return; }
        if (!auth) { requestPerm(); return; }
        showAdvancedDialog();
    }

    /** 支持的 root 管理器（按优先级：包名 → 显示名）。 */
    private static final String[][] ROOT_MANAGERS = {
            {"com.sukisu.nova", "SukiSU-Nova"},
            {"me.weishu.kernelsu", "KernelSU"},
            {"com.rifsxd.ksunext", "KernelSU Next"},
            {"com.topjohnwu.magisk", "Magisk"},
            {"me.bmax.apatch", "APatch"},
            {"io.github.huskydg.magisk", "Kitsune Mask"},
    };

    /** 最近一次检测到的已加载 root 类型："kernelsu" / "magisk" / "apatch" / ""。 */
    private volatile String lastLoadedKind = "";

    /** 已安装的支持管理器列表（按 ROOT_MANAGERS 优先级）。 */
    private java.util.List<String[]> installedRootManagers() {
        java.util.List<String[]> out = new java.util.ArrayList<>();
        for (String[] m : ROOT_MANAGERS) {
            try {
                getPackageManager().getPackageInfo(m[0], 0);
                out.add(m);
            } catch (Throwable ignored) {}
        }
        return out;
    }

    private static boolean isManagerForKind(String pkg, String kind) {
        if ("kernelsu".equals(kind)) return "com.sukisu.nova".equals(pkg) || "me.weishu.kernelsu".equals(pkg) || "com.rifsxd.ksunext".equals(pkg);
        if ("magisk".equals(kind)) return "com.topjohnwu.magisk".equals(pkg) || "io.github.huskydg.magisk".equals(pkg);
        if ("apatch".equals(kind)) return "me.bmax.apatch".equals(pkg);
        return false;
    }

    /** 按已加载 root 类型找已安装的管理器显示名（找不到返回 null）。 */
    private static String managerNameForKind(java.util.List<String[]> installed, String kind) {
        if (installed == null || installed.isEmpty()) return null;
        for (String[] m : installed) {
            if (isManagerForKind(m[0], kind)) return m[1];
        }
        return null;
    }

    /**
     * 根管理器行点击：打开 root 管理器（装了多个 → setItems 选择；只有一个 → 直接打开）。
     * 顺序：当前已加载 root 类型匹配的管理器优先 → 已安装列表优先级。
     */
    private void openRootManager() {
        final java.util.List<String[]> installed = installedRootManagers();
        if (installed.isEmpty()) {
            Toast.makeText(this, "未检测到可用的根管理器", Toast.LENGTH_SHORT).show();
            return;
        }
        final java.util.List<String[]> ordered = new java.util.ArrayList<>();
        String kind = lastLoadedKind;
        for (String[] m : installed) if (isManagerForKind(m[0], kind)) ordered.add(m);
        for (String[] m : installed) if (!ordered.contains(m)) ordered.add(m);
        if (ordered.size() == 1) {
            launchRootManager(ordered.get(0));
            return;
        }
        final String[] labels = new String[ordered.size()];
        for (int i = 0; i < ordered.size(); i++) labels[i] = ordered.get(i)[1];
        new AlertDialog.Builder(this)
                .setTitle("根管理器")
                .setItems(labels, (d, which) -> {
                    try { if (d != null) d.dismiss(); } catch (Throwable ignored) {}
                    launchRootManager(ordered.get(which));
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /** 打开指定包名的 root 管理器（launcher intent → queryIntentActivities 回退 → Toast）。 */
    private void launchRootManager(String[] mgr) {
        final String pkg = mgr[0];
        final String name = mgr[1];
        try {
            Intent i = getPackageManager().getLaunchIntentForPackage(pkg);
            if (i == null) {
                Intent q = new Intent(Intent.ACTION_MAIN);
                q.addCategory(Intent.CATEGORY_LAUNCHER);
                q.setPackage(pkg);
                List<ResolveInfo> ris = getPackageManager().queryIntentActivities(q, 0); // 不要 MATCH_DEFAULT_ONLY
                if (ris != null && !ris.isEmpty()) {
                    ResolveInfo ri = ris.get(0);
                    i = new Intent(Intent.ACTION_MAIN);
                    i.addCategory(Intent.CATEGORY_LAUNCHER);
                    i.setClassName(ri.activityInfo.packageName, ri.activityInfo.name);
                }
            }
            if (i == null) {
                Toast.makeText(this, "未检测到可用的根管理器（" + name + " " + pkg + "）", Toast.LENGTH_SHORT).show();
                return;
            }
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(i);
        } catch (Throwable t) {
            Toast.makeText(this, "打开 " + name + " 失败：" + t, Toast.LENGTH_LONG).show();
            try { EventLog.append(this, "[ui] 打开根管理器 " + pkg + " 失败: " + t); } catch (Throwable ignored) {}
        }
    }

    /** CPU 核心组显示：自动 → "自动 · 0,1"（按当前 /proc/self/status Cpus_allowed_list 解析）；手动 → "0,1 · 2.00 GHz"。 */
    private String cpuPairText() {
        int m = prefs.mainCpu();
        int c = prefs.consumerCpu();
        if (m < 0 || c < 0) {
            int[] pair = Tune.autoCpuPair();
            return "自动 · " + pair[0] + "," + pair[1];
        }
        return m + "," + c + " · 2.00 GHz";
    }

    /** 设备显示名：PEAM00 → OPPO Reno4 SE 5G；PDYT20 → OPPO A72（PDYT20，借用 PEAT00 payload 未实测）；否则 MANUFACTURER + MODEL。 */
    private static String deviceDisplayName() {
        String model = Build.MODEL == null ? "" : Build.MODEL.trim();
        if ("PEAM00".equals(model)) return "OPPO Reno4 SE 5G";
        if (Tune.isPdyt20()) return "OPPO A72（PDYT20）";
        String man = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER.trim();
        String s = (man + " " + model).trim();
        return s.isEmpty() ? "—" : s;
    }

    /** 芯片：Build.SOC_MODEL（API 31+）；取不到则按 Build.HARDWARE 映射（mt6853 → MediaTek MT6853V/TNZA 等）。 */
    private static String socDisplayName() {
        String soc = null;
        if (Build.VERSION.SDK_INT >= 31) {
            try { soc = Build.SOC_MODEL; } catch (Throwable ignored) {}
        }
        if (soc != null) {
            soc = soc.trim();
            if (!soc.isEmpty() && !"unknown".equalsIgnoreCase(soc)) {
                if (soc.matches("(?i)mt\\d+.*")) return "MediaTek " + soc;
                return soc;
            }
        }
        String hw = Build.HARDWARE == null ? "" : Build.HARDWARE.toLowerCase(Locale.ROOT);
        if (hw.contains("mt6853")) return "MediaTek MT6853V/TNZA";
        if (hw.contains("mt6833")) return "MediaTek MT6833V/ZA";
        if (hw.contains("mt6873")) return "MediaTek MT6873V/TNZA";
        if (!hw.isEmpty()) return "未知 SoC (" + Build.HARDWARE + ")";
        return "—";
    }

    /** 内核版本（System.getProperty("os.version")；取不到显示 —）。 */
    private static String kernelDisplay() {
        try {
            String k = System.getProperty("os.version");
            if (k != null && !k.trim().isEmpty()) return k.trim();
        } catch (Throwable ignored) {}
        return "—";
    }

    /** 按 KERNEL_PROFILE_MAP 前缀匹配当前内核：匹配返回 key（如 "4.14.186"），否则 null。 */
    private static String matchKernelProfile(String kernel) {
        if (kernel == null || kernel.isEmpty() || "—".equals(kernel)) return null;
        for (String key : KERNEL_PROFILE_MAP.keySet()) {
            if (kernel.equals(key) || kernel.startsWith(key)) return key;
        }
        return null;
    }

    /**
     * 根管理器副标题（通用多管理器）：本地 PackageManager 查已安装支持列表；加载检测仅当 Shizuku 已连接且非 retryActive/inFlight 窗口期
     * （≥3s 节流、异步、一次合并 shell 脚本；窗口期绝不调 shell）。
     *  未安装任何支持管理器 → 未安装根管理器；窗口期 → 缓存或「运行中（窗口期不检测）」；
     *  Shizuku 未运行/未授权 → `<Name> · 未连接 Shizuku（无法检测）`；
     *  正常检测 → 已加载的 `<Name> · 已加载`（kernelsu / magiskd|magisk64 / apd|kpatch）；全未加载 → 已安装第一个 `<Name> · 未加载`；
     *  DONE 且缓存过已加载 → 保留已加载文案。
     */
    private void refreshManagerSummary(boolean ping, boolean auth) {
        if (tvMgrSummary == null) return;
        java.util.List<String[]> installed = installedRootManagers();
        if (installed.isEmpty()) {
            mgrSummary = "未安装根管理器";
            tvMgrSummary.setText(mgrSummary);
            return;
        }
        if (prefs.retryActive() || prefs.inFlight()) {
            tvMgrSummary.setText(mgrSummary != null ? mgrSummary : "运行中（窗口期不检测）");
            return;
        }
        if (!ping || !auth) {
            String name = managerNameForKind(installed, lastLoadedKind);
            if (name == null) name = installed.get(0)[1];
            mgrSummary = name + " · 未连接 Shizuku（无法检测）";
            lastMgrCheckMs = SystemClock.uptimeMillis();
            tvMgrSummary.setText(mgrSummary);
            return;
        }
        long now = SystemClock.uptimeMillis();
        if (mgrSummary != null && now - lastMgrCheckMs < 3000) {
            tvMgrSummary.setText(mgrSummary);
            return;
        }
        if (mgrChecking) {
            tvMgrSummary.setText(mgrSummary != null ? mgrSummary : "自动（推荐）");
            return;
        }
        mgrChecking = true;
        lastMgrCheckMs = now;
        new Thread(() -> {
            String res = null;
            String kind = lastLoadedKind;
            try {
                if (!(prefs.retryActive() || prefs.inFlight())) {
                    // 合并一次 shell：kernelsu 模块计数 / magiskd|magisk64 / apd|kpatch
                    ShizukuShell.Res r = ShizukuShell.sh(
                            "echo RK=$(grep -c kernelsu /proc/modules 2>/dev/null); P=$(ps -A -o NAME 2>/dev/null | grep -E 'magiskd|magisk64' | head -1); [ -n \"$P\" ] && echo RM=$P; Q=$(ps -A -o NAME 2>/dev/null | grep -E 'apd|kpatch' | head -1); [ -n \"$Q\" ] && echo RA=$Q; echo RD=done", 5);
                    String out = r.out == null ? "" : r.out;
                    boolean ksu = false, magisk = false, apatch = false, parsed = false;
                    for (String line : out.split("\\r?\\n")) {
                        line = line.trim();
                        if (line.startsWith("RK=")) {
                            try { ksu = Integer.parseInt(line.substring(3).trim()) > 0; } catch (Throwable ignored) {}
                            parsed = true;
                        } else if (line.startsWith("RM=") && line.length() > 3) {
                            magisk = true;
                        } else if (line.startsWith("RA=") && line.length() > 3) {
                            apatch = true;
                        } else if (line.equals("RD=done")) {
                            parsed = true;
                        }
                    }
                    if (!parsed) {
                        res = "检测失败";
                    } else {
                        if (ksu) kind = "kernelsu";
                        else if (magisk) kind = "magisk";
                        else if (apatch) kind = "apatch";
                        else kind = "";
                        if (kind.isEmpty() && Tune.ST_DONE.equals(prefs.state())) kind = lastLoadedKind.isEmpty() ? "kernelsu" : lastLoadedKind;
                    }
                }
            } catch (Throwable t) {
                res = "检测失败";
            }
            final String outKind = kind;
            final String outRes = res;
            h.post(() -> {
                mgrChecking = false;
                if (outRes != null) {
                    mgrSummary = outRes;
                    if (tvMgrSummary != null) tvMgrSummary.setText(outRes);
                    return;
                }
                lastLoadedKind = outKind;
                java.util.List<String[]> inst = installedRootManagers();
                if (!inst.isEmpty()) {
                    String name = managerNameForKind(inst, outKind);
                    boolean loaded = !outKind.isEmpty();
                    if (name == null) name = inst.get(0)[1];
                    mgrSummary = name + (loaded ? " · 已加载" : " · 未加载");
                    if (tvMgrSummary != null) tvMgrSummary.setText(mgrSummary);
                }
            });
        }, "lspriv-mgrcheck").start();
    }

    // ---------------------------------------------------------------- 自选 boot.img 自动适配（autoport：纯离线静态推导，仅 4.14.x）

    /** 当前机型识别一句话（autoport 页面/日志/结果弹窗共用）。 */
    private String deviceRecognitionText() {
        String t = Tune.deviceTarget();
        if (Tune.isPdyt20()) return "当前机型：PDYT20（A72）借用 PEAT00 payload（社区适配，未实测）";
        if ("peat00".equals(t)) return "当前机型：PEAT00（已内置完整 payload、实测通过（社区真机））";
        if ("peam00".equals(t)) return "当前机型：PEAM00（已内置完整 payload、实测通过）";
        return "当前机型：未知（未内置整链 payload，可用自选 boot.img 自动适配（仅静态））";
    }

    /** 打开系统文件选择器选 boot.img / raw Image / gz（autoport 纯离线静态推导）。 */
    private void pickBootImage() {
        try {
            EventLog.append(this, "[autoport] 打开文件选择器（boot.img / raw Image / gz）；" + deviceRecognitionText());
            Intent it = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            it.addCategory(Intent.CATEGORY_OPENABLE);
            it.setType("*/*");
            startActivityForResult(it, REQ_BOOT);
        } catch (Throwable t) {
            EventLog.append(this, "[autoport] 打开选择器失败: " + t);
            Toast.makeText(this, "打开文件选择器失败: " + t, Toast.LENGTH_SHORT).show();
        }
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_BOOT || resultCode != RESULT_OK || data == null || data.getData() == null) return;
        final android.net.Uri uri = data.getData();
        new Thread(() -> {
            try {
                long size = -1;
                try (android.os.ParcelFileDescriptor pfd = getContentResolver().openFileDescriptor(uri, "r")) {
                    if (pfd != null) size = pfd.getStatSize();
                } catch (Throwable ignored) {}
                EventLog.append(this, "[autoport] 文件 " + (size >= 0 ? size : "?") + " 字节，流式读取中…");
                byte[] img = com.ksuadapt.lspriv.autoport.BootImg.extractKernel(() -> {
                    java.io.InputStream s = getContentResolver().openInputStream(uri);
                    if (s == null) throw new java.io.IOException("无法打开输入流");
                    return s;
                }, size);
                runAutoTarget(img);
            } catch (OutOfMemoryError oom) {
                EventLog.append(this, "[autoport] ERR: 镜像太大，内存不足");
                h.post(() -> { try { new AlertDialog.Builder(this).setTitle("自动适配失败").setMessage("镜像太大，内存不足").setPositiveButton("关闭", null).show(); } catch (Throwable ignored) {} });
            } catch (Throwable t) {
                EventLog.append(this, "[autoport] ERR: " + t);
                h.post(() -> { try { new AlertDialog.Builder(this).setTitle("自动适配失败").setMessage("解析失败: " + t).setPositiveButton("关闭", null).show(); } catch (Throwable ignored) {} });
            }
        }, "autoport").start();
    }

    /** BootImg v0-v4 解包（VNDRBOOT 拒绝）→ Kallsyms → AutoTarget.derive；只 4.14.x 接受；结果写 App 私有 autoport/target-autogen.json/.h（+ 可选 g4-profile-autogen.json）。 */
    private void runAutoTarget(byte[] img) {
        try {
            long t0 = System.currentTimeMillis();
            EventLog.append(this, "[autoport] 内核镜像 " + img.length + " 字节，解析 kallsyms…");
            com.ksuadapt.lspriv.autoport.Kallsyms ks = com.ksuadapt.lspriv.autoport.Kallsyms.parse(img);
            String release = ks.versionNumber;
            try {
                String v = ks.versionString;
                int p = v.indexOf("Linux version ");
                if (p >= 0) {
                    int st = p + "Linux version ".length();
                    int e = st;
                    while (e < v.length() && !Character.isWhitespace(v.charAt(e))) e++;
                    if (e > st) release = v.substring(st, e);
                }
            } catch (Throwable ignored) {}
            com.ksuadapt.lspriv.autoport.AutoTarget.Result r = com.ksuadapt.lspriv.autoport.AutoTarget.derive(img, ks, release);
            if (!r.supported) {
                final String umsg = "注意：自选 boot.img 仅做静态推导并保存 target-autogen；实际运行仍用本机内置 payload（PEAM00/PEAT00；PDYT20 借用 PEAT00 payload，社区适配，未实测）。未知机型不会运行；不会把你选的 boot 当成运行时 boot/profile。\n\n"
                        + com.ksuadapt.lspriv.autoport.AutoTarget.unsupportedMessage(release) + "\n\n内核 release: " + release + "\n\n未生成 target 文件。\n\n" + deviceRecognitionText();
                EventLog.append(this, "[autoport] 不支持的 release=" + release + "（仅支持 4.14 内核）；" + deviceRecognitionText());
                h.post(() -> { try { new AlertDialog.Builder(this).setTitle("不支持的机型").setMessage(umsg).setPositiveButton("关闭", null).show(); } catch (Throwable ignored) {} });
                return;
            }
            final String json = com.ksuadapt.lspriv.autoport.AutoTarget.toJson(r);
            final String hdr = com.ksuadapt.lspriv.autoport.AutoTarget.toHeader(r, release);
            long ms = System.currentTimeMillis() - t0;
            EventLog.append(this, "[autoport] release=" + release + " syms=" + ks.numSyms + " derived=" + r.derived.size() + "/37 unknown=" + r.unknown.size() + " image_base=" + autoportHex(r.derived.get("image_base")) + " stext=" + autoportHex(r.derived.get("stext")) + " g4_val_sel=" + autoportHex(r.derived.get("g4_val_sel")) + " g4_val_cap_align=" + autoportHex(r.derived.get("g4_val_cap_align")) + " g4_val_cap=" + autoportHex(r.derived.get("g4_val_cap")) + " 用时 " + ms + "ms；" + deviceRecognitionText()
                    + (r.unknown.isEmpty() ? "" : "；仅静态部分适配，缺 " + r.unknown.size() + " 项核心数据符号，无法自动生成可运行 payload"));
            if (!r.unknown.isEmpty()) EventLog.append(this, "[autoport] 无法推导: " + r.unknown);
            File dir = new File(getFilesDir(), "autoport");
            if (!dir.exists()) dir.mkdirs();
            File fj = new File(dir, "target-autogen.json");
            File fh = new File(dir, "target-autogen.h");
            try (java.io.FileOutputStream o = new java.io.FileOutputStream(fj)) { o.write(json.getBytes(java.nio.charset.StandardCharsets.UTF_8)); }
            try (java.io.FileOutputStream o = new java.io.FileOutputStream(fh)) { o.write(hdr.getBytes(java.nio.charset.StandardCharsets.UTF_8)); }
            EventLog.append(this, "[autoport] 已写入 " + fj.getAbsolutePath() + " / " + fh.getAbsolutePath());
            final String g4note = writeG4ProfileAutogen(dir, r);
            final String runplanNote = writeG4RunplanAutogen(dir, r);
            String ib = autoportHex(r.derived.get("image_base"));
            String stx = autoportHex(r.derived.get("stext"));
            StringBuilder msg = new StringBuilder();
            msg.append("注意：自选 boot.img 仅做静态推导并保存 target-autogen；实际运行仍用本机内置 payload（PEAM00/PEAT00；PDYT20 借用 PEAT00 payload，社区适配，未实测）。未知机型不会运行；不会把你选的 boot 当成运行时 boot/profile。\n\n");
            msg.append(deviceRecognitionText()).append("\n\n");
            msg.append("release: ").append(release).append("\n");
            msg.append("符号数: ").append(ks.numSyms).append("\n");
            msg.append("derived: ").append(r.derived.size()).append("/37    unknown: ").append(r.unknown.size()).append("\n");
            msg.append("image_base: ").append(ib).append("\n");
            msg.append("stext: ").append(stx).append("\n");
            msg.append("零区 VAL: sel=").append(autoportHex(r.derived.get("g4_val_sel"))).append(" cap_align=").append(autoportHex(r.derived.get("g4_val_cap_align"))).append(" cap=").append(autoportHex(r.derived.get("g4_val_cap"))).append("\n");
            if (r.unknown.isEmpty()) {
                msg.append("是否可生成: 是（静态推导 37/37；已写入 App 私有 autoport/target-autogen.json 与 target-autogen.h）\n");
            } else {
                msg.append("是否可生成: 仅可生成静态 target 文件（已写入 App 私有 autoport/target-autogen.json 与 target-autogen.h），无法自动生成可运行 payload\n");
                msg.append("提示: 仅静态部分适配，缺 ").append(r.unknown.size()).append(" 项核心数据符号，无法自动生成可运行 payload\n");
            }
            if (!r.unknown.isEmpty()) msg.append("unknown 列表: ").append(r.unknown).append("\n");
            if (g4note != null) msg.append("\n").append(g4note).append("\n");
            if (runplanNote != null) msg.append("\n").append(runplanNote).append("\n");
            msg.append("\n说明：PEAM00/PEAT00 = 已内置完整 payload、实测通过（PEAT00 为社区真机）；PDYT20（A72）= 借用 PEAT00 payload（社区适配，未实测）；PECT30（A53）等 autoport 推导 37/37 = 仅静态适配，整链未验证、缺专属 LKM，不能直接 root；A9 25/37（缺数据符号；g4_val_sel 无候选）；Reno3 26/37（unknown 11）= 仅静态部分适配，缺核心数据符号，不能当可 root；4.9/4.19 拒绝。");
            final String fmsg = msg.toString();
            h.post(() -> {
                try {
                    new AlertDialog.Builder(this)
                            .setTitle("自动适配结果")
                            .setMessage(fmsg)
                            .setPositiveButton("复制 JSON", (d, w) -> {
                                try {
                                    ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                                    cm.setPrimaryClip(ClipData.newPlainText("target-autogen", json));
                                    Toast.makeText(this, "JSON 已复制到剪贴板", Toast.LENGTH_SHORT).show();
                                } catch (Throwable t) { EventLog.append(this, "[autoport] 复制失败: " + t); }
                            })
                            .setNeutralButton("看 JSON", (d, w) -> {
                                try {
                                    ScrollView sv = new ScrollView(this);
                                    TextView tv = new TextView(this);
                                    tv.setText(json);
                                    tv.setTextSize(11);
                                    tv.setTypeface(Typeface.MONOSPACE);
                                    sv.addView(tv);
                                    new AlertDialog.Builder(this).setTitle("target-autogen.json").setView(sv).setPositiveButton("关闭", null).show();
                                } catch (Throwable ignored) {}
                            })
                            .setNegativeButton("关闭", null)
                            .show();
                } catch (Throwable ignored) {}
            });
        } catch (Throwable t) {
            EventLog.append(this, "[autoport] ERR: " + t);
            h.post(() -> { try { new AlertDialog.Builder(this).setTitle("自动适配失败").setMessage("" + t).setPositiveButton("关闭", null).show(); } catch (Throwable ignored) {} });
        }
    }

    /** autoport 地址显示：无符号 64 位十六进制 0x%016x（避免 Long 负数十进制，如 -549621073920 → 0xffffff800807f800）；JSON 保持原格式不变。 */
    private static String autoportHex(Object v) {
        if (v == null) return "-";
        try {
            if (v instanceof Number) return String.format(java.util.Locale.ROOT, "0x%016x", ((Number) v).longValue());
            String sv = String.valueOf(v).trim();
            if (sv.startsWith("0x") || sv.startsWith("0X")) return String.format(java.util.Locale.ROOT, "0x%016x", Long.parseUnsignedLong(sv.substring(2), 16));
            return String.format(java.util.Locale.ROOT, "0x%016x", Long.parseUnsignedLong(sv));
        } catch (Throwable t) {
            return String.valueOf(v);
        }
    }

    /**
     * 自动适配结果 → g4 profile：九字段（image_base/init_task/init_cred/selinux_state/copy_from_user/do_ipv6_setsockopt/task_real_cred/task_cred/fair_sched_class）全齐才生成 g4-profile-autogen.json；
     * 缺任何一项进 unknown 不猜（不生成）；其余 6 项可选/诊断字段（oracle/oracle2/oracle3/cpu_pct/cpu_pct_m/paranoid_tbl）默认 g4 主流程不用 → 未推导写 0；
     * 整链仍受 G4_ROUNDS 固定地址与专属 LKM 限制，不能自动运行（仅静态）。
     */
    private String writeG4ProfileAutogen(File dir, com.ksuadapt.lspriv.autoport.AutoTarget.Result r) {
        String[] keys = {"image_base", "init_task", "init_cred", "selinux_state", "copy_from_user", "do_ipv6_setsockopt", "task_real_cred", "task_cred", "fair_sched_class"};
        java.util.List<String> miss = new java.util.ArrayList<>();
        StringBuilder sb = new StringBuilder("{\n");
        try {
            int written = 0;
            for (String k : keys) {
                Object v = r.derived.get(k);
                if (v == null) { miss.add(k); continue; }
                long lv;
                try {
                    if (v instanceof Number) lv = ((Number) v).longValue();
                    else {
                        String sv = String.valueOf(v).trim();
                        lv = (sv.startsWith("0x") || sv.startsWith("0X")) ? Long.parseUnsignedLong(sv.substring(2), 16) : Long.decode(sv);
                    }
                } catch (Throwable t) { miss.add(k); continue; }
                if (written > 0) sb.append(",\n");
                sb.append(" \"").append(k).append("\": \"0x").append(Long.toHexString(lv)).append("\"");
                written++;
            }
            if (!miss.isEmpty()) {
                EventLog.append(this, "[autoport] g4 profile 九字段缺: " + miss + "（不猜，不生成 g4-profile-autogen.json）");
                return "g4-profile-autogen: 未生成（仅静态部分适配，缺 " + miss.size() + " 项字段：" + miss + "；缺项不猜，无法自动生成可运行 payload）";
            }
            // 其余 6 项可选/诊断字段默认 g4 主流程不用：未推导 = 写 0（不猜）
            String[] optKeys = {"oracle", "oracle2", "oracle3", "cpu_pct", "cpu_pct_m", "paranoid_tbl"};
            for (String k : optKeys) {
                sb.append(",\n \"").append(k).append("\": \"0x0\"");
            }
            sb.append("\n}\n");
            File f = new File(dir, "g4-profile-autogen.json");
            try (java.io.FileOutputStream o = new java.io.FileOutputStream(f)) { o.write(sb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8)); }
            return "g4-profile-autogen.json 已生成（9 字段齐全）；6 项可选/诊断字段未推导=0（oracle/oracle2/oracle3/cpu_pct/cpu_pct_m/paranoid_tbl）；整链仍受 G4_ROUNDS 固定地址与专属 LKM 限制，不能自动运行";
        } catch (Throwable t) {
            return "g4-profile-autogen: 生成失败 " + t;
        }
    }

    /**
     * 自动生成 g4 runplan（仅静态；仍不能自动运行）：当 g4 profile 九字段 + builtin_trusted_keys + g4_val_sel + g4_val_cap_align + g4_val_cap 全齐时，
     * 写 App 私有 autoport/g4-runplan-autogen.txt（G4_ROUNDS 用新零区地址；guard_H_addr=builtin_trusted_keys）；缺任一字段不生成。
     */
    private String writeG4RunplanAutogen(File dir, com.ksuadapt.lspriv.autoport.AutoTarget.Result r) {
        String[] need = {"image_base", "init_task", "init_cred", "selinux_state", "copy_from_user", "do_ipv6_setsockopt", "task_real_cred", "task_cred", "fair_sched_class",
                "builtin_trusted_keys", "g4_val_sel", "g4_val_cap_align", "g4_val_cap"};
        java.util.List<String> miss = new java.util.ArrayList<>();
        java.util.LinkedHashMap<String, Long> vals = new java.util.LinkedHashMap<>();
        for (String k : need) {
            Object v = r.derived.get(k);
            Long lv = null;
            if (v instanceof Number) lv = ((Number) v).longValue();
            else if (v != null) {
                try {
                    String sv = String.valueOf(v).trim();
                    lv = (sv.startsWith("0x") || sv.startsWith("0X")) ? Long.parseUnsignedLong(sv.substring(2), 16) : Long.decode(sv);
                } catch (Throwable ignored) {}
            }
            if (lv == null) miss.add(k); else vals.put(k, lv);
        }
        if (!miss.isEmpty()) {
            EventLog.append(this, "[autoport] g4 runplan 未生成（缺 " + miss + "）");
            return "g4-runplan-autogen: 未生成（缺 " + miss.size() + " 项字段：" + miss + "；不猜）";
        }
        String sel = String.format(java.util.Locale.ROOT, "%016x", vals.get("g4_val_sel").longValue());
        long capAlignL = vals.get("g4_val_cap_align").longValue();
        String capAlign = String.format(java.util.Locale.ROOT, "%016x", capAlignL);
        String cap = String.format(java.util.Locale.ROOT, "%016x", vals.get("g4_val_cap").longValue());
        String capA0c = String.format(java.util.Locale.ROOT, "%016x", capAlignL + 0xcL);
        String capA10 = String.format(java.util.Locale.ROOT, "%016x", capAlignL + 0x10L);
        String selState = String.format(java.util.Locale.ROOT, "%016x", vals.get("selinux_state").longValue());
        String selStateM2 = String.format(java.util.Locale.ROOT, "%016x", vals.get("selinux_state").longValue() - 2L);
        String fair = String.format(java.util.Locale.ROOT, "%016x", vals.get("fair_sched_class").longValue());
        String H = String.format(java.util.Locale.ROOT, "%016x", vals.get("builtin_trusted_keys").longValue());
        String rounds = "selinux_state,cred+0x24,cred+0x04,abs:0x" + capA0c + "+slide,abs:0x" + capA10 + "+slide,cred+0x40=0x" + cap + "+slide,dyn:0x90=0x" + cap + "+slide,abs:0x" + selStateM2 + "+slide=0x" + sel + "+slide";
        StringBuilder sb = new StringBuilder();
        sb.append("# TideRoot autogen g4 runplan (static only; no LKM, NOT auto-run)\n");
        sb.append("# 静态推导；实际运行仍只用本机内置 payload（PEAM00/PEAT00；PDYT20 借用 PEAT00），不会用自选 boot 覆盖运行时。\n");
        sb.append("profile=autogen\n");
        sb.append("selinux_state=0x").append(selState).append("\n");
        sb.append("fair_sched_class=0x").append(fair).append("\n");
        sb.append("builtin_trusted_keys=0x").append(H).append("\n");
        sb.append("g4_val_sel=0x").append(sel).append("\n");
        sb.append("g4_val_cap_align=0x").append(capAlign).append("\n");
        sb.append("g4_val_cap=0x").append(cap).append("\n");
        sb.append("G4_ROUNDS='").append(rounds).append("'\n");
        sb.append("guard_H_addr=0x").append(H).append("\n");
        try {
            File f = new File(dir, "g4-runplan-autogen.txt");
            try (java.io.FileOutputStream o = new java.io.FileOutputStream(f)) { o.write(sb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8)); }
            EventLog.append(this, "[autoport] g4-runplan-autogen.txt 已生成（仅静态；仍缺专属 LKM，不能自动运行）");
            return "g4-runplan-autogen.txt 已生成（仅静态；仍缺专属 LKM，不能自动运行）";
        } catch (Throwable t) {
            return "g4-runplan-autogen: 生成失败 " + t;
        }
    }

    /** CPU 核心组纯列表（setItems，不用 setMessage + setSingleChoiceItems 组合——真机实测该组合列表不渲染）：首项自动（按当前可用 CPU），其后预设 main/consumer，当前选中项带「✓ 当前」，保存到 Prefs，下一发生效。 */
    private void showCpuPicker() {
        final String[] base = {"自动（推荐，优先大核 6/7）", "0/1（推荐）", "0/2", "0/3", "1/2", "2/3", "4/5", "4/6", "6/7"};
        final int[][] pairs = {{-1, -1}, {0, 1}, {0, 2}, {0, 3}, {1, 2}, {2, 3}, {4, 5}, {4, 6}, {6, 7}};
        int curMain = prefs.mainCpu();
        int curConsumer = prefs.consumerCpu();
        boolean curAuto = curMain < 0 || curConsumer < 0;
        final String[] labels = new String[base.length];
        for (int i = 0; i < pairs.length; i++) {
            boolean cur = (i == 0) ? curAuto : (!curAuto && pairs[i][0] == curMain && pairs[i][1] == curConsumer);
            labels[i] = base[i] + (cur ? " ✓ 当前" : "");
        }
        new AlertDialog.Builder(this)
                .setTitle("CPU 核心组（主核/消费核，改完下一发生效）")
                .setItems(labels, (d, which) -> {
                    prefs.setCpuPair(pairs[which][0], pairs[which][1]);
                    EventLog.append(this, which == 0
                            ? "[ui] CPU 核心组改为 自动（按当前可用 CPU，下一发生效）"
                            : ("[ui] CPU 核心组改为 main=" + pairs[which][0] + " consumer=" + pairs[which][1] + "（下一发生效）"));
                    try { if (d != null) d.dismiss(); } catch (Throwable ignored) {}
                    refreshUi();
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /** 执行策略归一化："auto" / "memstart" / "g4" / "permissive"（未知值 → auto）。 */
    private static String normStrategy(String s) {
        if ("memstart".equals(s)) return "memstart";
        if ("g4".equals(s)) return "g4";
        if ("permissive".equals(s)) return "permissive";
        return "auto";
    }

    /** 执行策略显示文本：自动（推荐） / 旧候选 pick=5 / 旧 g4 快速 / 实验（permissive）。 */
    private String strategyValueLabel() {
        String st = normStrategy(prefs.strategy());
        if ("permissive".equals(st)) return "实验（permissive）";
        if ("g4".equals(st)) return "旧 g4 快速";
        if ("memstart".equals(st)) return "旧候选 pick=5";
        return "自动（推荐）";
    }

    /** 执行策略纯列表（setItems）：自动（KASLR image 优先，旧候选兜底）/ 旧候选 pick=5 兼容 / 旧 g4 快速（短窗口，不黑屏）/ 实验：permissive 策略（仍会黑屏）；当前项带「 ✓ 当前」；保存到 Prefs，下一发生效。 */
    private void showStrategyPicker() {
        final String[] labels = {"自动（KASLR image 优先，旧候选兜底）", "旧候选 pick=5 兼容", "旧 g4 快速（短窗口，不黑屏）", "实验：permissive 策略（仍会黑屏）"};
        final String[] values = {"auto", "memstart", "g4", "permissive"};
        final String[] descs = {"自动（KASLR image 优先，旧候选兜底）", "旧候选 pick=5 兼容（lspriv memstart）", "旧 g4 快速（短窗口，不黑屏）", "实验：permissive 策略（仍会黑屏；LD_PRELOAD=libselfattr.so + policy_perm，主 binary 346a3191）"};
        String cur = normStrategy(prefs.strategy());
        final String[] shown = new String[labels.length];
        for (int i = 0; i < labels.length; i++) {
            shown[i] = labels[i] + (values[i].equals(cur) ? " ✓ 当前" : "");
        }
        new AlertDialog.Builder(this)
                .setTitle("执行策略（改完下一发生效）")
                .setItems(shown, (d, which) -> {
                    prefs.setStrategy(values[which]);
                    EventLog.append(this, "[ui] 执行策略改为 " + values[which] + "（" + descs[which] + "，下一发生效）");
                    try { if (d != null) d.dismiss(); } catch (Throwable ignored) {}
                    refreshUi();
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /** 激活方式归一化："zygote" / "soft" / "none"（未知值 → zygote）。 */
    private static String normActivation(String s) {
        if ("none".equals(s)) return "none";
        if ("soft".equals(s)) return "soft";
        return "zygote";
    }

    /** 激活方式显示文本：标准（推荐） / 软重启 / 不执行任何操作。 */
    private String activationValueLabel() {
        String m = normActivation(prefs.activationMode());
        if ("none".equals(m)) return "不执行任何操作";
        if ("soft".equals(m)) return "软重启";
        return "标准（推荐）";
    }

    /** 激活方式纯列表（setItems）：标准（停/启 zygote，推荐）/ 软重启（ksud soft-reboot）/ 不执行任何操作（只跑 exploit，不激活）；当前项带「 ✓ 当前」；保存到 Prefs，下一发生效。 */
    private void showActivationPicker() {
        final String[] labels = {"标准（停/启 zygote，推荐）", "软重启（ksud soft-reboot）", "不执行任何操作（只跑 exploit，不激活）"};
        final String[] values = {"zygote", "soft", "none"};
        String cur = normActivation(prefs.activationMode());
        final String[] shown = new String[labels.length];
        for (int i = 0; i < labels.length; i++) {
            shown[i] = labels[i] + (values[i].equals(cur) ? " ✓ 当前" : "");
        }
        new AlertDialog.Builder(this)
                .setTitle("激活方式（改完下一发生效）")
                .setItems(shown, (d, which) -> {
                    prefs.setActivationMode(values[which]);
                    EventLog.append(this, "[ui] 激活方式改为 " + values[which] + "（" + ("none".equals(values[which]) ? "不执行任何操作：只跑 exploit，不激活" : ("soft".equals(values[which]) ? "软重启 ksud soft-reboot" : "标准 stop/start zygote")) + "，下一发生效）");
                    try { if (d != null) d.dismiss(); } catch (Throwable ignored) {}
                    refreshUi();
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /** 复制日志：app_events.log 最后 200 行 + 最近一个 run_*.log 最后 100 行 → 剪贴板。 */
    private void copyLogs() {
        try {
            File ext = EventLog.dir(this);
            File ev = new File(ext, "app_events.log");
            File run = latestRunlog(ext);
            StringBuilder sb = new StringBuilder();
            sb.append("== app_events.log（最后 200 行）==\n");
            List<String> evl = EventLog.tail(ev, 200, 512 * 1024);
            if (evl.isEmpty()) sb.append("（空）\n");
            else for (String l : evl) sb.append(l).append('\n');
            sb.append("\n== ").append(run != null && run.isFile() ? run.getName() : "run_*.log").append("（最后 100 行）==\n");
            List<String> rl = run == null ? new java.util.ArrayList<String>() : EventLog.tail(run, 100, 512 * 1024);
            if (rl.isEmpty()) sb.append("（空）\n");
            else for (String l : rl) sb.append(l).append('\n');
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("lspriv_logs", sb.toString()));
            Toast.makeText(this, "日志已复制", Toast.LENGTH_SHORT).show();
        } catch (Throwable t) {
            Toast.makeText(this, "复制日志失败：" + t, Toast.LENGTH_SHORT).show();
        }
    }

    /** 最近一个 run_*.log：优先 currentRunlog，找不到就按 mtime 取 ext 下最新的 run_*.log。 */
    private File latestRunlog(File ext) {
        File f = currentRunlog(ext);
        if (f != null && f.isFile()) return f;
        File best = null;
        long bestT = -1;
        try {
            File[] fs = ext.listFiles();
            if (fs != null) {
                for (File x : fs) {
                    if (x.isFile() && x.getName().startsWith("run_") && x.getName().endsWith(".log")) {
                        if (x.lastModified() > bestT) { bestT = x.lastModified(); best = x; }
                    }
                }
            }
        } catch (Throwable ignored) {}
        return best != null ? best : f;
    }

    private void handleShizukuRow() {
        boolean ping = false, auth = false;
        try { ping = Shizuku.pingBinder(); } catch (Throwable ignored) {}
        try { if (ping) auth = Shizuku.checkSelfPermission() == 0; } catch (Throwable ignored) {}
        if (!ping) showShizukuHelp();
        else if (!auth) requestPerm();
    }

    private void requestPerm() {
        try {
            if (!Shizuku.pingBinder()) { EventLog.append(this, "[shizuku] 未运行，无法请求权限"); return; }
            if (Shizuku.checkSelfPermission() == 0) return;
            Shizuku.requestPermission(REQ_PERM);
            EventLog.append(this, "[shizuku] 已发出 requestPermission(" + REQ_PERM + ")");
        } catch (Throwable t) {
            EventLog.append(this, "[shizuku] requestPermission 异常: " + t);
        }
        refreshUi();
    }

    private void onStartClick() {
        // 兼容性自动检查：当前内核匹配不到 profile 映射表 → Toast 并阻止启动（不拿错 profile 硬跑）
        String kNow = kernelDisplay();
        if (matchKernelProfile(kNow) == null) {
            Toast.makeText(this, "未适配：当前内核 " + kNow + " 没有对应配置", Toast.LENGTH_LONG).show();
            try { EventLog.append(this, "[ui] 阻止启动：未适配内核 " + kNow + "（无对应 profile）"); } catch (Throwable ignored) {}
            return;
        }
        // g4 只在已内置整链 payload 的机型（PEAM00/PEAT00）跑；未知机型不硬跑（可用自选 boot.img 自动适配，仅静态）
        if ("g4".equals(prefs.strategy()) && Tune.deviceTarget().isEmpty()) {
            Toast.makeText(this, "未内置整链 payload：可用自选 boot.img 自动适配（仅静态）；g4 不执行", Toast.LENGTH_LONG).show();
            try { EventLog.append(this, "[ui] 阻止启动：未识别机型（" + (Build.MODEL == null ? "?" : Build.MODEL) + "），未内置整链 payload，可用自选 boot.img 自动适配（仅静态）；g4 不执行"); } catch (Throwable ignored) {}
            return;
        }
        boolean ping = false;
        try { ping = Shizuku.pingBinder(); } catch (Throwable ignored) {}
        if (!ping) { showShizukuHelp(); return; }
        boolean auth = false;
        try { auth = Shizuku.checkSelfPermission() == 0; } catch (Throwable ignored) {}
        if (!auth) {
            requestPerm();
            return;
        }
        if (!prefs.retryActive() && !prefs.inFlight()) {
            prefs.resetForNewRun();
            EventLog.append(this, "[开始] 新一轮重试：attempt 1，pick=" + Tune.pickFor(1) + "，上限 " + prefs.maxAttempts());
        } else if (!prefs.retryActive()) {
            prefs.setRetryActive(true);
            EventLog.append(this, "[开始] 继续未决 attempt " + prefs.attemptNo() + "（inFlight=true，恢复窗口判读）");
        } else {
            EventLog.append(this, "[开始] 重试已在进行中，确保服务在跑（attempt=" + prefs.attemptNo() + " pick=" + prefs.pickRank() + "）");
        }
        try {
            Intent svc = new Intent(this, RetryService.class);
            svc.setAction(RetryService.ACTION_START);
            startForegroundService(svc);
        } catch (Throwable t) {
            EventLog.append(this, "[开始] startForegroundService 失败: " + t);
        }
        refreshUi();
    }

    private void onStopClick() {
        if (!prefs.retryActive() && !prefs.inFlight()) {
            EventLog.append(this, "[停止] 当前没有进行中的重试");
            refreshUi();
            return;
        }
        EventLog.append(this, "[停止] 用户停止（retryActive=false）；若在 exploit 窗口期不杀远程 lsprivilege 进程");
        try {
            Intent svc = new Intent(this, RetryService.class);
            svc.setAction(RetryService.ACTION_STOP);
            startService(svc);
        } catch (Throwable t) {
            prefs.setRetryActive(false);
            prefs.setState(Tune.ST_STOPPED);
        }
        refreshUi();
    }

    private void showShizukuHelp() {
        final String msg = "设备崩溃重启后，Shizuku 服务会消失（没有 root 时不能自启）。\n\n"
                + "重启后先解锁一次屏幕（BOOT_COMPLETED 要解锁后才会送达，App 才能接续重试），再启动 Shizuku。\n\n"
                + "重新启动 Shizuku：\n"
                + "1. 系统设置 → 开发者选项 → 打开「无线调试」\n"
                + "2. 打开 Shizuku App，用「无线调试 / 配对」启动服务\n"
                + "3. 启动完成后回到本 App（如果重试正在进行，连上会自动接着跑）\n\n"
                + "若 Shizuku 已经在运行，这里会自动重连。";
        new AlertDialog.Builder(this)
                .setTitle("Shizuku 未运行")
                .setMessage(msg)
                .setPositiveButton("打开 Shizuku", (d, w) -> {
                    EventLog.append(this, "[!] Shizuku 未运行：打开 Shizuku，等待连接后自动继续…");
                    Intent i = null;
                    try { i = getPackageManager().getLaunchIntentForPackage("moe.shizuku.privileged.api"); } catch (Throwable ignored) {}
                    if (i != null) {
                        try { i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK); startActivity(i); return; } catch (Throwable ignored) {}
                    }
                    try { startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)); } catch (Throwable ignored) {}
                })
                .setNeutralButton("开发者选项", (d, w) -> {
                    try { startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)); } catch (Throwable ignored) {}
                })
                .setNegativeButton("取消", null)
                .show();
        refreshUi();
    }

    // ---------------------------------------------------------------- lifecycle

    @Override protected void onResume() {
        super.onResume();
        // App 进程曾在窗口期被 LMK 杀过：重新打开时若 retryActive 仍在、服务没在跑，就拉起来让 recoverInFlight 接续
        try {
            if (prefs != null && prefs.retryActive() && !RetryService.alive) {
                Intent svc = new Intent(this, RetryService.class);
                svc.setAction(RetryService.ACTION_START);
                startForegroundService(svc);
                EventLog.append(this, "[ui] onResume: retryActive=true 且 RetryService 不在跑 → 重新拉起服务");
            }
        } catch (Throwable ignored) {}
        refreshUi();
        h.removeCallbacks(tick);
        h.postDelayed(tick, 1000);
    }

    @Override protected void onPause() {
        h.removeCallbacks(tick);
        super.onPause();
    }

    @Override protected void onDestroy() {
        try {
            Shizuku.removeBinderReceivedListener(binderListener);
            Shizuku.removeBinderDeadListener(deadListener);
            Shizuku.removeRequestPermissionResultListener(permListener);
        } catch (Throwable ignored) {}
        super.onDestroy();
    }
}
