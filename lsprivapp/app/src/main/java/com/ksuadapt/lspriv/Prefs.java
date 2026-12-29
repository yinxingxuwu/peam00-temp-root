package com.ksuadapt.lspriv;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * 重试状态持久化（SharedPreferences "lspriv_state"）。
 * 字段：retryActive / attemptNo / pickRank / bootIdBefore / state
 * 以及恢复所需的 inFlight / windowStartedWall / bootCount / maxAttempts。
 *
 * attemptNo = 当前（或下一次）attempt 序号，1-based。
 * inFlight = 该 attempt 已发起、尚未有结论（窗口/激活/探针阶段）；跨进程/重启恢复用。
 */
public class Prefs {
    private static final String NAME = "lspriv_state";
    private final SharedPreferences sp;

    public Prefs(Context c) {
        sp = c.getApplicationContext().getSharedPreferences(NAME, Context.MODE_PRIVATE);
    }

    public boolean retryActive() { return sp.getBoolean("retryActive", false); }
    public int attemptNo() { return sp.getInt("attemptNo", 1); }
    public int pickRank() { return sp.getInt("pickRank", Tune.pickFor(1)); }
    public int maxAttempts() { return sp.getInt("maxAttempts", Tune.MAX_ATTEMPTS_DEFAULT); }
    public String bootIdBefore() { return sp.getString("bootIdBefore", ""); }
    public boolean inFlight() { return sp.getBoolean("inFlight", false); }
    public String state() { return sp.getString("state", Tune.ST_IDLE); }
    public long windowStartedWall() { return sp.getLong("windowStartedWall", 0L); }
    public int bootCount() { return sp.getInt("bootCount", -1); }
    public boolean stopRequested() { return sp.getBoolean("stopRequested", false); }

    public void setRetryActive(boolean v) { sp.edit().putBoolean("retryActive", v).commit(); }
    public void setAttemptNo(int v) { sp.edit().putInt("attemptNo", v).commit(); }
    public void setPickRank(int v) { sp.edit().putInt("pickRank", v).commit(); }
    public void setBootIdBefore(String v) { sp.edit().putString("bootIdBefore", v == null ? "" : v).commit(); }
    public void setInFlight(boolean v) { sp.edit().putBoolean("inFlight", v).commit(); }
    public void setState(String v) { sp.edit().putString("state", v == null ? Tune.ST_IDLE : v).commit(); }
    public void setWindowStartedWall(long v) { sp.edit().putLong("windowStartedWall", v).commit(); }
    public void setBootCount(int v) { sp.edit().putInt("bootCount", v).commit(); }
    public void setMaxAttempts(int v) { sp.edit().putInt("maxAttempts", v).commit(); }
    public void setStopRequested(boolean v) { sp.edit().putBoolean("stopRequested", v).commit(); }

    /** 新一轮：attemptNo=1、pick 按 PICK_ORDER[0]、清 inFlight/bootIdBefore。maxAttempts 保留。 */
    public void resetForNewRun() {
        sp.edit()
                .putBoolean("retryActive", true)
                .putBoolean("inFlight", false)
                .putBoolean("stopRequested", false)
                .putInt("attemptNo", 1)
                .putInt("pickRank", Tune.pickFor(1))
                .putString("bootIdBefore", "")
                .putLong("windowStartedWall", 0L)
                .putInt("bootCount", -1)
                .putString("state", Tune.ST_QUEUED)
                .commit();
    }

    /** 发起/恢复一个 attempt 时写入（inFlight=true）。 */
    public void beginAttempt(int attemptNo, int pickRank, String bootId, long wallNow, int bootCount) {
        sp.edit()
                .putBoolean("retryActive", true)
                .putBoolean("inFlight", true)
                .putBoolean("stopRequested", false)
                .putInt("attemptNo", attemptNo)
                .putInt("pickRank", pickRank)
                .putString("bootIdBefore", bootId == null ? "" : bootId)
                .putLong("windowStartedWall", wallNow)
                .putInt("bootCount", bootCount)
                .putString("state", Tune.ST_QUEUED)
                .commit();
    }

    /** 推进到下一 attempt（清 inFlight）。 */
    public void nextAttempt(int nextNo, int pickRank) {
        sp.edit()
                .putInt("attemptNo", nextNo)
                .putInt("pickRank", pickRank)
                .putBoolean("inFlight", false)
                .putString("bootIdBefore", "")
                .putLong("windowStartedWall", 0L)
                .putInt("bootCount", -1)
                .putString("state", Tune.ST_QUEUED)
                .commit();
    }

    /**
     * BOOT_COMPLETED 且 retryActive=false 时清理上次会话的残留状态：
     * 重启后旧 boot 的 DONE/ACT_FAILED/GAVE_UP/STOPPED 已不成立 → 回到 IDLE、attempt=1/pick=PICK_ORDER[0]。
     * 只由 BootReceiver 在非重试状态下调用；retryActive=true 的恢复路径不碰这里。
     */
    public void resetAfterBoot() {
        sp.edit()
                .putBoolean("retryActive", false)
                .putBoolean("inFlight", false)
                .putBoolean("stopRequested", false)
                .putInt("attemptNo", 1)
                .putInt("pickRank", Tune.pickFor(1))
                .putString("bootIdBefore", "")
                .putLong("windowStartedWall", 0L)
                .putInt("bootCount", -1)
                .putString("state", Tune.ST_IDLE)
                .commit();
    }

    // ---- CPU 核心组（main / consumer；默认 -1/-1 = 自动：按当前可用 CPU） ----
    public int mainCpu() { return sp.getInt("mainCpu", -1); }
    public int consumerCpu() { return sp.getInt("consumerCpu", -1); }
    /** true = 自动（按 /proc/self/status Cpus_allowed_list 取前两个 CPU）。 */
    public boolean cpuAuto() { return mainCpu() < 0 || consumerCpu() < 0; }

    /** 选择 CPU 核心组（下一发生效；运行中改也只在下一 attempt 生效）；自动传 -1/-1。 */
    public void setCpuPair(int mainCpu, int consumerCpu) {
        sp.edit()
                .putInt("mainCpu", mainCpu)
                .putInt("consumerCpu", consumerCpu)
                .commit();
    }

    // ---- 执行策略（"auto" = KASLR image 优先、旧候选兜底；"memstart" = 旧候选 pick=5 兼容模式） ----
    // strategy：auto / memstart / g4 / permissive（未知值归 auto；旧 "soft" → auto）
    public String strategy() {
        String v = sp.getString("strategy", "auto");
        if ("memstart".equals(v) || "g4".equals(v) || "permissive".equals(v)) return v;
        return "auto";
    }
    public void setStrategy(String v) {
        sp.edit().putString("strategy", ("memstart".equals(v) || "g4".equals(v) || "permissive".equals(v)) ? v : "auto").commit();
    }

    // ---- 激活方式（"zygote" = 标准 stop/start zygote（默认）；"soft" = 软重启（ksud soft-reboot）；"none" = 不执行任何激活操作（只跑 exploit）） ----
    // 旧值/未知值归一为 "zygote"。
    public String activationMode() {
        String v = sp.getString("activationMode", "zygote");
        if ("none".equals(v)) return "none";
        if ("soft".equals(v)) return "soft";
        return "zygote";
    }
    public void setActivationMode(String v) {
        sp.edit().putString("activationMode", ("none".equals(v) || "soft".equals(v)) ? v : "zygote").commit();
    }

    // ---- 确认来源（"local" = 本地 .auto_activate.log ACT_DONE；"probe" = Shizuku 探针 lspd/zygiskd64） ----
    public String confirmSource() { return sp.getString("confirmSource", ""); }
    public void setConfirmSource(String v) { sp.edit().putString("confirmSource", v == null ? "" : v).commit(); }

    // ---- 防黑屏（开始前保存三项原始系统设置并临时调整；结束/下次连接时恢复） ----
    public boolean antiBlackout() { return sp.getBoolean("antiBlackout", true); }
    public void setAntiBlackout(boolean v) { sp.edit().putBoolean("antiBlackout", v).commit(); }
    public boolean antiBlackoutSaved() { return sp.getBoolean("antiBlackoutSaved", false); }
    public String antiBlackoutOrigTimeout() { return sp.getString("antiBlackoutOrigTimeout", ""); }
    public String antiBlackoutOrigStay() { return sp.getString("antiBlackoutOrigStay", ""); }
    public String antiBlackoutOrigLock() { return sp.getString("antiBlackoutOrigLock", ""); }
    public void saveAntiBlackoutOrig(String timeout, String stay, String lock) {
        sp.edit().putBoolean("antiBlackoutSaved", true)
                .putString("antiBlackoutOrigTimeout", timeout == null ? "" : timeout)
                .putString("antiBlackoutOrigStay", stay == null ? "" : stay)
                .putString("antiBlackoutOrigLock", lock == null ? "" : lock)
                .commit();
    }
    public void clearAntiBlackoutSaved() {
        sp.edit().putBoolean("antiBlackoutSaved", false)
                .putString("antiBlackoutOrigTimeout", "").putString("antiBlackoutOrigStay", "").putString("antiBlackoutOrigLock", "")
                .commit();
    }
}
