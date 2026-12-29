package com.ksuadapt.lspriv;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * BOOT_COMPLETED：若 retryActive 仍为 true，自动拉起 RetryService 从下一 attempt 继续。
 * （Shizuku 重启后不会自启；Service 会停在 WAIT_SHIZUKU，等用户启动 Shizuku 后 binder 重连自动继续。）
 * retryActive=false 时：上次会话残留的 DONE/ACT_FAILED/GAVE_UP/STOPPED 在**真实重启（boot_id 变了）后**才不成立 → 归零为 IDLE。
 * 注意：zygote/system_server 软重启也会发 BOOT_COMPLETED 并涨 BOOT_COUNT，但 boot_id 不变、KernelSU 仍在 → 同一 boot_id 时保留状态（不清 DONE）。
 */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) return;
        Prefs p = new Prefs(context);
        if (!p.retryActive()) {
            String st = p.state();
            String before = p.bootIdBefore();
            String localBid = Tune.readBootIdLocal();
            // boot_id 为唯一判据：同一 boot_id = 软重启（BOOT_COUNT 可能涨了），保留 DONE/状态，不 resetAfterBoot
            if (!localBid.isEmpty() && !before.isEmpty() && localBid.equals(before)) {
                EventLog.append(context, "[boot] BOOT_COMPLETED 同一 boot_id（软重启），保留状态 " + st + "（attempt=" + p.attemptNo() + "）");
                return;
            }
            // 本地 boot_id 读不到时才用 BOOT_COUNT fallback（BC 未变 → 也视为同 boot，保留状态）
            if (localBid.isEmpty()) {
                int bcSaved = p.bootCount();
                int bcNow = -1;
                try { bcNow = android.provider.Settings.Global.getInt(context.getContentResolver(), android.provider.Settings.Global.BOOT_COUNT, -1); } catch (Throwable ignored) {}
                boolean bcChanged = bcSaved >= 0 && bcNow >= 0 && bcNow != bcSaved;
                if (!bcChanged) {
                    EventLog.append(context, "[boot] BOOT_COMPLETED 但读不到 local boot_id 且 BOOT_COUNT 未变，保留状态 " + st + "（attempt=" + p.attemptNo() + "）");
                    return;
                }
            }
            boolean stale = Tune.ST_DONE.equals(st) || Tune.ST_ACT_FAILED.equals(st)
                    || Tune.ST_GAVE_UP.equals(st) || Tune.ST_STOPPED.equals(st) || Tune.ST_NO_ACTIVATE.equals(st);
            if (stale) {
                p.resetAfterBoot();
                EventLog.append(context, "[boot] BOOT_COMPLETED，retryActive=false，上次会话状态 " + st
                        + " 重启后失效 → IDLE（attempt=1 pick=" + Tune.pickFor(1) + "）");
            } else {
                EventLog.append(context, "[boot] BOOT_COMPLETED，但 retryActive=false（state=" + st + "），不启动重试");
            }
            return;
        }
        EventLog.append(context, "[boot] BOOT_COMPLETED，retryActive=true，拉起 RetryService（attempt=" + p.attemptNo()
                + " pick=" + p.pickRank() + " inFlight=" + p.inFlight() + "）");
        try {
            Intent svc = new Intent(context, RetryService.class);
            svc.setAction(RetryService.ACTION_START);
            context.startForegroundService(svc);
        } catch (Throwable t) {
            EventLog.append(context, "[boot] startForegroundService 失败: " + t);
        }
    }
}
