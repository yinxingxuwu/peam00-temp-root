package com.ksuadapt.lspriv;

import android.content.Context;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 通过 Shizuku shell 把 6 个 assets 部署到 /data/local/tmp/lspriv/。
 * asset 名 → 远端名走 Tune.remoteName()：lsprivilege 部署为 lspriv_bin_a1e25f41
 * （旧 lsprivilege 路径 inode 被窗口毒过，mv/stat Permission denied，不再碰旧路径）。
 * 流程（每个文件）：cat > name.tmp（pipe，失败 base64 兜底）→ md5sum 校验 → mv -f；
 * 最后 chmod（755: lsprivilege/bpfread_abs/keyadd；644: 其余）→ wc -c 核对大小。
 * 注意：只能在非窗口期调用（窗口期由调用方保证不进入这里）。
 */
public final class Deployer {
    private Deployer() {}

    private static void log(Context ctx, String s) {
        EventLog.append(ctx, s);
    }

    private static boolean md5TmpOk(String tmpPath, String want) {
        try {
            ShizukuShell.Res r = ShizukuShell.sh("md5sum '" + tmpPath + "' 2>/dev/null", 30);
            return r.rc == 0 && r.out != null && r.out.startsWith(want);
        } catch (Throwable t) { return false; }
    }

    /** permissive 策略下 bpfread_abs 改部署为 bpfread_abs.bin（bpfread_abs 让位给 bpfread_wrapper.sh 包装脚本）；其余不变。 */
    static String remoteFor(String name, boolean perm) {
        if (perm && "bpfread_abs".equals(name)) return Tune.PERM_BPFREAD_BIN;
        return Tune.remoteName(name);
    }

    public static boolean deployAll(Context ctx) {
        final boolean perm = "permissive".equals(new Prefs(ctx).strategy());
        ShizukuShell.Res mk = ShizukuShell.sh("mkdir -p " + Tune.DEVICE_DIR + " && chmod 755 " + Tune.DEVICE_DIR, 20);
        if (mk.rc != 0) {
            log(ctx, "[deploy] mkdir -p 失败 rc=" + mk.rc + " " + mk.all());
            return false;
        }
        log(ctx, "[deploy] 开始部署 " + Tune.ASSETS.length + " 个文件 → " + Tune.DEVICE_DIR);

        Map<String, Integer> sizes = new LinkedHashMap<>();
        int ok = 0;

        for (int i = 0; i < Tune.ASSETS.length; i++) {
            String name = Tune.ASSETS[i];
            String want = Tune.ASSET_MD5[i];
            byte[] data;
            try {
                data = ShizukuShell.readAsset(ctx, name);
            } catch (Throwable t) {
                log(ctx, "[deploy] 读 asset 失败 " + name + ": " + t);
                return false;
            }
            String got = ShizukuShell.md5hex(data);
            if (!want.equals(got)) {
                log(ctx, "[deploy] asset md5 与预期不符 " + name + " got=" + got + " want=" + want);
                return false;
            }
            sizes.put(name, data.length);
            String remote = remoteFor(name, perm);
            String tag = remote.equals(name) ? name : (name + "->" + remote);
            String tmp = Tune.DEVICE_DIR + "/" + remote + ".tmp";
            String dst = Tune.DEVICE_DIR + "/" + remote;
            boolean good = false;
            String via = "";
            for (int tryNo = 0; tryNo < 2 && !good; tryNo++) {
                ShizukuShell.sh("rm -f '" + tmp + "'", 20);
                try {
                    ShizukuShell.writePipe(tmp, data);
                } catch (Throwable tw) {
                    log(ctx, "[deploy] " + tag + " pipe 失败: " + tw.getMessage());
                }
                good = md5TmpOk(tmp, want);
                via = "pipe";
                if (!good) {
                    ShizukuShell.sh("rm -f '" + tmp + "'", 20);
                    try {
                        ShizukuShell.writeBase64(tmp, data);
                    } catch (Throwable tb) {
                        log(ctx, "[deploy] " + tag + " base64 失败: " + tb.getMessage());
                    }
                    good = md5TmpOk(tmp, want);
                    via = "base64";
                }
                if (!good) log(ctx, "[deploy] " + tag + " md5 不匹配，重写 (try " + (tryNo + 1) + ")");
            }
            if (good) {
                ShizukuShell.Res mv = ShizukuShell.sh("mv -f '" + tmp + "' '" + dst + "'", 30);
                if (mv.rc != 0) {
                    good = false;
                    log(ctx, "[deploy] " + tag + " mv 失败: " + mv.all());
                }
            }
            if (good) ok++;
            log(ctx, "[deploy] " + tag + " " + data.length + "B md5=" + want + " " + (good ? "OK(" + via + ")" : "FAILED"));
            if (!good) return false;
        }

        StringBuilder ch = new StringBuilder("chmod 755");
        for (String name : Tune.ASSETS) {
            if (Tune.isExecAsset(name)) ch.append(" ").append(Tune.DEVICE_DIR).append("/").append(remoteFor(name, perm));
        }
        ch.append(" && chmod 644");
        for (String name : Tune.ASSETS) {
            if (!Tune.isExecAsset(name)) ch.append(" ").append(Tune.DEVICE_DIR).append("/").append(remoteFor(name, perm));
        }
        ShizukuShell.Res chR = ShizukuShell.sh(ch.toString(), 20);
        if (chR.rc != 0) {
            log(ctx, "[deploy] chmod 失败 rc=" + chR.rc + " " + chR.all());
            return false;
        }
        log(ctx, "[deploy] chmod 755: " + Tune.REMOTE_LSPRIVILEGE + " " + Tune.REMOTE_LSPRIVILEGE_LEGACY + (perm ? " " + Tune.PERM_BPFREAD_BIN : " bpfread_abs") + " keyadd; 644: profile.bin test_cert.der kernelsu22v-signed.ko" + (perm ? "（permissive：bpfread_abs 名由 bpfread_wrapper.sh 覆盖）" : ""));

        // 核对存在与大小
        StringBuilder szCmd = new StringBuilder();
        for (String name : Tune.ASSETS) {
            if (szCmd.length() > 0) szCmd.append("; ");
            szCmd.append("wc -c < ").append(Tune.DEVICE_DIR).append("/").append(remoteFor(name, perm));
        }
        ShizukuShell.Res szR = ShizukuShell.sh(szCmd.toString(), 30);
        String[] gotSizes = szR.out == null ? new String[0] : szR.out.trim().split("\\s+");
        boolean sizeOk = gotSizes.length == Tune.ASSETS.length;
        StringBuilder check = new StringBuilder("[deploy] 大小核对:");
        for (int i = 0; i < Tune.ASSETS.length; i++) {
            String name = Tune.ASSETS[i];
            String remote = remoteFor(name, perm);
            int expect = sizes.get(name);
            long actual = -1;
            if (i < gotSizes.length) {
                try { actual = Long.parseLong(gotSizes[i].trim()); } catch (Throwable ignored) {}
            }
            boolean m = actual == expect;
            if (!m) sizeOk = false;
            check.append(" ").append(remote).append("=").append(actual).append(m ? "✓" : "✗(期望" + expect + ")");
        }
        log(ctx, check.toString());
        if (!sizeOk) return false;

        log(ctx, "[deploy] 完成 " + ok + "/" + Tune.ASSETS.length + " 全部校验通过");
        return ok == Tune.ASSETS.length;
    }

    // ---------------------------------------------------------------- g4（旧 g4 快速方案）部署

    /**
     * g4 策略：按机型（Tune.deviceTarget()：peam00/peat00）把对应 7 个 g4 assets 部署到 /data/local/tmp/cb1。
     *   PEAM00：assets/g4/（g4k250、launch_probe156.sh、profile-peam00.json、kernelsu22v-signed.ko、bpfread_abs、keyadd、test_cert.der）
     *   PEAT00：assets/g4_peat00/（g4k249_peat00、launch_probe151_peat00.sh、profile-peat00.json、kernelsu21v-peat00-signed.ko、bpfread_abs、keyadd、test_cert.der）
     * 流程同 deployAll：cat > name.tmp（pipe，失败 base64 兜底）→ md5sum 校验 → mv -f；
     * chmod 755 按机型 exec 表；其余 644；wc -c 核对大小；日志 [deploy-g4]；未知机型不部署（g4 不硬跑）。
     */
    public static boolean deployG4(Context ctx) {
        String target = Tune.deviceTarget();
        if (target.isEmpty()) {
            log(ctx, "[deploy-g4] 未识别机型：未内置整链 payload，可用自选 boot.img 自动适配（仅静态）；不部署/不运行 g4");
            return false;
        }
        String[] assets = Tune.g4Assets(target);
        String[] md5s = Tune.g4AssetMd5(target);
        String prefix = Tune.g4AssetPrefix(target);
        ShizukuShell.Res mk = ShizukuShell.sh("mkdir -p " + Tune.G4_DEVICE_DIR + " && chmod 755 " + Tune.G4_DEVICE_DIR, 20);
        if (mk.rc != 0) {
            log(ctx, "[deploy-g4] mkdir -p 失败 rc=" + mk.rc + " " + mk.all());
            return false;
        }
        log(ctx, "[deploy-g4] 开始部署 " + assets.length + " 个文件（target=" + target + "，asset 前缀 " + prefix + "）→ " + Tune.G4_DEVICE_DIR);
        Map<String, Integer> sizes = new LinkedHashMap<>();
        int ok = 0;
        for (int i = 0; i < assets.length; i++) {
            String name = assets[i];
            String want = md5s[i];
            byte[] data;
            try {
                data = ShizukuShell.readAsset(ctx, prefix + name);
            } catch (Throwable t) {
                log(ctx, "[deploy-g4] 读 asset 失败 " + prefix + name + ": " + t);
                return false;
            }
            String got = ShizukuShell.md5hex(data);
            if (!want.equals(got)) {
                log(ctx, "[deploy-g4] asset md5 与预期不符 " + prefix + name + " got=" + got + " want=" + want);
                return false;
            }
            sizes.put(name, data.length);
            String tmp = Tune.G4_DEVICE_DIR + "/" + name + ".tmp";
            String dst = Tune.G4_DEVICE_DIR + "/" + name;
            boolean good = false;
            String via = "";
            for (int tryNo = 0; tryNo < 2 && !good; tryNo++) {
                ShizukuShell.sh("rm -f '" + tmp + "'", 20);
                try { ShizukuShell.writePipe(tmp, data); } catch (Throwable tw) { log(ctx, "[deploy-g4] " + name + " pipe 失败: " + tw.getMessage()); }
                good = md5TmpOk(tmp, want);
                via = "pipe";
                if (!good) {
                    ShizukuShell.sh("rm -f '" + tmp + "'", 20);
                    try { ShizukuShell.writeBase64(tmp, data); } catch (Throwable tb) { log(ctx, "[deploy-g4] " + name + " base64 失败: " + tb.getMessage()); }
                    good = md5TmpOk(tmp, want);
                    via = "base64";
                }
                if (!good) log(ctx, "[deploy-g4] " + name + " md5 不匹配，重写 (try " + (tryNo + 1) + ")");
            }
            if (good) {
                ShizukuShell.Res mv = ShizukuShell.sh("mv -f '" + tmp + "' '" + dst + "'", 30);
                if (mv.rc != 0) { good = false; log(ctx, "[deploy-g4] " + name + " mv 失败: " + mv.all()); }
            }
            if (good) ok++;
            log(ctx, "[deploy-g4] " + name + " " + data.length + "B md5=" + want + " " + (good ? "OK(" + via + ")" : "FAILED"));
            if (!good) return false;
        }
        StringBuilder ch = new StringBuilder("chmod 755");
        for (String name : assets) if (Tune.isG4ExecAssetFor(target, name)) ch.append(" ").append(Tune.G4_DEVICE_DIR).append("/").append(name);
        ch.append(" && chmod 644");
        for (String name : assets) if (!Tune.isG4ExecAssetFor(target, name)) ch.append(" ").append(Tune.G4_DEVICE_DIR).append("/").append(name);
        ShizukuShell.Res chR = ShizukuShell.sh(ch.toString(), 20);
        if (chR.rc != 0) { log(ctx, "[deploy-g4] chmod 失败 rc=" + chR.rc + " " + chR.all()); return false; }
        StringBuilder chlog = new StringBuilder("[deploy-g4] chmod 755:");
        for (String name : assets) if (Tune.isG4ExecAssetFor(target, name)) chlog.append(" ").append(name);
        chlog.append("; 644:");
        for (String name : assets) if (!Tune.isG4ExecAssetFor(target, name)) chlog.append(" ").append(name);
        log(ctx, chlog.toString());
        StringBuilder szCmd = new StringBuilder();
        for (String name : assets) {
            if (szCmd.length() > 0) szCmd.append("; ");
            szCmd.append("wc -c < ").append(Tune.G4_DEVICE_DIR).append("/").append(name);
        }
        ShizukuShell.Res szR = ShizukuShell.sh(szCmd.toString(), 30);
        String[] gotSizes = szR.out == null ? new String[0] : szR.out.trim().split("\\s+");
        boolean sizeOk = gotSizes.length == assets.length;
        StringBuilder check = new StringBuilder("[deploy-g4] 大小核对:");
        for (int i = 0; i < assets.length; i++) {
            String name = assets[i];
            int expect = sizes.get(name);
            long actual = -1;
            if (i < gotSizes.length) { try { actual = Long.parseLong(gotSizes[i].trim()); } catch (Throwable ignored) {} }
            boolean m = actual == expect;
            if (!m) sizeOk = false;
            check.append(" ").append(name).append("=").append(actual).append(m ? "✓" : "✗(期望" + expect + ")");
        }
        log(ctx, check.toString());
        if (!sizeOk) return false;
        log(ctx, "[deploy-g4] 完成 " + ok + "/" + assets.length + " 全部校验通过（target=" + target + "，profile=" + Tune.g4ProfileName(target) + "，probe=" + Tune.g4ProbeOut(target) + "，运行 payload=" + Tune.runtimePayloadNote(target) + "）");
        return ok == assets.length;
    }

    // ---------------------------------------------------------------- permissive（不黑屏）额外部署

    /**
     * 仅 strategy=permissive 时调用（在 deployAll 成功后、启动 lspriv 前安全期）：额外部署 3 个资产到 /data/local/tmp/lspriv，日志前缀 [deploy-perm]。
     *   bpfread_wrapper.sh → bpfread_abs（755，覆盖原 bpfread_abs；原 bpfread_abs 已由 deployAll 部署为 bpfread_abs.bin）
     *   libselfattr.so → libselfattr.so（755）
     *   policy_perm → policy_perm（644）
     * md5/size 校验同 deployAll；只能在非窗口期调用。
     */
    public static boolean deployPermExtras(Context ctx) {
        final String[] asset = {"bpfread_wrapper.sh", "libselfattr.so", "policy_perm"};
        final String[] names = {"bpfread_abs", "libselfattr.so", "policy_perm"};
        final boolean[] exe = {true, true, false};
        String[] remotes = new String[asset.length];
        for (int i = 0; i < asset.length; i++) remotes[i] = Tune.DEVICE_DIR + "/" + names[i];
        log(ctx, "[deploy-perm] 开始部署 " + asset.length + " 个 permissive 额外文件 → " + Tune.DEVICE_DIR);
        Map<String, Integer> sizes = new LinkedHashMap<>();
        int ok = 0;
        for (int i = 0; i < asset.length; i++) {
            byte[] data;
            try { data = ShizukuShell.readAsset(ctx, asset[i]); } catch (Throwable t) { log(ctx, "[deploy-perm] 读 asset 失败 " + asset[i] + ": " + t); return false; }
            String got = ShizukuShell.md5hex(data);
            String want = Tune.PERM_ASSET_MD5[i];
            if (!want.equals(got)) { log(ctx, "[deploy-perm] asset md5 与预期不符 " + asset[i] + " got=" + got + " want=" + want); return false; }
            sizes.put(asset[i], data.length);
            String dst = remotes[i];
            String tmp = dst + ".tmp";
            boolean good = false;
            String via = "";
            for (int tryNo = 0; tryNo < 2 && !good; tryNo++) {
                ShizukuShell.sh("rm -f '" + tmp + "'", 20);
                try { ShizukuShell.writePipe(tmp, data); } catch (Throwable tw) { log(ctx, "[deploy-perm] " + asset[i] + " pipe 失败: " + tw.getMessage()); }
                good = md5TmpOk(tmp, want);
                via = "pipe";
                if (!good) {
                    ShizukuShell.sh("rm -f '" + tmp + "'", 20);
                    try { ShizukuShell.writeBase64(tmp, data); } catch (Throwable tb) { log(ctx, "[deploy-perm] " + asset[i] + " base64 失败: " + tb.getMessage()); }
                    good = md5TmpOk(tmp, want);
                    via = "base64";
                }
                if (!good) log(ctx, "[deploy-perm] " + asset[i] + " md5 不匹配，重写 (try " + (tryNo + 1) + ")");
            }
            if (good) {
                ShizukuShell.Res mv = ShizukuShell.sh("mv -f '" + tmp + "' '" + dst + "'", 30);
                if (mv.rc != 0) { good = false; log(ctx, "[deploy-perm] " + names[i] + " mv 失败: " + mv.all()); }
            }
            if (good) {
                ShizukuShell.Res ch = ShizukuShell.sh("chmod " + (exe[i] ? "755" : "644") + " '" + dst + "'", 20);
                if (ch.rc != 0) { good = false; log(ctx, "[deploy-perm] " + names[i] + " chmod 失败: " + ch.all()); }
            }
            if (good) ok++;
            log(ctx, "[deploy-perm] " + asset[i] + "→" + names[i] + " " + data.length + "B md5=" + want + " " + (good ? "OK(" + via + ")" : "FAILED"));
            if (!good) return false;
        }
        StringBuilder szCmd = new StringBuilder();
        for (int i = 0; i < remotes.length; i++) {
            if (szCmd.length() > 0) szCmd.append("; ");
            szCmd.append("wc -c < '").append(remotes[i]).append("'");
        }
        ShizukuShell.Res szR = ShizukuShell.sh(szCmd.toString(), 30);
        String[] gotSizes = szR.out == null ? new String[0] : szR.out.trim().split("\\s+");
        boolean sizeOk = gotSizes.length == remotes.length;
        StringBuilder check = new StringBuilder("[deploy-perm] 大小核对:");
        for (int i = 0; i < remotes.length; i++) {
            int expect = sizes.get(asset[i]);
            long actual = -1;
            if (i < gotSizes.length) { try { actual = Long.parseLong(gotSizes[i].trim()); } catch (Throwable ignored) {} }
            boolean m = actual == expect;
            if (!m) sizeOk = false;
            check.append(" ").append(names[i]).append("=").append(actual).append(m ? "✓" : "✗(期望" + expect + ")");
        }
        log(ctx, check.toString());
        if (!sizeOk) return false;
        log(ctx, "[deploy-perm] 完成 " + ok + "/3 全部校验通过（bpfread_abs 755 wrapper 覆盖，bpfread_abs.bin 755，libselfattr.so 755，policy_perm 644）");
        return ok == 3;
    }
}
