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

    public static boolean deployAll(Context ctx) {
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
            String remote = Tune.remoteName(name);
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
            if (Tune.isExecAsset(name)) ch.append(" ").append(Tune.DEVICE_DIR).append("/").append(Tune.remoteName(name));
        }
        ch.append(" && chmod 644");
        for (String name : Tune.ASSETS) {
            if (!Tune.isExecAsset(name)) ch.append(" ").append(Tune.DEVICE_DIR).append("/").append(Tune.remoteName(name));
        }
        ShizukuShell.Res chR = ShizukuShell.sh(ch.toString(), 20);
        if (chR.rc != 0) {
            log(ctx, "[deploy] chmod 失败 rc=" + chR.rc + " " + chR.all());
            return false;
        }
        log(ctx, "[deploy] chmod 755: " + Tune.REMOTE_LSPRIVILEGE + " " + Tune.REMOTE_LSPRIVILEGE_LEGACY + " bpfread_abs keyadd; 644: profile.bin test_cert.der kernelsu22v-signed.ko");

        // 核对存在与大小
        StringBuilder szCmd = new StringBuilder();
        for (String name : Tune.ASSETS) {
            if (szCmd.length() > 0) szCmd.append("; ");
            szCmd.append("wc -c < ").append(Tune.DEVICE_DIR).append("/").append(Tune.remoteName(name));
        }
        ShizukuShell.Res szR = ShizukuShell.sh(szCmd.toString(), 30);
        String[] gotSizes = szR.out == null ? new String[0] : szR.out.trim().split("\\s+");
        boolean sizeOk = gotSizes.length == Tune.ASSETS.length;
        StringBuilder check = new StringBuilder("[deploy] 大小核对:");
        for (int i = 0; i < Tune.ASSETS.length; i++) {
            String name = Tune.ASSETS[i];
            String remote = Tune.remoteName(name);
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
}
