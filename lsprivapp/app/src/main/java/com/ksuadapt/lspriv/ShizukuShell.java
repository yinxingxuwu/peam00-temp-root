package com.ksuadapt.lspriv;

import android.util.Base64;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

import rikka.shizuku.Shizuku;
import rikka.shizuku.ShizukuRemoteProcess;

/**
 * Shizuku shell 通道封装（uid 2000 shell 域，等价于 adb shell）。
 * 注意：窗口期（lsprivilege 运行中）调用方不得调用这里的任何方法。
 */
public final class ShizukuShell {
    private ShizukuShell() {}

    public static class Res {
        public int rc = -999;
        public String out = "";
        public String err = "";

        public String all() {
            String e = err == null ? "" : err.trim();
            return (out == null ? "" : out.trim()) + (e.isEmpty() ? "" : "\n[err] " + e);
        }
    }

    public static boolean ping() {
        try { return Shizuku.pingBinder(); } catch (Throwable t) { return false; }
    }

    public static boolean authorized() {
        try { return ping() && Shizuku.checkSelfPermission() == 0; } catch (Throwable t) { return false; }
    }

    public static boolean ready() { return authorized(); }

    private static void copy(InputStream is, StringBuilder sb) {
        try {
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) > 0) sb.append(new String(buf, 0, n, StandardCharsets.UTF_8));
        } catch (Throwable ignored) {}
    }

    public static Res sh(String cmd) { return sh(cmd, 90); }

    /** 执行 sh -c cmd，等待最多 timeoutSec 秒；超时会 destroy 该远程进程（窗口期不要调用）。 */
    public static Res sh(String cmd, int timeoutSec) {
        Res r = new Res();
        ShizukuRemoteProcess p = null;
        try {
            final ShizukuRemoteProcess proc = Shizuku.newProcess(new String[]{"sh", "-c", cmd}, null, null);
            p = proc;
            final StringBuilder sb = new StringBuilder();
            final StringBuilder eb = new StringBuilder();
            Thread t1 = new Thread(() -> copy(proc.getInputStream(), sb));
            Thread t2 = new Thread(() -> copy(proc.getErrorStream(), eb));
            t1.setDaemon(true); t2.setDaemon(true);
            t1.start(); t2.start();
            boolean fin = p.waitForTimeout(timeoutSec, TimeUnit.SECONDS);
            if (!fin) {
                try { p.destroy(); } catch (Throwable ignored) {}
            }
            t1.join(1500); t2.join(1500);
            int rc = -999;
            if (fin) {
                try { rc = p.exitValue(); } catch (Throwable ignored) { rc = -999; }
            }
            r.rc = rc;
            r.out = sb.toString().trim();
            r.err = eb.toString().trim();
        } catch (Throwable t) {
            r.rc = -998;
            r.err = String.valueOf(t);
        }
        return r;
    }

    public static String bootId() {
        try {
            Res r = sh("cat /proc/sys/kernel/random/boot_id 2>/dev/null", 20);
            if (r.rc != 0) return "";
            String s = r.out == null ? "" : r.out.trim();
            // 只接受看起来像 uuid 的值，避免把错误串当 boot_id
            return s.matches("[0-9a-fA-F\\-]{8,}") ? s : "";
        } catch (Throwable t) { return ""; }
    }

    public static int ksuCount() {
        try {
            Res r = sh("grep -c kernelsu /proc/modules 2>/dev/null", 20);
            String s = r.out == null ? "" : r.out.trim();
            return Integer.parseInt(s);
        } catch (Throwable t) { return 0; }
    }

    /** 写文件到 stdin（cat > path），返回后调用方自行校验 md5。 */
    public static void writePipe(String path, byte[] data) throws Exception {
        ShizukuRemoteProcess p = null;
        try {
            p = Shizuku.newProcess(new String[]{"sh", "-c", "cat > '" + path + "'"}, null, null);
            OutputStream os = p.getOutputStream();
            os.write(data);
            os.flush();
            os.close();
        } catch (Throwable tw) {
            if (p != null) { try { p.destroy(); } catch (Throwable ignored) {} }
            throw new Exception("pipe write: " + tw);
        }
        boolean fin = p.waitForTimeout(120, TimeUnit.SECONDS);
        if (!fin) {
            try { p.destroy(); } catch (Throwable ignored) {}
            throw new Exception("pipe timeout 120s");
        }
        int rc = -1;
        String err = "";
        try { rc = p.exitValue(); } catch (Throwable ignored) {}
        if (rc != 0) {
            StringBuilder sb = new StringBuilder();
            try { copy(p.getErrorStream(), sb); } catch (Throwable ignored) {}
            err = sb.toString().trim();
            throw new Exception("cat rc=" + rc + (err.isEmpty() ? "" : " err=" + err));
        }
    }

    /** base64 追加写（pipe 失败时的兜底）。 */
    public static void writeBase64(String path, byte[] data) throws Exception {
        String b64 = Base64.encodeToString(data, Base64.NO_WRAP);
        int chunk = 60000;
        for (int off = 0; off < b64.length(); off += chunk) {
            String part = b64.substring(off, Math.min(off + chunk, b64.length()));
            Res r = sh("printf '%s' '" + part + "' | base64 -d >> '" + path + "'", 60);
            if (r.rc != 0) throw new Exception("base64 chunk rc=" + r.rc + " " + r.all());
        }
    }

    public static byte[] readAsset(android.content.Context ctx, String name) throws Exception {
        InputStream is = ctx.getAssets().open(name);
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
            return bos.toByteArray();
        } finally {
            try { is.close(); } catch (Throwable ignored) {}
        }
    }

    public static String md5hex(byte[] data) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("MD5");
            byte[] d = md.digest(data);
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format(java.util.Locale.US, "%02x", b));
            return sb.toString();
        } catch (Throwable t) { return ""; }
    }
}
