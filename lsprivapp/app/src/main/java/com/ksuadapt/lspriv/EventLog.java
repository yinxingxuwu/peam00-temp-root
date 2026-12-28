package com.ksuadapt.lspriv;

import android.content.Context;

import java.io.File;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * App 事件日志（外部专属目录 app_events.log，拿不到外部目录时退回内部 filesDir）。
 * 以及本地文件 tail 工具（窗口期只用 Java File 读，不经过 shell）。
 */
public final class EventLog {
    private EventLog() {}

    public static File dir(Context c) {
        File d = null;
        try { d = c.getExternalFilesDir(null); } catch (Throwable ignored) {}
        if (d == null) d = c.getFilesDir();
        if (d != null && !d.exists()) d.mkdirs();
        return d;
    }

    public static File file(Context c) {
        return new File(dir(c), "app_events.log");
    }

    private static String ts() {
        return new SimpleDateFormat("MM-dd HH:mm:ss", Locale.US).format(new Date());
    }

    public static synchronized void append(Context c, String line) {
        try {
            File f = file(c);
            FileOutputStream fo = new FileOutputStream(f, true);
            try {
                fo.write((ts() + " " + line + "\n").getBytes(StandardCharsets.UTF_8));
            } finally {
                fo.close();
            }
        } catch (Throwable ignored) {}
    }

    /** 读文件最后 maxLines 行（最多读末尾 maxBytes 字节；从行边界开始，避免截断 UTF-8 半个字符）。 */
    public static List<String> tail(File f, int maxLines, int maxBytes) {
        List<String> out = new ArrayList<>();
        if (f == null || !f.isFile()) return out;
        RandomAccessFile raf = null;
        try {
            raf = new RandomAccessFile(f, "r");
            long len = raf.length();
            int toRead = (int) Math.min(len, (long) maxBytes);
            long start = len - toRead;
            byte[] buf = new byte[toRead];
            raf.seek(start);
            raf.readFully(buf);
            String s = new String(buf, StandardCharsets.UTF_8);
            if (start > 0) {
                int nl = s.indexOf('\n');
                s = (nl >= 0 && nl + 1 < s.length()) ? s.substring(nl + 1) : "";
            }
            String[] lines = s.split("\r?\n");
            int from = Math.max(0, lines.length - maxLines);
            for (int i = from; i < lines.length; i++) {
                if (!lines[i].isEmpty()) out.add(lines[i]);
            }
        } catch (Throwable ignored) {
        } finally {
            if (raf != null) {
                try { raf.close(); } catch (Throwable ignored) {}
            }
        }
        return out;
    }

    public static String tailText(File f, int maxLines, int maxBytes) {
        List<String> ls = tail(f, maxLines, maxBytes);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < ls.size(); i++) {
            if (i > 0) sb.append('\n');
            sb.append(ls.get(i));
        }
        return sb.toString();
    }
}
