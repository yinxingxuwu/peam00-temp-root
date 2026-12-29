package com.ksuadapt.lspriv.autoport;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.util.zip.GZIPInputStream;

/**
 * 从 Android boot.img（header v0-v4）里切出 kernel 并解压。
 * 输入还可以是：raw Image（直接读）、gzip 压缩的 Image、ELF（原样返回，由上层判断）。
 *
 * 流式读取：不把整个 boot.img 读入内存。先读头部 4KB → 跳到 kernel 偏移 →
 * GZIPInputStream（或原始 Image 直读）→ 按 gzip 尾部 ISIZE 预分配后一次读入。
 */
public final class BootImg {
    private BootImg() {}

    /** 可重复打开「从头开始」的输入流（SAF 的 Uri 每次 openInputStream 都从头读）。 */
    public interface Opener {
        InputStream open() throws IOException;
    }

    private static final int HEADER_LEN = 4096;

    public static boolean isBootImg(byte[] f) {
        return f != null && f.length > 8 && startsWith(f, 0, f.length, "ANDROID!");
    }

    /** 兼容旧接口：整文件在内存里时使用（宿主 CLI / 回归）。 */
    public static byte[] extractKernel(final byte[] file) throws IOException {
        if (file == null || file.length < 8) throw new IOException("文件太小");
        return extractKernel(new Opener() {
            @Override public InputStream open() { return new ByteArrayInputStream(file); }
        }, file.length);
    }

    /**
     * 流式提取内核 Image。只分配最终 Image 一份内存。
     * @param opener 每次调用都应返回一个从文件头开始的新输入流
     * @param totalSize 文件总字节数；未知传 -1（仅 boot.img 可在未知大小时工作）
     */
    public static byte[] extractKernel(Opener opener, long totalSize) throws IOException {
        byte[] head = new byte[HEADER_LEN];
        int hn;
        try (InputStream in = opener.open()) {
            hn = readUpTo(in, head, 0, HEADER_LEN);
        }
        if (hn < 8) throw new IOException("文件太小");
        if (startsWith(head, 0, hn, "ANDROID!")) {
            return fromAndroidBoot(opener, head, hn, totalSize);
        }
        if (startsWith(head, 0, hn, "VNDRBOOT")) throw new IOException("这是 vendor_boot，请选 boot.img");
        if ((head[0] & 0xFF) == 0x1F && (head[1] & 0xFF) == 0x8B) {
            return gunzipFile(opener, totalSize);
        }
        // raw Image 直读
        if (totalSize < 0 || totalSize > Integer.MAX_VALUE - 8) {
            throw new IOException("无法确定文件大小，不能直读原始 Image（size=" + totalSize + "）");
        }
        byte[] img = new byte[(int) totalSize];
        try (InputStream in = opener.open()) {
            readFully(in, img, 0, img.length);
        }
        return img;
    }

    private static byte[] fromAndroidBoot(Opener opener, byte[] head, int hn, long totalSize) throws IOException {
        long kernelSize = le32(head, 8) & 0xFFFFFFFFL;
        long page = 2048;
        int ver = 0;
        if (hn >= 0x2C) {
            page = le32(head, 0x24) & 0xFFFFFFFFL;
            ver = le32(head, 0x28);
        }
        if (ver >= 3) page = 4096;
        if (page < 512 || page > 65536 || (page & (page - 1)) != 0) page = 4096;
        long off = ver >= 3 ? 4096 : page;
        if (kernelSize <= 0 || kernelSize > Integer.MAX_VALUE - 8) {
            throw new IOException("boot.img 内核大小无效（kernel_size=" + kernelSize + "，header v" + ver + "）");
        }
        if (totalSize >= 0 && off + kernelSize > totalSize) {
            throw new IOException("boot.img 内核大小无效（kernel_size=" + kernelSize + "，header v" + ver + "）");
        }
        // 看 kernel 区域头两个字节是不是 gzip
        int m0, m1;
        try (InputStream in = opener.open()) {
            skipFully(in, off);
            m0 = in.read();
            m1 = in.read();
        }
        if (m0 == 0x1F && m1 == 0x8B) {
            long isize = gzipIsizeAt(opener, off + kernelSize - 4);
            return gunzipRegion(opener, off, isize);
        }
        byte[] k = new byte[(int) kernelSize];
        try (InputStream in = opener.open()) {
            skipFully(in, off);
            readFully(in, k, 0, k.length);
        }
        return k;
    }

    private static byte[] gunzipFile(Opener opener, long totalSize) throws IOException {
        if (totalSize < 4 || totalSize > Integer.MAX_VALUE - 8) {
            throw new IOException("无法确定 gzip 文件大小（size=" + totalSize + "）");
        }
        long isize = gzipIsizeAt(opener, totalSize - 4);
        try (InputStream in = opener.open()) {
            try (GZIPInputStream gz = new GZIPInputStream(in)) {
                return readGzip(gz, isize);
            }
        }
    }

    private static byte[] gunzipRegion(Opener opener, long off, long isize) throws IOException {
        try (InputStream in = opener.open()) {
            skipFully(in, off);
            try (GZIPInputStream gz = new GZIPInputStream(in)) {
                return readGzip(gz, isize);
            }
        }
    }

    private static byte[] readGzip(InputStream gz, long isize) throws IOException {
        if (isize <= 0 || isize > Integer.MAX_VALUE - 8) {
            throw new IOException("gzip 尾部 ISIZE 无效（" + isize + "）");
        }
        byte[] out = new byte[(int) isize];
        readFully(gz, out, 0, out.length);
        return out;
    }

    private static long gzipIsizeAt(Opener opener, long trailerPos) throws IOException {
        byte[] t = new byte[4];
        try (InputStream in = opener.open()) {
            skipFully(in, trailerPos);
            readFully(in, t, 0, 4);
        }
        return (t[0] & 0xFFL) | ((t[1] & 0xFFL) << 8) | ((t[2] & 0xFFL) << 16) | ((t[3] & 0xFFL) << 24);
    }

    /** 兼容旧接口：整块 gzip 数据解压（不再用于 App 的 boot.img 路径）。 */
    public static byte[] gunzip(byte[] in) throws IOException {
        try (GZIPInputStream gz = new GZIPInputStream(new ByteArrayInputStream(in))) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(Math.max(1024, in.length * 2));
            byte[] buf = new byte[65536];
            int n;
            while ((n = gz.read(buf)) > 0) bos.write(buf, 0, n);
            return bos.toByteArray();
        }
    }

    private static int readUpTo(InputStream in, byte[] buf, int off, int len) throws IOException {
        int got = 0;
        while (got < len) {
            int n = in.read(buf, off + got, len - got);
            if (n < 0) break;
            got += n;
        }
        return got;
    }

    private static void readFully(InputStream in, byte[] buf, int off, int len) throws IOException {
        int got = 0;
        while (got < len) {
            int n = in.read(buf, off + got, len - got);
            if (n < 0) throw new EOFException("提前结束（还差 " + (len - got) + " 字节）");
            got += n;
        }
    }

    private static void skipFully(InputStream in, long n) throws IOException {
        long rem = n;
        byte[] scratch = null;
        while (rem > 0) {
            long s = in.skip(rem);
            if (s > 0) { rem -= s; continue; }
            if (scratch == null) scratch = new byte[8192];
            int chunk = (int) Math.min(scratch.length, rem);
            int r = in.read(scratch, 0, chunk);
            if (r < 0) throw new EOFException("跳过位置超出文件");
            rem -= r;
        }
    }

    private static boolean startsWith(byte[] d, int off, int len, String s) {
        if (len < s.length()) return false;
        for (int i = 0; i < s.length(); i++) if ((d[off + i] & 0xFF) != s.charAt(i)) return false;
        return true;
    }

    private static int le32(byte[] d, int o) {
        return (d[o] & 0xFF) | ((d[o + 1] & 0xFF) << 8) | ((d[o + 2] & 0xFF) << 16) | ((d[o + 3] & 0xFF) << 24);
    }
}
