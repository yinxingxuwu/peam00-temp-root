package com.ksuadapt.rootapp.autoport;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.zip.GZIPInputStream;

/**
 * 从 Android boot.img（header v0-v4）里切出 kernel 并解压。
 * 输入还可以是：raw Image（直接返回）、gzip 压缩的 Image、ELF（原样返回，由上层判断）。
 */
public final class BootImg {
    private BootImg() {}

    public static boolean isBootImg(byte[] f) {
        return f != null && f.length > 8 && startsWith(f, "ANDROID!");
    }

    /** 返回解压后的内核 Image 字节；不是 boot.img 时原样返回。 */
    public static byte[] extractKernel(byte[] file) throws IOException {
        if (file == null || file.length < 8) throw new IOException("文件太小");
        if (startsWith(file, "ANDROID!")) return fromAndroidBoot(file);
        if (startsWith(file, "VNDRBOOT")) throw new IOException("这是 vendor_boot，请选 boot.img");
        if ((file[0] & 0xFF) == 0x1F && (file[1] & 0xFF) == 0x8B) return gunzip(file);
        return file;
    }

    private static byte[] fromAndroidBoot(byte[] f) throws IOException {
        long kernelSize = le32(f, 8) & 0xFFFFFFFFL;
        long page = 2048;
        int ver = 0;
        if (f.length >= 0x2C) {
            page = le32(f, 0x24) & 0xFFFFFFFFL;
            ver = (int) (le32(f, 0x28) & 0xFFFFFFFFL);
        }
        if (ver >= 3) page = 4096;
        if (page < 512 || page > 65536 || (page & (page - 1)) != 0) page = 4096;
        long off = ver >= 3 ? 4096 : page;
        if (kernelSize <= 0 || off + kernelSize > f.length)
            throw new IOException("boot.img 内核大小无效（kernel_size=" + kernelSize + "，header v" + ver + "）");
        byte[] k = new byte[(int) kernelSize];
        System.arraycopy(f, (int) off, k, 0, (int) kernelSize);
        if (k.length > 2 && (k[0] & 0xFF) == 0x1F && (k[1] & 0xFF) == 0x8B) return gunzip(k);
        return k;
    }

    public static byte[] gunzip(byte[] in) throws IOException {
        GZIPInputStream gz = new GZIPInputStream(new ByteArrayInputStream(in));
        ByteArrayOutputStream bos = new ByteArrayOutputStream(in.length * 3);
        byte[] buf = new byte[65536];
        int n;
        while ((n = gz.read(buf)) > 0) bos.write(buf, 0, n);
        gz.close();
        return bos.toByteArray();
    }

    private static boolean startsWith(byte[] d, String s) {
        if (d.length < s.length()) return false;
        for (int i = 0; i < s.length(); i++) if ((d[i] & 0xFF) != s.charAt(i)) return false;
        return true;
    }

    private static int le32(byte[] d, int o) {
        return (d[o] & 0xFF) | ((d[o + 1] & 0xFF) << 8) | ((d[o + 2] & 0xFF) << 16) | ((d[o + 3] & 0xFF) << 24);
    }
}
