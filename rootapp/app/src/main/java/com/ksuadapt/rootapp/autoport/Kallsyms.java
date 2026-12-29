package com.ksuadapt.rootapp.autoport;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;

/**
 * 从裸 ARM64 内核 Image（4.14 风格，小端，非 PC-relative kallsyms）里离线解析 kallsyms。
 * 移植自 vmlinux-to-elf 的 KallsymsFinder（只保留 Image + 4.14 所需路径）。
 * 注意：applyRela 只在 parse 内部的拷贝上就地修改（不修改调用方传入的字节数组；原始 Image 字节保留给 AutoTarget 的零区 VAL 扫描等使用）。
 */
public final class Kallsyms {
    public static class KallsymsError extends RuntimeException {
        public KallsymsError(String m) { super(m); }
    }

    public byte[] img;
    public int numSyms;
    public long[] kernelAddresses;
    public String[] symbolNames;
    /** 基础名 → 地址（去掉类型字母，去掉 .cfi_jt/.xxx/$xxx 后缀，先出现者优先） */
    public final HashMap<String, Long> syms = new HashMap<>();
    public final HashMap<String, Long> cfi = new HashMap<>();

    public int major = 4, minor = 14;
    public String versionNumber = "";
    public String versionString = "";
    public int tokenTableOff, tokenIndexOff, tokenIndexEndOff, markersOff, namesOff, numSymsOff, offsetsOff;
    public int elemSize = 8;
    public boolean hasBaseRelative, hasAbsolutePercpu, relocatedApplied;
    public long relativeBaseAddress, kernelTextBase;
    public int relaStart = -1, relaEnd = -1, relaApplied = 0;

    private Kallsyms() {}

    public static Kallsyms parse(byte[] image) {
        Kallsyms k = new Kallsyms();
        k.img = image == null ? null : image.clone(); // 内部拷贝：applyRela 不污染调用方原始 Image（AutoTarget VAL 零区扫描需原始字节）
        k.findVersion();
        k.findTokenTable();
        k.findTokenIndex();
        k.findMarkers();
        k.findNames();
        k.findNumSyms();
        if (!k.relocatedApplied) k.findAndApplyRela();
        k.findAddresses();
        k.parseSymbolTable();
        if (k.kernelTextBase == 0) k.inferBase();
        return k;
    }

    // ------------------------------------------------------------------ version

    private void findVersion() {
        byte[] pat = "Linux version ".getBytes(StandardCharsets.US_ASCII);
        int i = find(img, pat, 0, img.length);
        if (i < 0) throw new KallsymsError("内核镜像里找不到版本字符串");
        int j = i + pat.length;
        int start = j;
        while (j < img.length) {
            int c = img[j] & 0xFF;
            if ((c >= '0' && c <= '9') || c == '.') j++; else break;
        }
        while (j > start && img[j - 1] == '.') j--;
        versionNumber = new String(img, start, j - start, StandardCharsets.US_ASCII);
        int e = j;
        while (e < img.length) {
            int c = img[e] & 0xFF;
            if (c >= 0x20 && c <= 0x7E) e++; else break;
        }
        int vlen = Math.min(e - i, 256);
        versionString = new String(img, i, vlen, StandardCharsets.US_ASCII);
        String[] p = versionNumber.split("\\.");
        try { major = Integer.parseInt(p[0]); minor = Integer.parseInt(p[1]); }
        catch (Exception ex) { major = 4; minor = 14; }
    }

    // ------------------------------------------------------------------ token table

    private void findTokenTable() {
        byte[] seq = new byte[20];
        for (int i = 0; i < 10; i++) { seq[2 * i] = (byte) ('0' + i); seq[2 * i + 1] = 0; }
        byte[][] avoid = {new byte[]{':', 0}, {0, 0}, {0, 1}, {0, 2}, "ASCII\0".getBytes(StandardCharsets.US_ASCII)};
        ArrayList<Integer> cands = new ArrayList<>();
        ArrayList<Integer> ascii = new ArrayList<>();
        int pos = 0;
        while (true) {
            int idx = find(img, seq, pos + 1, img.length);
            if (idx < 0) break;
            pos = idx;
            int after = idx + seq.length;
            boolean bad = false;
            for (byte[] av : avoid) {
                if (after + av.length <= img.length) {
                    boolean eq = true;
                    for (int q = 0; q < av.length; q++) if (img[after + q] != av[q]) { eq = false; break; }
                    if (eq) { bad = true; break; }
                }
            }
            if (bad) continue;
            cands.add(idx);
            if (after < img.length) {
                int c = img[after] & 0xFF;
                boolean alnum = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
                if (alnum) ascii.add(idx);
            }
        }
        int found;
        if (cands.size() != 1) {
            if (ascii.size() == 1) found = ascii.get(0);
            else throw new KallsymsError("kallsyms_token_table 候选 " + cands.size() + " 个");
        } else found = cands.get(0);
        int p = found - 1;
        if (p < 0 || img[p] != 0) throw new KallsymsError("token table 回溯起点不对");
        for (int t = 0; t < 48; t++) {
            for (int c = 0; c < 50; c++) {
                p--;
                if (p < 0) throw new KallsymsError("token table 回溯越界");
                int v = img[p] & 0xFF;
                if (v == 0 || v > 'z') break;
                if (c >= 49) throw new KallsymsError("token table 回溯过长");
            }
        }
        p += 1;
        p += (4 - p % 4) % 4;
        tokenTableOff = p;
    }

    private void findTokenIndex() {
        int p = tokenTableOff - 1;
        int[] offs = new int[256];
        for (int t = 0; t < 256; t++) {
            p += 1;
            offs[t] = p - tokenTableOff;
            boolean closed = false;
            for (int c = 0; c < 50; c++) {
                p += 1;
                if (p >= img.length) throw new KallsymsError("token table 越界");
                if (img[p] == 0) { closed = true; break; }
                if (c >= 49) throw new KallsymsError("token table 格式不对");
            }
            if (!closed) throw new KallsymsError("token table 格式不对");
        }
        byte[] le = new byte[512];
        for (int t = 0; t < 256; t++) { le[2 * t] = (byte) offs[t]; le[2 * t + 1] = (byte) (offs[t] >> 8); }
        int from = p;
        int to = Math.min(img.length, p + 512 + 256);
        int idx = find(img, le, from, to);
        if (idx < 0) throw new KallsymsError("kallsyms_token_index 没找到");
        tokenIndexOff = idx;
        tokenIndexEndOff = idx + 512;
    }

    private void findMarkers() {
        for (int es : new int[]{8, 4, 2}) {
            int p = tokenTableOff;
            for (int t = 0; t < 32; t++) {
                int idx = rfindZeros(img, es, 0, p);
                if (idx < 0) break;
                p = idx;
                p -= p % es;
                if (p < 0) break;
                long[] e = new long[4];
                for (int i = 0; i < 4; i++) e[i] = le(img, p + i * es, es);
                if (e[0] != 0) continue;
                boolean ok = true;
                for (int i = 1; i < 4; i++) {
                    if (e[i - 1] + 0x200 >= e[i] || e[i - 1] + 0x40000 < e[i]) { ok = false; break; }
                }
                if (ok) { markersOff = p; elemSize = es; return; }
            }
        }
        throw new KallsymsError("kallsyms_markers 没找到");
    }

    private void findNames() {
        int es = elemSize;
        int count = Math.min(3000, (tokenTableOff - markersOff) / es);
        long[] e = new long[count];
        for (int i = 0; i < count; i++) e[i] = le(img, markersOff + i * es, es);
        int len = count;
        for (int i = 1; i < count; i++) {
            if (e[i - 1] + 0x200 >= e[i] || e[i - 1] + 0x40000 < e[i]) { len = i; break; }
        }
        long last = 0;
        for (int i = 0; i < len; i++) if (e[i] != 0) last = e[i];
        int p = markersOff - (int) last;
        p += (es - p % es) % es;
        if (p <= 0) throw new KallsymsError("kallsyms_names 位置无效");
        namesOff = p;
    }

    private String[] tokenTable() {
        String[] t = new String[256];
        int p = tokenTableOff;
        for (int i = 0; i < 256; i++) {
            StringBuilder sb = new StringBuilder();
            while (p < img.length && img[p] != 0) { sb.append((char) (img[p] & 0xFF)); p++; }
            p++;
            t[i] = sb.toString();
        }
        return t;
    }

    private static final String POSSIBLE_TYPES = "ABDRTVWGINPCSUuvw-?";

    private void findNumSyms() {
        String[] tokens = tokenTable();
        int[] ex = new int[0];
        int exFilled = 0;
        while (true) {
            if (namesOff + 1 >= img.length) throw new KallsymsError("names 越界");
            int ti = img[namesOff + 1] & 0xFF;
            String tok = tokens[ti];
            char c0 = tok.isEmpty() ? '?' : tok.charAt(0);
            char lc = Character.toLowerCase(c0);
            boolean okType = ("uvw".indexOf(lc) >= 0 && POSSIBLE_TYPES.indexOf(c0) >= 0)
                    || POSSIBLE_TYPES.indexOf(Character.toUpperCase(c0)) >= 0;
            if (!okType) {
                namesOff -= 4;
                if (namesOff < 0) throw new KallsymsError("kallsyms_names 没找到");
                continue;
            }
            int n = markersOff - namesOff;
            if (n <= 0) throw new KallsymsError("kallsyms_names 位置不对");
            if (ex.length < n + 1) {
                int[] ne = new int[n + 1];
                System.arraycopy(ex, 0, ne, 0, ex.length);
                ex = ne;
            }
            for (int u = exFilled; u <= n; u++) {
                int off = markersOff - u;
                int nb = img[off] & 0xFF;
                int sz;
                if ((nb & 0x80) != 0) sz = ((nb & 0x7F) | ((img[off + 1] & 0xFF) << 7)) + 2;
                else sz = nb + 1;
                int hop = u - sz;
                if (nb == 0) ex[u] = (u <= 256) ? 0 : -1;
                else if (hop < 0 || ex[hop] == -1) ex[u] = -1;
                else ex[u] = ex[hop] + 1;
            }
            exFilled = n + 1;
            int num = ex[n];
            if (num < 256) {
                namesOff -= 4;
                if (namesOff < 0) throw new KallsymsError("kallsyms_names 没找到");
                continue;
            }
            byte[] enc = new byte[elemSize];
            long v = num;
            for (int q = 0; q < elemSize; q++) { enc[q] = (byte) (v & 0xFF); v >>>= 8; }
            int start = Math.max(0, namesOff - 256 - 20);
            int needle = rfind(img, enc, start, namesOff);
            if (needle == -1) {
                namesOff -= 4;
                if (namesOff < 0) throw new KallsymsError("kallsyms_names 没找到");
                continue;
            }
            numSyms = num;
            numSymsOff = needle;
            return;
        }
    }

    // ------------------------------------------------------------------ relocations

    private static final long R_AARCH64_ABS64 = 0x101;
    private static final long R_AARCH64_RELATIVE = 0x403;
    private static final long MIN_KERNEL_VA = 0xFFFFC00080000000L;

    private static boolean isSupportedRela(long ro, long ri) {
        long t = ri & 0xFFFFFFFFL;
        if (t != R_AARCH64_ABS64 && t != R_AARCH64_RELATIVE) return false;
        return (ro & 0xFFFF000000000000L) == 0xFFFF000000000000L;
    }

    private void findAndApplyRela() {
        int n = img.length;
        int maxRel = n - 24;
        int pos = 0;
        int bestStart = -1, bestEnd = -1, bestCount = 0;
        while (pos <= maxRel) {
            long ro = rd(img, pos), ri = rd(img, pos + 8);
            if (!isSupportedRela(ro, ri)) { pos += 8; continue; }
            int runStart = pos, cursor = pos, lastEnd = pos;
            while (cursor <= maxRel) {
                long a = rd(img, cursor), b = rd(img, cursor + 8), c = rd(img, cursor + 16);
                if (a == 0 && b == 0 && c == 0) { cursor += 24; continue; }
                if (!isSupportedRela(a, b)) break;
                cursor += 24;
                lastEnd = cursor;
            }
            int runCount = (lastEnd - runStart) / 24;
            if (runCount > bestCount) { bestStart = runStart; bestEnd = lastEnd; bestCount = runCount; }
            if (runCount < 1000) pos = runStart + 8; else pos = cursor;
        }
        if (bestCount < 1000) return;
        relaStart = bestStart;
        relaEnd = bestEnd;

        ArrayList<long[]> relas = new ArrayList<>();
        boolean hasAbs64 = false;
        long addendCandidate = 0;
        long minOffset = -1, maxOffset = 0;
        for (int p = bestStart; p < bestEnd; p += 24) {
            long ro = rd(img, p), ri = rd(img, p + 8), ra = rd(img, p + 16);
            if (ro == 0 && ri == 0 && ra == 0) continue;
            relas.add(new long[]{ro, ri, ra});
            long type = ri & 0xFFFFFFFFL;
            if (type == R_AARCH64_ABS64) hasAbs64 = true;
            else if (type == R_AARCH64_RELATIVE && (ra & 0xFFF) == 0 && Long.compareUnsigned(ra, MIN_KERNEL_VA) >= 0) {
                if (addendCandidate == 0 || Long.compareUnsigned(ra, addendCandidate) < 0) addendCandidate = ra;
            }
            if (minOffset == -1 || Long.compareUnsigned(ro, minOffset) < 0) minOffset = ro;
            if (Long.compareUnsigned(ro, maxOffset) > 0) maxOffset = ro;
        }
        long imgLen = img.length;
        long baseLow = maxOffset - (imgLen - 8);
        long baseHigh = minOffset;
        boolean fitsAddend = addendCandidate != 0
                && Long.compareUnsigned(baseLow, addendCandidate) <= 0
                && Long.compareUnsigned(addendCandidate, baseHigh) <= 0;
        long candidate;
        if (Long.compareUnsigned(baseLow, baseHigh) <= 0
                && (hasAbs64 || addendCandidate == 0 || !fitsAddend)) {
            long ALIGN = 0x80000L;
            candidate = (baseLow + ALIGN - 1) & ~(ALIGN - 1);
            if (Long.compareUnsigned(candidate, baseHigh) > 0) candidate = baseHigh & ~(ALIGN - 1);
        } else if (addendCandidate != 0) {
            candidate = addendCandidate;
        } else {
            return;
        }
        long offsetMax = img.length - 8;
        int applied = 0;
        for (long[] r : relas) {
            long ro = r[0], ri = r[1], ra = r[2];
            long offset = ro - candidate;
            if (offset < 0 || offset >= offsetMax
                    || (offset >= numSymsOff && offset < tokenIndexEndOff)) {
                kernelTextBase = 0;
                return;
            }
            long value = rd(img, (int) offset);
            if (value == ra) continue;
            if ((ri & 0xFFFFFFFFL) == R_AARCH64_ABS64) ra += candidate;
            value += ra;
            wr(img, (int) offset, value);
            applied++;
        }
        relaApplied = applied;
        relocatedApplied = true;
        kernelTextBase = candidate;
    }

    // ------------------------------------------------------------------ addresses

    private static boolean prevZero(byte[] img, int position, int size) {
        if (position < size) return false;
        for (int q = position - size; q < position; q++) if (img[q] != 0) return false;
        return true;
    }

    private void findAddresses() {
        boolean likelyHasBaseRelative = (major > 4 && major < 7) || (major == 4 && minor >= 6);
        int[][] params = likelyHasBaseRelative
                ? new int[][]{{1, 1}, {0, 0}}   // {hasBaseRelative, canSkip}
                : new int[][]{{0, 1}, {0, 0}};
        int addressByteSize = 8;
        int offsetByteSize = Math.min(4, elemSize);
        for (int[] pm : params) {
            boolean hasBaseRelative = pm[0] != 0;
            boolean canSkip = pm[1] != 0;
            int position = numSymsOff;
            while (prevZero(img, position, addressByteSize)) position -= addressByteSize;
            if (position <= 0) continue;
            long relBase = 0;
            if (hasBaseRelative) {
                position -= addressByteSize;
                if (position < 0) continue;
                relBase = rd(img, position);
                while (prevZero(img, position, offsetByteSize)) position -= offsetByteSize;
                position -= numSyms * offsetByteSize;
            } else {
                position -= numSyms * addressByteSize;
            }
            if (position < 0) continue;
            offsetsOff = position;
            long[] vals = new long[numSyms];
            if (hasBaseRelative) {
                for (int i = 0; i < numSyms; i++) {
                    long raw = le(img, position + i * offsetByteSize, offsetByteSize);
                    if (offsetByteSize == 4) vals[i] = (int) raw;
                    else if (offsetByteSize == 2) vals[i] = (short) raw;
                    else vals[i] = raw;
                }
            } else {
                for (int i = 0; i < numSyms; i++) vals[i] = rd(img, position + i * addressByteSize);
            }
            if (canSkip && hasBaseRelative && numSyms >= 3 && !(vals[0] <= vals[1] && vals[1] <= vals[2])) continue;
            if (hasBaseRelative) {
                int neg = 0;
                for (long v : vals) if (v < 0) neg++;
                if (neg / (double) numSyms >= 0.5) {
                    hasAbsolutePercpu = true;
                    relativeBaseAddress = relBase;
                    for (int i = 0; i < numSyms; i++) {
                        long v = vals[i];
                        vals[i] = v < 0 ? (relBase - 1 - v) : v;
                    }
                } else {
                    hasAbsolutePercpu = false;
                    relativeBaseAddress = relBase;
                    for (int i = 0; i < numSyms; i++) vals[i] = vals[i] + relBase;
                }
            }
            int nulls = 0;
            for (long v : vals) if (v == 0) nulls++;
            if (nulls / (double) numSyms >= 0.2) {
                if (canSkip) continue;
            }
            kernelAddresses = vals;
            this.hasBaseRelative = hasBaseRelative;
            return;
        }
        throw new KallsymsError("kallsyms addresses/offsets 没找到");
    }

    private void inferBase() {
        if (kernelAddresses == null || kernelAddresses.length == 0) return;
        long first = kernelAddresses[0];
        kernelTextBase = first & ~0xFFFFFL;
    }

    // ------------------------------------------------------------------ names

    private void parseSymbolTable() {
        String[] tokens = tokenTable();
        symbolNames = new String[numSyms];
        int position = namesOff;
        for (int i = 0; i < numSyms; i++) {
            if (position >= img.length) throw new KallsymsError("symbol names 越界");
            int length = img[position] & 0xFF;
            position++;
            if ((length & 0x80) != 0) {
                if (position >= img.length) throw new KallsymsError("symbol names 越界");
                length = (length & 0x7F) | ((img[position] & 0xFF) << 7);
                position++;
            }
            StringBuilder sb = new StringBuilder(length * 2 + 4);
            for (int q = 0; q < length; q++) {
                if (position >= img.length) throw new KallsymsError("symbol names 越界");
                sb.append(tokens[img[position] & 0xFF]);
                position++;
            }
            symbolNames[i] = sb.toString();
        }
        for (int i = 0; i < numSyms; i++) {
            String name = symbolNames[i];
            if (name == null || name.isEmpty()) continue;
            String n = name.substring(1); // strip type letter
            long a = kernelAddresses[i];
            boolean isCfi = n.endsWith(".cfi_jt");
            String t = isCfi ? n.substring(0, n.length() - 7) : n;
            int cut = -1;
            for (int q = 0; q < t.length(); q++) {
                char ch = t.charAt(q);
                if (ch == '$' || ch == '.') { cut = q; break; }
            }
            String base = cut < 0 ? t : t.substring(0, cut);
            if (base.isEmpty()) continue;
            if (isCfi) {
                if (!cfi.containsKey(base)) cfi.put(base, a);
            } else {
                if (!syms.containsKey(base)) syms.put(base, a);
            }
        }
    }

    // ------------------------------------------------------------------ helpers

    private static int find(byte[] a, byte[] pat, int from, int to) {
        if (from < 0) from = 0;
        if (to > a.length) to = a.length;
        int end = to - pat.length;
        outer:
        for (int i = from; i <= end; i++) {
            for (int j = 0; j < pat.length; j++) if (a[i + j] != pat[j]) continue outer;
            return i;
        }
        return -1;
    }

    private static int rfind(byte[] a, byte[] pat, int from, int to) {
        if (from < 0) from = 0;
        if (to > a.length) to = a.length;
        outer:
        for (int i = to - pat.length; i >= from; i--) {
            for (int j = 0; j < pat.length; j++) if (a[i + j] != pat[j]) continue outer;
            return i;
        }
        return -1;
    }

    private static int rfindZeros(byte[] a, int n, int from, int to) {
        if (to > a.length) to = a.length;
        outer:
        for (int i = to - n; i >= from; i--) {
            for (int j = 0; j < n; j++) if (a[i + j] != 0) continue outer;
            return i;
        }
        return -1;
    }

    private static long le(byte[] a, int off, int n) {
        long v = 0;
        for (int i = 0; i < n; i++) v |= ((long) (a[off + i] & 0xFF)) << (8 * i);
        return v;
    }

    private static long rd(byte[] a, int off) {
        return (a[off] & 0xFFL) | ((a[off + 1] & 0xFFL) << 8) | ((a[off + 2] & 0xFFL) << 16)
                | ((a[off + 3] & 0xFFL) << 24) | ((a[off + 4] & 0xFFL) << 32) | ((a[off + 5] & 0xFFL) << 40)
                | ((a[off + 6] & 0xFFL) << 48) | ((a[off + 7] & 0xFFL) << 56);
    }

    private static void wr(byte[] a, int off, long v) {
        for (int i = 0; i < 8; i++) a[off + i] = (byte) (v >>> (8 * i));
    }
}
