package com.ksuadapt.lspriv.autoport;

import java.util.ArrayList;
import java.util.List;

/** 极简 AArch64 解码器：只覆盖 autotarget 推导所需的指令形态（add/adrp/mrs/ldr/str/ldxr/ldaxr/stp）。 */
public final class A64 {
    public static final class Ins {
        public final int addr;
        public final String mn;
        public final String op;
        public Ins(int addr, String mn, String op) { this.addr = addr; this.mn = mn; this.op = op; }
    }

    private A64() {}

    public static List<Ins> disasm(byte[] d, long base, long startVa, int size) {
        List<Ins> out = new ArrayList<>();
        long off = startVa - base;
        if (off < 0 || off >= d.length) return out;
        int o = (int) off;
        int end = Math.min(d.length, o + size);
        long pc = startVa;
        for (int i = o; i + 4 <= end; i += 4) {
            int w = (d[i] & 0xFF) | ((d[i + 1] & 0xFF) << 8) | ((d[i + 2] & 0xFF) << 16) | ((d[i + 3] & 0xFF) << 24);
            out.add(decode(pc, w));
            pc += 4;
        }
        return out;
    }

    public static Ins decode(long pc, int w) {
        int addr = (int) pc;

        // ADD (immediate): sf 0 0 10001 sh imm12 Rn Rd
        if ((w & 0x7F000000) == 0x11000000) {
            boolean sf = (w & 0x80000000) != 0;
            int rd = w & 31, rn = (w >> 5) & 31;
            int imm12 = (w >> 10) & 0xFFF;
            boolean sh = ((w >> 22) & 1) != 0;
            long imm = sh ? ((long) imm12 << 12) : imm12;
            String op = (sf ? regX(rd, true) : regW(rd)) + ", " + (sf ? regX(rn, true) : regW(rn)) + ", " + immStr(imm);
            if (sh) op += ", lsl #12";
            return new Ins(addr, "add", op);
        }

        // ADRP: 1 immlo(31-29) 10000 immhi(23-5) Rd
        if ((w & 0x9F000000) == 0x90000000) {
            int rd = w & 31;
            long immlo = (w >>> 29) & 3;
            long immhi = (w >>> 5) & 0x7FFFF;
            long imm = (immhi << 2) | immlo;
            if ((imm & (1L << 20)) != 0) imm -= (1L << 21);
            long page = (pc & ~0xFFFL) + (imm << 12);
            return new Ins(addr, "adrp", regX(rd, false) + ", #0x" + Long.toHexString(page));
        }

        // MRS xN, sp_el0
        if ((w & 0xFFFFFFE0) == 0xD5384100) {
            return new Ins(addr, "mrs", regX(w & 31, false) + ", sp_el0");
        }

        // LDR/STR (immediate, unsigned offset): bits29-24 = 111001
        if ((w & 0x3F000000) == 0x39000000) {
            int size = w >>> 30;
            int opc = (w >> 22) & 3;
            if (opc <= 1) {
                String mn;
                if (opc == 0) mn = size == 0 ? "strb" : size == 1 ? "strh" : "str";
                else mn = size == 0 ? "ldrb" : size == 1 ? "ldrh" : "ldr";
                long imm = ((long) ((w >> 10) & 0xFFF)) << size;
                int rn = (w >> 5) & 31, rt = w & 31;
                String rtStr = size == 3 ? regX(rt, false) : regW(rt);
                String base = rn == 31 ? "sp" : "x" + rn;
                return new Ins(addr, mn, rtStr + ", [" + base + ", " + immStr(imm) + "]");
            }
        }

        // LDR/STR (register offset): size 111 0 0 1 opc 1 Rm option(13-12) S 10 Rn Rt
        if ((w & 0x3F200C00) == 0x38200800) {
            int size = w >>> 30;
            int opc = (w >> 22) & 3;
            if (opc == 0 || opc == 1) {
                String mn;
                if (opc == 0) mn = size == 0 ? "strb" : size == 1 ? "strh" : "str";
                else mn = size == 0 ? "ldrb" : size == 1 ? "ldrh" : "ldr";
                int rm = (w >> 16) & 31, rn = (w >> 5) & 31, rt = w & 31, opt = (w >> 13) & 7, sbit = (w >> 12) & 1;
                String rtStr = size == 3 ? regX(rt, false) : regW(rt);
                String base = rn == 31 ? "sp" : "x" + rn;
                String idx;
                if (opt == 3 || opt == 2) idx = "x" + rm;
                else idx = "w" + rm;
                if (sbit != 0) idx += ", lsl #" + size;
                return new Ins(addr, mn, rtStr + ", [" + base + ", " + idx + "]");
            }
        }

        // LDXR / LDAXR (word)
        if ((w & 0x3FFFFC00) == 0x085F7C00 || (w & 0x3FFFFC00) == 0x085FFC00) {
            boolean acq = (w & 0x3FFFFC00) == 0x085FFC00;
            int size = w >>> 30;
            int rn = (w >> 5) & 31, rt = w & 31;
            String rtStr = size == 3 ? regX(rt, false) : regW(rt);
            String base = rn == 31 ? "sp" : "x" + rn;
            return new Ins(addr, acq ? "ldaxr" : "ldxr", rtStr + ", [" + base + "]");
        }

        // STP (64-bit, signed offset): 10 101 0 010 ...
        if ((w & 0xFFC00000) == 0xA9000000) {
            int rt = w & 31, rn = (w >> 5) & 31, rt2 = (w >> 10) & 31;
            int imm7 = (w >> 15) & 0x7F;
            if ((imm7 & 0x40) != 0) imm7 -= 128;
            long imm = (long) imm7 * 8;
            String base = rn == 31 ? "sp" : "x" + rn;
            String op = regX(rt, false) + ", " + regX(rt2, false) + ", [" + base
                    + (imm != 0 ? ", #0x" + Long.toHexString(imm) : "") + "]";
            return new Ins(addr, "stp", op);
        }

        return new Ins(addr, "", "");
    }

    private static String regX(int r, boolean sp) {
        if (r == 31) return sp ? "sp" : "xzr";
        return "x" + r;
    }

    private static String regW(int r) {
        if (r == 31) return "wzr";
        return "w" + r;
    }

    private static String immStr(long v) {
        if (v >= 0 && v < 10) return "#" + v;
        return "#0x" + Long.toHexString(v);
    }
}
