package com.ksuadapt.rootapp.autoport;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 自动推导 g4/ksu414 的 target 常量（Java 移植自 tools/autotarget.py，规则一一对应）。
 * 无法确定的项进 unknown，不猜。
 */
public final class AutoTarget {
    /** 本工具链只对 4.14 内核的布局验证过；其他主版本直接判 unsupported，不产出半截结果。 */
    public static final String SUPPORTED_RELEASE_PREFIX = "4.14.";

    public static boolean isSupportedRelease(String release) {
        return release != null && release.startsWith(SUPPORTED_RELEASE_PREFIX);
    }

    public static String unsupportedMessage(String release) {
        String cur = (release == null || release.isEmpty()) ? "未知" : release;
        return "仅支持 4.14 内核（当前 " + cur + "）";
    }

    public static final class Result {
        public final LinkedHashMap<String, Object> derived = new LinkedHashMap<>();
        public final ArrayList<String> unknown = new ArrayList<>();
        public boolean supported = true;
        public String release;
        public long base;
        public long stext;
    }

    private static final Pattern P_ADD3 = Pattern.compile("(x\\d+), (x\\d+), #(0x[0-9a-f]+)");
    private static final Pattern P_LDROFF = Pattern.compile("\\[(x\\d+), #(0x[0-9a-f]+)\\]");
    private static final Pattern P_ADRP = Pattern.compile("(x\\d+), #(0x[0-9a-f]+)");
    private static final Pattern P_ADD2 = Pattern.compile("x\\d+, x\\d+, #(0x[0-9a-f]+)");
    private static final Pattern P_HASH = Pattern.compile("#(0x[0-9a-f]+)");

    private AutoTarget() {}

    private static void put(Result r, String k, Object v) {
        if (v == null) r.unknown.add(k);
        else r.derived.put(k, v);
    }

    public static Result derive(byte[] d, Kallsyms ks, String release) {
        Result r = new Result();
        r.release = release;
        if (!isSupportedRelease(release)) { r.supported = false; return r; }
        HashMap<String, Long> syms = ks.syms, cfi = ks.cfi;
        long base = 0;

        Long stext = syms.get("_stext");
        put(r, "stext", stext);
        if (stext == null || stext == 0) return r;
        base = stext - 0x1000L;
        r.base = base;
        r.stext = stext;
        put(r, "image_base", base);

        // ---- task offsets ----
        // comm: __set_task_comm: add xN, xM, #imm ; ... ; strb wzr, [xN, xR]
        Long comm = null;
        List<A64.Ins> ins = dis(d, base, syms, "__set_task_comm", 0x300);
        for (int idx = 0; idx < ins.size(); idx++) {
            A64.Ins i = ins.get(idx);
            if (!i.mn.equals("add")) continue;
            Matcher m = P_ADD3.matcher(i.op);
            if (!m.lookingAt()) continue;
            long imm = parseHex(m.group(3));
            if (imm < 0x200 || imm > 0x2000) continue;
            String reg = m.group(1);
            Pattern pr = Pattern.compile("\\[" + reg + "[,\\]]");
            int to = Math.min(ins.size(), idx + 16);
            boolean hit = false;
            for (int q = idx; q < to; q++) {
                A64.Ins x = ins.get(q);
                if (x.mn.equals("strb") && pr.matcher(x.op).find()) { hit = true; break; }
            }
            if (hit) { comm = imm; break; }
        }
        put(r, "task_comm", comm);

        // cred / real_cred: commit_creds: mrs xN, sp_el0 ; ldr xA,[xN,#immA] ; ldr xB,[xN,#immB]
        Long rc = null, cr = null;
        ins = dis(d, base, syms, "commit_creds", 0x300);
        for (int idx = 0; idx < ins.size(); idx++) {
            A64.Ins i = ins.get(idx);
            if (!(i.mn.equals("mrs") && i.op.contains("sp_el0"))) continue;
            String reg = i.op.split(",")[0].trim();
            Pattern pr = Pattern.compile("(x\\d+), \\[" + reg + ", #(0x[0-9a-f]+)\\]");
            ArrayList<Long> got = new ArrayList<>();
            int to = Math.min(ins.size(), idx + 12);
            for (int q = idx + 1; q < to; q++) {
                A64.Ins j = ins.get(q);
                Matcher m = pr.matcher(j.op);
                if (j.mn.equals("ldr") && m.lookingAt()) got.add(parseHex(m.group(2)));
            }
            if (got.size() >= 2) { rc = got.get(0); cr = got.get(1); }
            break;
        }
        put(r, "task_real_cred", rc);
        put(r, "task_cred", cr);

        // sched: prio 0x8c / static 0x90 / normal 0x94 / sched_class from __sched_setscheduler
        ins = dis(d, base, syms, "__sched_setscheduler", 0x900);
        List<Long> woffs = offsFromIns(ins, 1);
        List<Long> xoffs = offsFromIns(ins, 0);
        if (woffs.contains(0x8cL) && woffs.contains(0x90L)) {
            put(r, "task_prio", 0x8cL);
            put(r, "task_static_prio", 0x90L);
            put(r, "task_normal_prio", 0x94L);
        } else {
            put(r, "task_prio", null);
            put(r, "task_static_prio", null);
            put(r, "task_normal_prio", null);
        }
        Long sc = null;
        for (long o : xoffs) if (o >= 0x90 && o <= 0xc0) { sc = o; break; }
        put(r, "task_sched_class", sc);

        // pi fields from rt_mutex_adjust_prio_chain
        Long piLock = null, piW = null, piL = null, piB = null;
        ins = dis(d, base, syms, "rt_mutex_adjust_prio_chain", 0x700);
        for (A64.Ins i : ins) {
            if (!i.mn.equals("add")) continue;
            Matcher m = P_ADD2.matcher(i.op);
            if (m.lookingAt()) {
                long v = parseHex(m.group(1));
                if (v >= 0x800 && v <= 0xa00) { piLock = v; break; }
            }
        }
        if (piLock != null) {
            TreeSet<Long> xs = new TreeSet<>();
            for (long o : offsFromIns(ins, 0)) if (o > piLock && o < piLock + 0x60) xs.add(o);
            ArrayList<Long> xl = new ArrayList<>(xs);
            if (xl.size() >= 2) { piW = xl.get(0); piL = xl.get(1); }
            if (xl.size() >= 3) piB = xl.get(xl.size() - 1);
        }
        put(r, "task_pi_lock", piLock);
        put(r, "task_pi_waiters", piW);
        put(r, "task_pi_leftmost", piL);
        put(r, "task_pi_blocked_on", piB);

        // ---- init_task via "swapper" ----
        Long initTask = null;
        if (comm != null) {
            byte[] needle = "swapper\0".getBytes(StandardCharsets.US_ASCII);
            int i = 0;
            while (true) {
                int idx = indexOf(d, needle, i);
                if (idx < 0) break;
                long va = idx + base;
                long t = va - comm;
                Long p0 = u32(d, base, t + 0x8c);
                Long p1 = u32(d, base, t + 0x90);
                Long p2 = u32(d, base, t + 0x94);
                if (p0 != null && p0 == 120L && p1 != null && p1 == 120L && (p2 == null || p2 == 120L)) {
                    initTask = t;
                    break;
                }
                i = idx + 1;
            }
        }
        put(r, "init_task", initTask);

        // ---- init_cred via prepare_kernel_cred ----
        Long initCred = null;
        ins = dis(d, base, syms, "prepare_kernel_cred", 0x400);
        for (int idx = 0; idx < ins.size() && initCred == null; idx++) {
            A64.Ins i = ins.get(idx);
            if (!i.mn.equals("adrp")) continue;
            Matcher m = P_ADRP.matcher(i.op);
            if (!m.lookingAt()) continue;
            String reg = m.group(1);
            long page = parseHex(m.group(2));
            int to = Math.min(ins.size(), idx + 4);
            for (int q = idx + 1; q < to; q++) {
                A64.Ins j = ins.get(q);
                if (!(j.mn.equals("add") && j.op.startsWith(reg + ", "))) continue;
                Matcher mm = P_HASH.matcher(j.op);
                if (!mm.find()) continue;
                long tgt = page + parseHex(mm.group(1));
                boolean hasStr = false, hasLdx = false;
                int to2 = Math.min(ins.size(), q + 8);
                for (int k = q + 1; k < to2; k++) {
                    A64.Ins x = ins.get(k);
                    if (x.mn.equals("str") && x.op.startsWith("wzr, [") && x.op.contains(reg)) hasStr = true;
                    if ((x.mn.equals("ldxr") || x.mn.equals("ldaxr")) && x.op.contains(reg)) hasLdx = true;
                }
                if (hasStr && hasLdx) { initCred = tgt; break; }
            }
        }
        put(r, "init_cred", initCred);

        // ---- selinux_state via selinux_init (stp xzr, xzr, [reg]) ----
        Long selinuxState = null;
        ins = dis(d, base, syms, "selinux_init", 0x100);
        for (int idx = 0; idx < ins.size() && selinuxState == null; idx++) {
            A64.Ins i = ins.get(idx);
            if (!i.mn.equals("adrp")) continue;
            Matcher m = P_ADRP.matcher(i.op);
            if (!m.lookingAt()) continue;
            String reg = m.group(1);
            long page = parseHex(m.group(2));
            int to = Math.min(ins.size(), idx + 4);
            for (int q = idx + 1; q < to; q++) {
                A64.Ins j = ins.get(q);
                if (!(j.mn.equals("add") && j.op.startsWith(reg + ", "))) continue;
                Matcher mm = P_HASH.matcher(j.op);
                if (!mm.find()) continue;
                long tgt = page + parseHex(mm.group(1));
                if (q + 1 < ins.size()) {
                    A64.Ins nx = ins.get(q + 1);
                    if (nx.mn.equals("stp") && nx.op.contains("xzr, xzr, [") && nx.op.contains(reg)) {
                        selinuxState = tgt;
                        break;
                    }
                }
            }
        }
        put(r, "selinux_state", selinuxState);

        // ---- sys_call_table via cfi reloc ----
        LinkedHashMap<Long, Long> rel = findRela(d);
        LinkedHashMap<Long, Integer> votes = new LinkedHashMap<>();
        Object[][] anchors = {{57L, "sys_close"}, {97L, "sys_unshare"}, {268L, "sys_setns"}};
        for (Object[] an : anchors) {
            Long a = cfi.get((String) an[1]);
            if (a == null) continue;
            long nr = (Long) an[0];
            for (Map.Entry<Long, Long> e : rel.entrySet()) {
                if (e.getValue().equals(a)) {
                    long b = e.getKey() - 8 * nr;
                    Integer old = votes.get(b);
                    votes.put(b, old == null ? 1 : old + 1);
                }
            }
        }
        Long sct = null;
        int bestV = -1;
        for (Map.Entry<Long, Integer> e : votes.entrySet()) {
            if (e.getValue() > bestV) { bestV = e.getValue(); sct = e.getKey(); }
        }
        put(r, "sys_call_table", sct);

        // ---- fops / mntns via cfi reloc (取最高地址 = 数据副本) ----
        Long mntns = null;
        Long aM = cfi.get("mntns_get");
        if (aM != null) {
            for (Map.Entry<Long, Long> e : rel.entrySet()) {
                if (e.getValue().equals(aM)) {
                    long b = e.getKey() - 0x18;
                    Long v = u32(d, base, b + 0x10);
                    if (v != null && v == 0x20000) mntns = b;
                }
            }
            if (mntns == null) {
                boolean any = false;
                long best = 0;
                for (Map.Entry<Long, Long> e : rel.entrySet()) {
                    if (e.getValue().equals(aM)) {
                        long c = e.getKey() - 0x18;
                        if (!any || Long.compareUnsigned(c, best) > 0) { best = c; any = true; }
                    }
                }
                if (any) mntns = best;
            }
        }
        put(r, "mntns_ops", mntns);
        put(r, "proc_mounts_ops", pickFops(cfi, rel, "mounts_open", 0x60));
        put(r, "proc_mountinfo_ops", pickFops(cfi, rel, "mountinfo_open", 0x60));
        put(r, "proc_mountstats_ops", pickFops(cfi, rel, "mountstats_open", 0x60));

        // ---- fair_sched_class via dequeue_task_fair cfi reloc slot ----
        // sched_class 结构中 enqueue_task_fair / dequeue_task_fair 相邻（dequeue 槽 = enqueue 槽 + 8）。
        // 收集所有 rel 值为 dequeue_task_fair 的槽并逐个校验 rel.get(slot-8)==enqueue_task_fair（enq 符号缺失时接受）与可选 pick_next_task_fair=slot+0x20 / put_prev_task_fair=slot+0x28；
        // 唯一通过 → 采用；多个通过（如 Reno3/A9：真 fair_sched_class 紧邻 idle_sched_class 簇 + vendor 的 fair 函数表副本）→ 用邻域含 idle 类函数指针（switched_to_idle / prio_changed_idle / pick_next_task_idle）消歧，恰一个命中才采用；
        // 仍不唯一/校验不过 → null（进 unknown），不猜。
        Long fairSched = null;
        Long deq = syms.get("dequeue_task_fair");
        Long enq = syms.get("enqueue_task_fair");
        if (deq != null) {
            Long pick = syms.get("pick_next_task_fair");
            Long putPrev = syms.get("put_prev_task_fair");
            ArrayList<Long> valid = new ArrayList<>();
            for (Map.Entry<Long, Long> e : rel.entrySet()) {
                if (!e.getValue().equals(deq)) continue;
                long slot = e.getKey();
                Long prev = rel.get(slot - 8);
                boolean enqOk = (enq == null) || enq.equals(prev);
                Long pickRel = rel.get(slot + 0x20);
                boolean pickOk = (pick == null) || (pickRel != null && pickRel.equals(pick));
                Long putPrevRel = rel.get(slot + 0x28);
                boolean putOk = (putPrev == null) || (putPrevRel != null && putPrevRel.equals(putPrev));
                if (enqOk && pickOk && putOk) valid.add(slot);
            }
            if (valid.size() == 1) {
                fairSched = valid.get(0);
            } else if (valid.size() > 1) {
                // 邻域消歧：真 fair_sched_class 与 idle_sched_class 同属 sched_class 对象簇（slot±0x80 内有 idle 类函数指针）；
                // vendor 的 fair 函数表副本不含 idle 邻域。
                Long idleMark1 = syms.get("switched_to_idle");
                Long idleMark2 = syms.get("prio_changed_idle");
                Long idleMark3 = syms.get("pick_next_task_idle");
                ArrayList<Long> adj = new ArrayList<>();
                for (Long slotL : valid) {
                    boolean hit = false;
                    for (Map.Entry<Long, Long> e : rel.entrySet()) {
                        long k = e.getKey();
                        if (k < slotL - 0x80 || k > slotL + 0x80) continue;
                        Long v = e.getValue();
                        if ((idleMark1 != null && v.equals(idleMark1)) || (idleMark2 != null && v.equals(idleMark2)) || (idleMark3 != null && v.equals(idleMark3))) { hit = true; break; }
                    }
                    if (hit) adj.add(slotL);
                }
                if (adj.size() == 1) fairSched = adj.get(0);
            }
        }
        put(r, "fair_sched_class", fairSched);

        // ---- builtin_trusted_keys via restrict_link_by_builtin_trusted (guard bpfread 读 H 用) ----
        // 反汇编 restrict_link_by_builtin_trusted：找 `adrp xN, #page`，随后 ≤6 条内找同一基址寄存器 xN 的 `ldr xM, [xN, #imm]`；
        // target = page + imm（无符号 64 位）；找到唯一 target 才采用；找不到 / 多个不同 target → null（进 unknown 不猜）。
        Long btk = null;
        List<A64.Ins> bIns = dis(d, base, syms, "restrict_link_by_builtin_trusted", 0x80);
        Pattern pLdrBtk = Pattern.compile("x\\d+\\s*,\\s*\\[(x\\d+)\\s*,\\s*#(0x[0-9a-fA-F]+|[0-9]+)\\]");
        ArrayList<Long> btkCands = new ArrayList<>();
        for (int idx = 0; idx < bIns.size(); idx++) {
            A64.Ins i = bIns.get(idx);
            if (!"adrp".equals(i.mn)) continue;
            Matcher m = P_ADRP.matcher(i.op);
            if (!m.lookingAt()) continue;
            String reg = m.group(1);
            long page;
            try { page = Long.parseUnsignedLong(m.group(2).substring(2), 16); } catch (Throwable t) { continue; }
            int to = Math.min(bIns.size(), idx + 1 + 6);
            for (int q = idx + 1; q < to; q++) {
                A64.Ins j = bIns.get(q);
                if (!"ldr".equals(j.mn)) continue;
                Matcher mm = pLdrBtk.matcher(j.op);
                if (!mm.lookingAt()) continue;
                if (!reg.equals(mm.group(1))) continue;
                String immS = mm.group(2);
                long imm;
                try { imm = (immS.startsWith("0x") || immS.startsWith("0X")) ? Long.parseUnsignedLong(immS.substring(2), 16) : Long.parseLong(immS); } catch (Throwable t) { continue; }
                long target = page + imm;
                if (!btkCands.contains(target)) btkCands.add(target);
            }
        }
        if (btkCands.size() == 1) btk = btkCands.get(0);
        put(r, "builtin_trusted_keys", btk);

        // ---- g4 零区 VAL 地址（G4_ROUNDS 用；静态推导，失败/无候选 → null 进 unknown 不猜）----
        Long g4ValSel = null, g4ValCapAlign = null, g4ValCap = null;
        {
            // g4_val_sel：扫描 Image 连续零区（run>=0x40）；对每个零区取其中首个 1MB 对齐 VA v（v+0x20<=hi、((v>>16)&0x1f)!=0）。
            // 多个有效候选取 VA 最高（与实测 PEAM00/A72=0xad00000、A53=0x9d00000 一致，并避开 .data.rel.ro 的 0x9700000 大零区；也保证 PEAM00 G4_ROUNDS 与现用脚本一致）；并列取 run 更长。
            long bestLen = -1;
            int n = d.length;
            int i = 0;
            while (i < n) {
                if (d[i] != 0) { i++; continue; }
                int j = i;
                while (j < n && d[j] == 0) j++;
                long len = (long) j - i;
                if (len >= 0x40L) {
                    long lo = base + i, hi = base + j;
                    long v = (lo + 0xFFFFFL) & ~0xFFFFFL; // 首个 1MB 对齐 VA
                    if (v + 0x20L <= hi && (((v >> 16) & 0x1FL) != 0)) {
                        if (g4ValSel == null || Long.compareUnsigned(v, g4ValSel) > 0 || (v == g4ValSel && len > bestLen)) { bestLen = len; g4ValSel = v; }
                    }
                }
                i = j;
            }
        }
        {
            // g4_val_cap_align：v = alignUp(base + d.length, 0x100000)；while ((v & 0x200000)==0) v += 0x100000（确保 bit21 已置位）；
            // g4_val_cap = g4_val_cap_align - 2
            long v = (base + (long) d.length + 0xFFFFFL) & ~0xFFFFFL;
            int guard = 0;
            while ((v & 0x200000L) == 0 && guard < 64) { v += 0x100000L; guard++; }
            if ((v & 0x200000L) != 0) { g4ValCapAlign = v; g4ValCap = v - 2L; }
        }
        put(r, "g4_val_sel", g4ValSel);
        put(r, "g4_val_cap_align", g4ValCapAlign);
        put(r, "g4_val_cap", g4ValCap);

        // ---- text symbols (offsets from image base) ----
        String[][] textSyms = {
                {"do_ip_setsockopt", "do_ip_setsockopt"},
                {"do_ipv6_setsockopt", "do_ipv6_setsockopt"},
                {"copy_from_user", "__arch_copy_from_user"},
                {"sched_setscheduler", "__sched_setscheduler"},
                {"oplus_root_check", "oplus_root_check"},
                {"rt_mutex_adjust_prio_chain", "rt_mutex_adjust_prio_chain"},
                {"enqueue_task_fair", "enqueue_task_fair"},
                {"commit_creds", "commit_creds"},
                {"prepare_kernel_cred", "prepare_kernel_cred"},
                {"selinux_init", "selinux_init"},
        };
        for (String[] p : textSyms) put(r, p[0], syms.get(p[1]));

        if (release != null) r.derived.put("release", release);
        return r;
    }

    // ------------------------------------------------------------------ outputs

    public static String toHeader(Result r, String release) {
        if (!r.supported) throw new IllegalStateException(unsupportedMessage(release));
        StringBuilder sb = new StringBuilder();
        sb.append("/* auto-generated by tools/autotarget.py */\n");
        sb.append("#ifndef TARGET_AUTOGEN_H\n#define TARGET_AUTOGEN_H\n\n");
        sb.append("#define GUARD_KERNEL_RELEASE \"").append(release).append("\"\n\n");
        emit(sb, r, "AUTOTARGET_TEXT_BASE", "image_base", true);
        emit(sb, r, "AUTOTARGET_STEXT", "stext", true);
        String[][] offs = {
                {"INIT_TASK_OFF", "init_task"}, {"INIT_CRED_OFF", "init_cred"},
                {"SELINUX_STATE_OFF", "selinux_state"}, {"SYSCALL_TABLE_OFF", "sys_call_table"},
                {"MNTNS_OPS_OFF", "mntns_ops"}, {"PROC_MOUNTS_OPS_OFF", "proc_mounts_ops"},
                {"PROC_MOUNTINFO_OPS_OFF", "proc_mountinfo_ops"}, {"PROC_MOUNTSTATS_OPS_OFF", "proc_mountstats_ops"},
                {"DO_IP_SETSOCKOPT_OFF", "do_ip_setsockopt"}, {"DO_IPV6_SETSOCKOPT_OFF", "do_ipv6_setsockopt"},
                {"COPY_FROM_USER_OFF", "copy_from_user"}, {"SCHED_SETSCHEDULER_OFF", "sched_setscheduler"},
                {"OPLUS_ROOT_CHECK_OFF", "oplus_root_check"},
                {"RT_MUTEX_ADJUST_PRIO_CHAIN_OFF", "rt_mutex_adjust_prio_chain"},
                {"ENQUEUE_TASK_FAIR_OFF", "enqueue_task_fair"}, {"BUILTIN_TRUSTED_KEYS_OFF", "builtin_trusted_keys"}, {"COMMIT_CREDS_OFF", "commit_creds"},
                {"PREPARE_KERNEL_CRED_OFF", "prepare_kernel_cred"}, {"SELINUX_INIT_OFF", "selinux_init"},
        };
        for (String[] p : offs) emit(sb, r, p[0], p[1], false);
        String[][] tasks = {
                {"TASK_COMM_OFF", "task_comm"}, {"TASK_REAL_CRED_OFF", "task_real_cred"},
                {"TASK_CRED_OFF", "task_cred"}, {"TASK_PRIO_OFF", "task_prio"},
                {"TASK_STATIC_PRIO_OFF", "task_static_prio"}, {"TASK_NORMAL_PRIO_OFF", "task_normal_prio"},
                {"TASK_SCHED_CLASS_OFF", "task_sched_class"}, {"TASK_PI_LOCK_OFF", "task_pi_lock"},
                {"TASK_PI_WAITERS_OFF", "task_pi_waiters"}, {"TASK_PI_LEFTMOST_OFF", "task_pi_leftmost"},
                {"TASK_PI_BLOCKED_ON_OFF", "task_pi_blocked_on"},
        };
        for (String[] p : tasks) {
            Object v = r.derived.get(p[1]);
            if (v instanceof Long)
                sb.append(String.format("#define %-32s 0x%xULL", p[0], (Long) v)).append("\n");
        }
        if (!r.unknown.isEmpty()) {
            sb.append("\n/* UNKNOWN (not derivable): ");
            for (int i = 0; i < r.unknown.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(r.unknown.get(i));
            }
            sb.append(" */\n");
        }
        sb.append("\n#endif\n");
        return sb.toString();
    }

    private static void emit(StringBuilder sb, Result r, String name, String key, boolean abs) {
        Object v = r.derived.get(key);
        if (!(v instanceof Long)) return;
        long val = (Long) v;
        if (abs) sb.append(String.format("#define %-32s 0x%016xULL", name, val)).append("\n");
        else sb.append(String.format("#define %-32s 0x%xULL", name, val - r.base)).append("\n");
    }

    public static String toJson(Result r) {
        if (!r.supported) throw new IllegalStateException(unsupportedMessage(r.release));
        StringBuilder sb = new StringBuilder();
        sb.append("{\n \"derived\": {\n");
        Iterator<Map.Entry<String, Object>> it = r.derived.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Object> e = it.next();
            sb.append("  \"").append(e.getKey()).append("\": ");
            Object v = e.getValue();
            if (v instanceof Long) sb.append(Long.toUnsignedString((Long) v));
            else if (v == null) sb.append("null");
            else sb.append("\"").append(v).append("\"");
            if (it.hasNext()) sb.append(",");
            sb.append("\n");
        }
        sb.append(" },\n \"unknown\": [");
        for (int i = 0; i < r.unknown.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append("\"").append(r.unknown.get(i)).append("\"");
        }
        sb.append("]\n}\n");
        return sb.toString();
    }

    // ------------------------------------------------------------------ internals

    private static long parseHex(String s) {
        if (s.startsWith("0x")) s = s.substring(2);
        return Long.parseUnsignedLong(s, 16);
    }

    private static Long u32(byte[] d, long base, long va) {
        long o = va - base;
        if (o < 0 || o + 4 > d.length) return null;
        int i = (int) o;
        return ((long) (d[i] & 0xFF)) | ((long) (d[i + 1] & 0xFF) << 8) | ((long) (d[i + 2] & 0xFF) << 16)
                | ((long) (d[i + 3] & 0xFF) << 24);
    }

    private static List<A64.Ins> dis(byte[] d, long base, HashMap<String, Long> syms, String name, int size) {
        Long a = syms.get(name);
        if (a == null) return new ArrayList<>();
        return A64.disasm(d, base, a, size);
    }

    private static List<Long> offsFromIns(List<A64.Ins> ins, int wantW) {
        List<Long> out = new ArrayList<>();
        for (A64.Ins i : ins) {
            if (!(i.mn.equals("ldr") || i.mn.equals("str") || i.mn.equals("ldrb") || i.mn.equals("strb")
                    || i.mn.equals("ldrh") || i.mn.equals("strh"))) continue;
            Matcher m = P_LDROFF.matcher(i.op);
            if (!m.find()) continue;
            long imm = parseHex(m.group(2));
            String op0 = i.op.split(",")[0].trim();
            boolean isw = op0.startsWith("w");
            if (wantW == -1 || isw == (wantW == 1)) out.add(imm);
        }
        return out;
    }

    private static Long pickFops(HashMap<String, Long> cfi, LinkedHashMap<Long, Long> rel, String nm, long delta) {
        Long a = cfi.get(nm);
        if (a == null) return null;
        boolean any = false;
        long best = 0;
        for (Map.Entry<Long, Long> e : rel.entrySet()) {
            if (e.getValue().equals(a)) {
                long c = e.getKey() - delta;
                if (!any || Long.compareUnsigned(c, best) > 0) { best = c; any = true; }
            }
        }
        return any ? best : null;
    }

    private static int indexOf(byte[] a, byte[] pat, int from) {
        outer:
        for (int i = from; i <= a.length - pat.length; i++) {
            for (int j = 0; j < pat.length; j++) if (a[i + j] != pat[j]) continue outer;
            return i;
        }
        return -1;
    }

    private static long rd64(byte[] d, int off) {
        return (d[off] & 0xFFL) | ((d[off + 1] & 0xFFL) << 8) | ((d[off + 2] & 0xFFL) << 16)
                | ((d[off + 3] & 0xFFL) << 24) | ((d[off + 4] & 0xFFL) << 32) | ((d[off + 5] & 0xFFL) << 40)
                | ((d[off + 6] & 0xFFL) << 48) | ((d[off + 7] & 0xFFL) << 56);
    }

    /** 与 tools/autotarget.py 的 find_rela 等价：找连续的 R_AARCH64_RELATIVE 表并返回 {r_offset: r_addend}。 */
    static LinkedHashMap<Long, Long> findRela(byte[] d) {
        int n = d.length;
        int bestK = 0, bestI = 0;
        int i = 0;
        while ((long) i + 24L * 16 < n) {
            if (rd64(d, i + 8) == 0x403L) {
                int k = 1;
                while (i + 24 * (k + 1) <= n && rd64(d, i + 24 * k + 8) == 0x403L) k++;
                if (k > bestK) { bestK = k; bestI = i; }
                i += 24 * k;
            } else i += 8;
        }
        LinkedHashMap<Long, Long> rel = new LinkedHashMap<>();
        if (bestK < 32) return rel;
        i = bestI;
        while (i + 24 <= n) {
            long ri = rd64(d, i + 8);
            if (ri != 0x401L && ri != 0x402L && ri != 0x403L) break;
            if (ri == 0x403L) rel.put(rd64(d, i), rd64(d, i + 16));
            i += 24;
        }
        return rel;
    }
}
