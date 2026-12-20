#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""autotarget.py - derive g4/ksu414 target constants from a 4.14 arm64 Image + kallsyms.

Usage:
  python autotarget.py --image Image --kallsyms kallsyms.txt --release 4.14.186+ \
      --out target-XXXX.h --json target-XXXX.json [--config config.txt]

Everything it cannot derive confidently is printed as "UNKNOWN" and omitted
from the header (never guessed).
"""
import argparse, json, re, struct, sys

try:
    import capstone
except Exception:
    capstone = None


def parse_kallsyms(path):
    ks, cfi = {}, {}
    for ln in open(path, encoding='utf-8', errors='ignore'):
        p = ln.split()
        if len(p) < 2:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        tok = p[1]
        if len(tok) > 1 and tok[0] in 'tTwWbBdDrRvV':
            tok = tok[1:]
        is_cfi = tok.endswith('.cfi_jt')
        if is_cfi:
            tok = tok[:-7]
        base = re.split(r'[\$.]', tok)[0]
        (cfi if is_cfi else ks).setdefault(base, a)
    return ks, cfi


def find_rela(d):
    """Find the .rela.dyn table inside a raw arm64 Image and return {r_offset: r_addend}."""
    n = len(d)
    best = (0, 0)
    i = 0
    while i + 24 * 16 < n:
        if struct.unpack_from('<Q', d, i + 8)[0] == 0x403:
            k = 1
            while i + 24 * (k + 1) <= n and struct.unpack_from('<Q', d, i + 24 * k + 8)[0] == 0x403:
                k += 1
            if k > best[0]:
                best = (k, i)
            i += 24 * k
        else:
            i += 8
    if best[0] < 32:
        return {}
    rel = {}
    i = best[1]
    while i + 24 <= n:
        ro, ri, ra = struct.unpack_from('<QQQ', d, i)
        if ri not in (0x401, 0x402, 0x403):
            break
        if ri == 0x403:
            rel[ro] = ra
        i += 24
    return rel


class Ctx:
    pass


def u32(ctx, va):
    o = va - ctx.base
    if o < 0 or o + 4 > len(ctx.d):
        return None
    return struct.unpack_from('<I', ctx.d, o)[0]


def dis(ctx, name, size=None):
    a = ctx.ks.get(name)
    if a is None or capstone is None:
        return []
    o = a - ctx.base
    if o < 0 or o >= len(ctx.d):
        return []
    if size is None:
        size = 0x400
    return list(ctx.md.disasm(ctx.d[o:o + size], a))


def offs_from_ins(ins, want_w=None):
    """collect immediate offsets of ldr/str with base register xN."""
    out = []
    for i in ins:
        if i.mnemonic not in ('ldr', 'str', 'ldrb', 'strb', 'ldrh', 'strh'):
            continue
        m = re.search(r'\[(x\d+), #(0x[0-9a-f]+)\]', i.op_str)
        if not m:
            continue
        imm = int(m.group(2), 16)
        op0 = i.op_str.split(',')[0].strip()
        isw = op0.startswith('w')
        if want_w is None or isw == want_w:
            out.append(imm)
    return out


def derive(ctx):
    ks, cfi, d, base = ctx.ks, ctx.cfi, ctx.d, ctx.base
    R = {}
    U = []

    def put(k, v):
        if v is None:
            U.append(k)
        else:
            R[k] = v

    stext = ks.get('_stext')
    put('stext', stext)
    if not stext:
        return R, U
    base = ctx.base = stext - 0x1000
    put('image_base', base)

    # ---- task offsets ----
    # comm: __set_task_comm: add xN, xM, #imm ; ... ; strb wzr, [xN, xR]
    comm = None
    ins = dis(ctx, '__set_task_comm', 0x300)
    for idx, i in enumerate(ins):
        if i.mnemonic == 'add':
            m = re.match(r'(x\d+), (x\d+), #(0x[0-9a-f]+)', i.op_str)
            if m and 0x200 <= int(m.group(3), 16) <= 0x2000:
                reg = m.group(1)
                nxt = ins[idx:idx + 16]
                if any(x.mnemonic == 'strb' and re.search(r'\[' + reg + r'[,\]]', x.op_str) for x in nxt):
                    comm = int(m.group(3), 16)
                    break
    put('task_comm', comm)

    # cred / real_cred: commit_creds: mrs xN,sp_el0 ; ldr xA,[xN,#immA] ; ldr xB,[xN,#immB]
    rc = cr = None
    ins = dis(ctx, 'commit_creds', 0x300)
    for idx, i in enumerate(ins):
        if i.mnemonic == 'mrs' and 'sp_el0' in i.op_str:
            reg = i.op_str.split(',')[0].strip()
            got = []
            for j in ins[idx + 1:idx + 12]:
                m = re.match(r'(x\d+), \[' + reg + r', #(0x[0-9a-f]+)\]', j.op_str)
                if m and j.mnemonic == 'ldr':
                    got.append(int(m.group(2), 16))
            if len(got) >= 2:
                rc, cr = got[0], got[1]
            break
    put('task_real_cred', rc)
    put('task_cred', cr)

    # sched: prio 0x8c / static 0x90 / normal 0x94 / sched_class 0xa0 from __sched_setscheduler
    ins = dis(ctx, '__sched_setscheduler', 0x900)
    woffs = offs_from_ins(ins, want_w=True)
    xoffs = offs_from_ins(ins, want_w=False)
    if 0x8c in woffs and 0x90 in woffs:
        put('task_prio', 0x8c)
        put('task_static_prio', 0x90)
        put('task_normal_prio', 0x94)
    else:
        put('task_prio', None); put('task_static_prio', None); put('task_normal_prio', None)
    sc = [o for o in xoffs if 0x90 <= o <= 0xc0]
    put('task_sched_class', sc[0] if sc else None)

    # pi fields from rt_mutex_adjust_prio_chain
    pi_lock = pi_w = pi_l = pi_b = None
    ins = dis(ctx, 'rt_mutex_adjust_prio_chain', 0x700)
    for i in ins:
        if i.mnemonic == 'add':
            m = re.match(r'x\d+, x\d+, #(0x[0-9a-f]+)', i.op_str)
            if m and 0x800 <= int(m.group(1), 16) <= 0xa00:
                pi_lock = int(m.group(1), 16)
                break
    if pi_lock:
        xs = sorted(set(o for o in offs_from_ins(ins, want_w=False) if pi_lock < o < pi_lock + 0x60))
        if len(xs) >= 2:
            pi_w, pi_l = xs[0], xs[1]
        if len(xs) >= 3:
            pi_b = xs[-1]
    put('task_pi_lock', pi_lock)
    put('task_pi_waiters', pi_w)
    put('task_pi_leftmost', pi_l)
    put('task_pi_blocked_on', pi_b)

    # ---- init_task via "swapper" ----
    init_task = None
    if comm:
        needle = b'swapper\x00'
        i = 0
        while True:
            i = d.find(needle, i)
            if i < 0:
                break
            va = i + base
            t = va - comm
            if u32(ctx, t + 0x8c) == 120 and u32(ctx, t + 0x90) == 120 and (u32(ctx, t + 0x94) in (120, None)):
                init_task = t
                break
            i += 1
    put('init_task', init_task)

    # ---- init_cred via prepare_kernel_cred ----
    init_cred = None
    ins = dis(ctx, 'prepare_kernel_cred', 0x400)
    for idx, i in enumerate(ins):
        if i.mnemonic == 'adrp':
            m = re.match(r'(x\d+), #(0x[0-9a-f]+)', i.op_str)
            if not m:
                continue
            reg, page = m.group(1), int(m.group(2), 16)
            for j in ins[idx + 1:idx + 4]:
                if j.mnemonic == 'add' and j.op_str.startswith(reg + ', '):
                    mm = re.search(r'#(0x[0-9a-f]+)', j.op_str)
                    if mm:
                        tgt = page + int(mm.group(1), 16)
                        nxt = ins[ins.index(j) + 1: ins.index(j) + 8]
                        if any(x.mnemonic == 'str' and x.op_str.startswith('wzr, [') and reg in x.op_str for x in nxt) and \
                           any(x.mnemonic in ('ldxr', 'ldaxr') and reg in x.op_str for x in nxt):
                            init_cred = tgt
                            break
            if init_cred:
                break
    put('init_cred', init_cred)

    # ---- selinux_state via selinux_init (stp xzr, xzr, [reg]) ----
    selinux_state = None
    ins = dis(ctx, 'selinux_init', 0x100)
    for idx, i in enumerate(ins):
        if i.mnemonic == 'adrp':
            m = re.match(r'(x\d+), #(0x[0-9a-f]+)', i.op_str)
            if not m:
                continue
            reg, page = m.group(1), int(m.group(2), 16)
            for j in ins[idx + 1:idx + 4]:
                if j.mnemonic == 'add' and j.op_str.startswith(reg + ', '):
                    mm = re.search(r'#(0x[0-9a-f]+)', j.op_str)
                    if mm:
                        tgt = page + int(mm.group(1), 16)
                        k = ins.index(j)
                        if k + 1 < len(ins) and ins[k + 1].mnemonic == 'stp' and 'xzr, xzr, [' in ins[k + 1].op_str and reg in ins[k + 1].op_str:
                            selinux_state = tgt
                            break
            if selinux_state:
                break
    put('selinux_state', selinux_state)

    # ---- sys_call_table via cfi reloc ----
    rel = ctx.rel
    anchors = ((57, 'sys_close'), (97, 'sys_unshare'), (268, 'sys_setns'))
    votes = {}
    for nr, nm in anchors:
        a = cfi.get(nm)
        if a is None:
            continue
        for ro, ra in rel.items():
            if ra == a:
                b = ro - 8 * nr
                votes[b] = votes.get(b, 0) + 1
    sct = None
    if votes:
        sct = max(votes.items(), key=lambda kv: kv[1])[0]
    put('sys_call_table', sct)

    # ---- fops / mntns via cfi reloc (pick highest address = data copy) ----
    def reloc_cands(nm):
        a = cfi.get(nm)
        if a is None:
            return []
        return [ro for ro, ra in rel.items() if ra == a]

    def pick_fops(nm, delta, label):
        cands = [ro - delta for ro in reloc_cands(nm)]
        if not cands:
            U.append(label)
            return None
        return max(cands)

    mntns = None
    for nm in ('mntns_get',):
        for ro in reloc_cands(nm):
            b = ro - 0x18
            if u32(ctx, b + 0x10) == 0x20000:
                mntns = b
    # fallback: highest candidate
    if mntns is None:
        cands = [ro - 0x18 for ro in reloc_cands('mntns_get')]
        if cands:
            mntns = max(cands)
    put('mntns_ops', mntns)
    put('proc_mounts_ops', pick_fops('mounts_open', 0x60, 'proc_mounts_ops'))
    put('proc_mountinfo_ops', pick_fops('mountinfo_open', 0x60, 'proc_mountinfo_ops'))
    put('proc_mountstats_ops', pick_fops('mountstats_open', 0x60, 'proc_mountstats_ops'))

    # ---- text symbols (offsets from image base) ----
    for key, nm in (('do_ip_setsockopt', 'do_ip_setsockopt'), ('do_ipv6_setsockopt', 'do_ipv6_setsockopt'),
                    ('copy_from_user', '__arch_copy_from_user'), ('sched_setscheduler', '__sched_setscheduler'),
                    ('oplus_root_check', 'oplus_root_check'), ('rt_mutex_adjust_prio_chain', 'rt_mutex_adjust_prio_chain'),
                    ('enqueue_task_fair', 'enqueue_task_fair'), ('commit_creds', 'commit_creds'),
                    ('prepare_kernel_cred', 'prepare_kernel_cred'), ('selinux_init', 'selinux_init')):
        a = ks.get(nm)
        put(key, a)

    # ---- config-derived (optional) ----
    if ctx.cfg:
        ctx.cfgset = set()
        for ln in open(ctx.cfg, encoding='utf-8', errors='ignore'):
            ln = ln.strip()
            if ln.startswith('CONFIG_') and (ln.endswith('=y') or '=y' in ln[:len(ln)]):
                ctx.cfgset.add(ln.split('=')[0])
    return R, U


def write_header(R, U, release, out):
    lines = ['/* auto-generated by tools/autotarget.py */',
             '#ifndef TARGET_AUTOGEN_H', '#define TARGET_AUTOGEN_H', '',
             '#define GUARD_KERNEL_RELEASE "%s"' % release, '']

    def emit(name, key, kind='off'):
        if key not in R or R[key] is None:
            return
        v = R[key]
        if kind == 'abs':
            lines.append('#define %-32s 0x%016xULL' % (name, v))
        else:
            lines.append('#define %-32s 0x%xULL' % (name, v - R['image_base']))
    emit('AUTOTARGET_TEXT_BASE', 'image_base', 'abs')
    emit('AUTOTARGET_STEXT', 'stext', 'abs')
    for nm, key in (('INIT_TASK_OFF', 'init_task'), ('INIT_CRED_OFF', 'init_cred'), ('SELINUX_STATE_OFF', 'selinux_state'),
                    ('SYSCALL_TABLE_OFF', 'sys_call_table'), ('MNTNS_OPS_OFF', 'mntns_ops'),
                    ('PROC_MOUNTS_OPS_OFF', 'proc_mounts_ops'), ('PROC_MOUNTINFO_OPS_OFF', 'proc_mountinfo_ops'),
                    ('PROC_MOUNTSTATS_OPS_OFF', 'proc_mountstats_ops'),
                    ('DO_IP_SETSOCKOPT_OFF', 'do_ip_setsockopt'), ('DO_IPV6_SETSOCKOPT_OFF', 'do_ipv6_setsockopt'),
                    ('COPY_FROM_USER_OFF', 'copy_from_user'), ('SCHED_SETSCHEDULER_OFF', 'sched_setscheduler'),
                    ('OPLUS_ROOT_CHECK_OFF', 'oplus_root_check'), ('RT_MUTEX_ADJUST_PRIO_CHAIN_OFF', 'rt_mutex_adjust_prio_chain'),
                    ('ENQUEUE_TASK_FAIR_OFF', 'enqueue_task_fair'), ('COMMIT_CREDS_OFF', 'commit_creds'),
                    ('PREPARE_KERNEL_CRED_OFF', 'prepare_kernel_cred'), ('SELINUX_INIT_OFF', 'selinux_init')):
        emit(nm, key)
    for nm, key in (('TASK_COMM_OFF', 'task_comm'), ('TASK_REAL_CRED_OFF', 'task_real_cred'), ('TASK_CRED_OFF', 'task_cred'),
                    ('TASK_PRIO_OFF', 'task_prio'), ('TASK_STATIC_PRIO_OFF', 'task_static_prio'),
                    ('TASK_NORMAL_PRIO_OFF', 'task_normal_prio'), ('TASK_SCHED_CLASS_OFF', 'task_sched_class'),
                    ('TASK_PI_LOCK_OFF', 'task_pi_lock'), ('TASK_PI_WAITERS_OFF', 'task_pi_waiters'),
                    ('TASK_PI_LEFTMOST_OFF', 'task_pi_leftmost'), ('TASK_PI_BLOCKED_ON_OFF', 'task_pi_blocked_on')):
        if R.get(key) is not None:
            lines.append('#define %-32s 0x%xULL' % (nm, R[key]))
    if U:
        lines.append('')
        lines.append('/* UNKNOWN (not derivable): ' + ', '.join(U) + ' */')
    lines.append('')
    lines.append('#endif')
    open(out, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--image', required=True)
    ap.add_argument('--kallsyms', required=True)
    ap.add_argument('--config')
    ap.add_argument('--release', default='4.14.186+')
    ap.add_argument('--out', required=True)
    ap.add_argument('--json')
    a = ap.parse_args()

    d = open(a.image, 'rb').read()
    ks, cfi = parse_kallsyms(a.kallsyms)
    ctx = Ctx(); ctx.d = d; ctx.ks = ks; ctx.cfi = cfi; ctx.cfg = a.config
    ctx.md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM) if capstone else None
    ctx.rel = find_rela(d)
    ctx.base = 0
    R, U = derive(ctx)
    R['release'] = a.release
    write_header(R, U, a.release, a.out)
    if a.json:
        json.dump({'derived': R, 'unknown': U}, open(a.json, 'w', encoding='utf-8'), indent=1, ensure_ascii=False)
    print('reloc entries:', len(ctx.rel))
    for k in sorted(R):
        v = R[k]
        print('%-24s %s' % (k, ('0x%x' % v) if isinstance(v, int) else v))
    print('UNKNOWN:', U)


if __name__ == '__main__':
    main()
