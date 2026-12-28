// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
/*
 * CortexOS V3 production 2-gear CO-RE eBPF program set (ABI v3).
 *
 * Design reference: CortexOS V3 technical specification, sections 4.1.1-4.1.9. Shared
 * layouts live in cortex_abi.h; kernel types in cortex_vmlinux_min.h (vendored, byte-reproducible).
 *
 * ZERO syscall-tracepoint (tp/syscalls) programs: attaching any syscall tracepoint sets SYSCALL_WORK_SYSCALL_TRACEPOINT
 * on every task (spec 4.1.3).
 *
 * Gear 1 (every process, always on)
 *   raw_tp/sched_process_fork   lineage inheritance from args[0] (cortex_lineage, then
 *                               cortex_lineage_prev during an ABI migration); untagged 32 B tree
 *                               record on rb_lo, tagged fork record / lineage overflow on rb_hi
 *   raw_tp/sched_process_exec   Stage K classification + A1 rule, TAG_UID_CHANGED, tagged exec
 *                               detail (argv 256 B CRUISE / 1 KiB DEEP, lo bucket), untagged exec
 *                               records for TTY shells and interpreters
 *   raw_tp/sched_process_exit   signal->live == 0: exit record, failed cmd_root tail (fail bucket),
 *                               TAG_EXITED (never delete here: H-2), root session end
 *   raw_tp/sched_process_free   reaped group leader: delete cortex_lineage[key] (+ stray tail)
 *   fentry/tcp_connect          tagged connects (60 s dedup in CRUISE) + 127.0.0.1:22 tripwire;
 *                               untagged EV_NET_CANDIDATE (AI-lane port or interpreter :443)
 *   tp/oom/mark_victim          EV_OOM_VICTIM
 *   tp/signal/signal_generate   SIGKILL/SIGSEGV/SIGABRT/SIGBUS only -> EV_FATAL_SIGNAL
 *   tp/sock/inet_sock_set_state TCP_LISTEN transitions only -> EV_LISTEN
 *
 * Gear 2 (tagged trees only; CFG_GLOBAL_SAFE and kernel deep_until_ns auto-decay honored)
 *   fexit/security_file_open           seen-dedup -> bpf_d_path -> LPM -> filters -> bucket
 *   fentry/security_path_*  (7 hooks)  bounded CO-RE dentry+mount walk (truncate: bpf_d_path)
 *   fentry/pipe_write, fentry/tty_write  8 KiB stdout/stderr tails per cmd_root (PG3 split)
 *   fentry/vfs_write, fentry/vfs_writev  S_ISREG -> cortex_watch doorbell only (PG3 split)
 *   fentry/security_socket_connect     AF_UNIX broker tripwire
 *
 * Kernel-side redaction: none. Programs copy bounded bytes only; redaction is userspace (inv. 13).
 * No map is pinned by this object; the loader (Track 2B) pins maps and links explicitly.
 */
#include "cortex_vmlinux_min.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "cortex_abi.h"

/* BPF_PROG() names every kernel argument; not every program reads all of them. */
#pragma clang diagnostic ignored "-Wunused-parameter"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* ---- macros the kernel keeps out of BTF (include/linux/fs.h, uapi) ---- */
#define K_FMODE_WRITE (1u << 1)
#define K_FMODE_EXEC (1u << 5)
#define K_FMODE_CREATED (1u << 20)
#define K_O_TRUNC 01000
#define K_O_APPEND 02000
#define K_O_DIRECTORY 0200000
#define K_S_IFMT 00170000
#define K_S_IFREG 0100000
#define K_S_ISREG(m) (((m) & K_S_IFMT) == K_S_IFREG)
#define K_SIGNAL_GROUP_EXIT 0x00000004
#define K_AF_UNIX 1
#define K_AF_INET 2
#define K_AF_INET6 10
#define K_IPPROTO_TCP 6
#define K_TCP_CLOSE 7
#define K_TCP_LISTEN 10
#define K_ENAMETOOLONG 36
#define K_EEXIST 17

/* ============================================================================================
 * .rodata (loader-set const volatile)
 * ========================================================================================= */
const volatile __u32 cfg_self_tgid = 0;               /* cortexd tgid: never observe ourselves */
const volatile __u64 cortex_ns_per_tick = 10000000ULL; /* 1e9 / sysconf(_SC_CLK_TCK) */
const volatile __u32 cortex_abi_version = CORTEX_ABI_VERSION;
/* ZoomPolicy (spec 4.1.9 defaults; the loader may override within the [ebpf] ceilings) */
const volatile __u64 cortex_cruise_rate = CORTEX_CRUISE_RATE;
const volatile __u64 cortex_cruise_burst = CORTEX_CRUISE_BURST;
const volatile __u64 cortex_deep_rate = CORTEX_DEEP_RATE;
const volatile __u64 cortex_deep_burst = CORTEX_DEEP_BURST;
const volatile __u64 cortex_fail_rate = CORTEX_FAIL_RATE;
const volatile __u64 cortex_fail_burst = CORTEX_FAIL_BURST;
const volatile __u64 cortex_untagged_rate = CORTEX_UNTAGGED_RATE;
const volatile __u64 cortex_untagged_burst = CORTEX_UNTAGGED_BURST;

/* V3.2: STAT_SESSION_INSERT_FAIL lives in .bss (fresh per load, never pinned) so the pinned
 * ABI 3 cortex_stats map keeps max_entries = STAT_MAX and stays rebindable across restarts.
 * Kernel-written only; userspace reads it (V3Maps::session_insert_fail). */
__u64 cortex_session_insert_fail = 0;

/* ============================================================================================
 * Maps (spec 4.1.2, ABI v3)
 * ========================================================================================= */
struct {
    __uint(type, BPF_MAP_TYPE_HASH); /* preallocated, NOT LRU: the lineage oracle */
    __uint(max_entries, 131072);
    __type(key, struct proc_key);
    __type(value, struct session_tag);
} cortex_lineage SEC(".maps");

/* Read-only from BPF. A fresh load gets this 1-entry dummy; during the gap-free ABI migration the
 * loader binds the previous ABI's pinned cortex_lineage (131,072) here and sets CFG_PREV_ENABLED. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, struct proc_key);
    __type(value, struct session_tag);
} cortex_lineage_prev SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct proc_key);
    __type(value, struct session_state);
} cortex_sessions SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 262144);
    __type(key, struct seen_key);
    __type(value, __u64);
} cortex_seen SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 512);
    __type(key, struct pathpol_key);
    __type(value, __u8);
} cortex_pathpol SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 2048);
    __type(key, struct proc_key);
    __type(value, struct out_tail);
} cortex_tails SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct watch_key);
    __type(value, struct watch_val);
} cortex_watch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct netseen_key);
    __type(value, __u64);
} cortex_netseen SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 64);
    __type(key, struct broker_key);
    __type(value, __u8);
} cortex_brokers SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, char[CORTEX_COMM_LEN]);
    __type(value, __u8);
} cortex_sig_comm SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, char[CORTEX_COMM_LEN]);
    __type(value, __u8);
} cortex_sig_interp SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, __u16);
    __type(value, __u8);
} cortex_infer_ports SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, CFG_MAX);
    __type(key, __u32);
    __type(value, __u64);
} cortex_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} cortex_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, SCRATCH_SLOTS); /* one 4 KiB slot per program class */
    __type(key, __u32);
    __type(value, char[SCRATCH_BYTES]);
} cortex_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1); /* zeroed out_tail, read-only after load */
    __type(key, __u32);
    __type(value, struct out_tail);
} cortex_tail_tmpl SEC(".maps");

/* V3.2-2: 2 MiB / 8 MiB (was 1 / 4 MiB). Both rings are unpinned since V3.2-1, so a resize
 * needs no pin migration: every load creates fresh rings of the compiled size. Sized for
 * 3-worker parallel `cargo test` bursts (1.2M rb_lo drops measured at 4 MiB in v3.2-w1). */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, CORTEX_RB_HI_BYTES);
} rb_hi SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, CORTEX_RB_LO_BYTES);
} rb_lo SEC(".maps");

/* ============================================================================================
 * Small helpers
 * ========================================================================================= */
static __always_inline void bump(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&cortex_stats, &idx);
    if (v)
        *v += 1;
}

static __always_inline __u64 cfg_get(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&cortex_cfg, &idx);
    return v ? *v : 0;
}

static __always_inline void cfg_set(__u32 idx, __u64 val)
{
    __u64 *v = bpf_map_lookup_elem(&cortex_cfg, &idx);
    if (v)
        *v = val;
}

static __always_inline int is_safe(void)
{
    return cfg_get(CFG_GLOBAL_SAFE) != 0;
}

static __always_inline __u64 now_ns(void)
{
    return bpf_ktime_get_boot_ns();
}

static __always_inline __u64 ns_to_ticks(__u64 boot_ns)
{
    __u64 div = cortex_ns_per_tick;
    if (div == 0)
        div = 10000000ULL;
    return boot_ns / div;
}

static __always_inline int self_tgid(__u32 tgid)
{
    __u32 self = cfg_self_tgid;
    return self != 0 && tgid == self;
}

/* proc_key of the thread group `t` belongs to (group-leader start_boottime, i.e. what
 * /proc/<tgid>/stat field 22 reports; survives de_thread()). */
static __always_inline void task_key(struct task_struct *t, struct proc_key *k)
{
    struct task_struct *leader = BPF_CORE_READ(t, group_leader);
    k->tgid = BPF_CORE_READ(t, tgid);
    k->_pad = 0;
    k->start_ticks = ns_to_ticks(BPF_CORE_READ(leader, start_boottime));
}

static __always_inline void current_key(struct proc_key *k)
{
    task_key((struct task_struct *)bpf_get_current_task(), k);
}

static __always_inline int key_eq(const struct proc_key *a, const struct proc_key *b)
{
    return a->tgid == b->tgid && a->start_ticks == b->start_ticks;
}

static __always_inline void hdr_init(struct cortex_rec_hdr *h, __u16 type, __u16 len)
{
    h->type = type;
    h->len = len;
    h->abi = cortex_abi_version;
}

static __always_inline void *hi_reserve(__u64 size)
{
    void *e = bpf_ringbuf_reserve(&rb_hi, size, 0);
    if (!e)
        bump(STAT_HI_DROP);
    return e;
}

static __always_inline void hi_submit(void *e)
{
    bpf_ringbuf_submit(e, 0);
    bump(STAT_HI_SUBMIT);
}

static __always_inline void *lo_reserve(__u64 size, struct session_state *s)
{
    void *e = bpf_ringbuf_reserve(&rb_lo, size, 0);
    if (!e) {
        bump(STAT_LO_DROP);
        if (s)
            __sync_fetch_and_add(&s->n_drop_rb, 1);
    }
    return e;
}

/* rb_lo: no wakeup per record; force one once more than 1 MiB is pending (spec 4.1.2). */
static __always_inline void lo_submit(void *e)
{
    __u64 flags = BPF_RB_NO_WAKEUP;
    if (bpf_ringbuf_query(&rb_lo, BPF_RB_AVAIL_DATA) > CORTEX_RB_LO_WAKE_BYTES)
        flags = BPF_RB_FORCE_WAKEUP;
    bpf_ringbuf_submit(e, flags);
    bump(STAT_LO_SUBMIT);
}

static __always_inline char scratch_ch(const char *buf, __u32 i)
{
    return buf[i & (SCRATCH_BYTES - 1)];
}

static __always_inline char *scratch(__u32 slot)
{
    return bpf_map_lookup_elem(&cortex_scratch, &slot);
}

/* ============================================================================================
 * Lock-free GCRA buckets (PASSED v3-p0 PG5)
 * ========================================================================================= */
#define NSEC_PER_SEC 1000000000ULL

static __always_inline int gcra_take(__u64 *tat_p, __u64 now, __u64 rate, __u64 burst)
{
    if (rate == 0)
        rate = 1;
    if (burst == 0)
        burst = 1;
    __u64 interval = NSEC_PER_SEC / rate;
    __u64 tau = (burst - 1) * interval;
    for (int i = 0; i < CORTEX_GCRA_TRIES; i++) {
        __u64 old = *(volatile __u64 *)tat_p;
        __u64 tat = old > now ? old : now;
        if (tat - now > tau)
            return 0;
        if (__sync_val_compare_and_swap(tat_p, old, tat + interval) == old)
            return 1;
    }
    bump(STAT_GCRA_CONTENDED);
    return 0;
}

/* Current zoom mode with kernel-side DEEP auto-decay (no userspace action needed). */
static __always_inline __u32 session_mode(struct session_state *s, __u64 now)
{
    __u32 mode = *(volatile __u32 *)&s->mode_flags;
    if ((mode & MODE_DEEP) && now > *(volatile __u64 *)&s->deep_until_ns) {
        __sync_val_compare_and_swap(&s->mode_flags, mode, mode & ~(MODE_DEEP | MODE_F_TAILS));
        mode &= ~(MODE_DEEP | MODE_F_TAILS);
    }
    return mode;
}

static __always_inline int take_lo(struct session_state *s, __u64 now, __u32 mode)
{
    int deep = (mode & MODE_DEEP) != 0;
    if (gcra_take(&s->tat_ns, now, deep ? cortex_deep_rate : cortex_cruise_rate,
                  deep ? cortex_deep_burst : cortex_cruise_burst))
        return 1;
    __sync_fetch_and_add(&s->n_drop_rate, 1);
    bump(STAT_RATE_DROP);
    return 0;
}

static __always_inline int take_fail(struct session_state *s, __u64 now)
{
    if (gcra_take(&s->fail_tat_ns, now, cortex_fail_rate, cortex_fail_burst))
        return 1;
    __sync_fetch_and_add(&s->n_drop_rate, 1);
    bump(STAT_RATE_DROP);
    return 0;
}

/* Global bucket for untagged rb_lo records; its TAT lives in the kernel-owned cortex_cfg slot. */
static __always_inline int take_untagged(__u64 now)
{
    __u32 idx = CFG_UNTAGGED_TAT;
    __u64 *tat = bpf_map_lookup_elem(&cortex_cfg, &idx);
    if (!tat)
        return 0;
    if (gcra_take(tat, now, cortex_untagged_rate, cortex_untagged_burst))
        return 1;
    bump(STAT_RATE_DROP);
    return 0;
}

/* ============================================================================================
 * Broker tripwire (spec 4.1.9): sets TAG_BROKER_TOUCHED and emits on rb_hi, also in SAFE.
 * `path` points at >= 108 readable bytes (stack key or scratch slot) or is NULL.
 * ========================================================================================= */
static __always_inline void broker_hit(struct session_tag *tag, const struct proc_key *k, __u16 kind,
                                       __u8 cls, const void *path)
{
    __sync_fetch_and_or(&tag->flags, TAG_BROKER_TOUCHED);
    struct cortex_ev_broker *e = hi_reserve(sizeof(*e));
    if (!e)
        return;
    hdr_init(&e->hdr, EV_BROKER_ESCAPE, sizeof(*e));
    e->key = *k;
    e->root = tag->root;
    e->kind = kind;
    e->broker_class = cls;
    e->_pad = 0;
    e->tag_flags = tag->flags;
    e->ts_ns = now_ns();
    if (path)
        bpf_probe_read_kernel(e->path, BROKER_PATH_BYTES, path);
    else
        e->path[0] = 0;
    e->path[BROKER_PATH_BYTES] = 0;
    e->path[BROKER_PATH_BYTES + 1] = 0;
    e->path[BROKER_PATH_BYTES + 2] = 0;
    e->path[BROKER_PATH_BYTES + 3] = 0;
    hi_submit(e);
}

/* ============================================================================================
 * Path policy helpers (spec 4.1.7)
 * ========================================================================================= */
/* One LPM lookup with the first 64 bytes of the path at buf[start], zero padded past `len`
 * (len = bytes before the NUL). */
static __always_inline __u8 pathpol_lookup(const char *buf, __u32 start, __u32 len)
{
    struct pathpol_key key = {};
    key.prefixlen = PATHPOL_KEY_BYTES * 8;
    __u32 n = len;
    barrier_var(n);
    if (n > PATHPOL_KEY_BYTES)
        n = PATHPOL_KEY_BYTES;
    if (n)
        bpf_probe_read_kernel(key.data, n, &buf[start & (SCRATCH_BYTES / 2 - 1)]);
    __u8 *v = bpf_map_lookup_elem(&cortex_pathpol, &key);
    return v ? *v : PATHPOL_MISS;
}

/* ".so." within the last 12 bytes (libfoo.so.1, libfoo.so.1.2.3): bpf_loop body. */
struct so_scan_ctx {
    __u32 slot;
    __u32 end;
    __u32 len;
    __u32 hit;
};

static long so_scan_cb(__u64 j, struct so_scan_ctx *c)
{
    __u32 back = (__u32)j + 5;
    if (back > c->len)
        return 1;
    char *buf = scratch(c->slot);
    if (!buf)
        return 1;
    __u32 p = c->end - back;
    if (scratch_ch(buf, p) == '.' && scratch_ch(buf, p + 1) == 's' && scratch_ch(buf, p + 2) == 'o' &&
        scratch_ch(buf, p + 3) == '.') {
        c->hit = 1;
        return 1;
    }
    return 0;
}

/* Suffix noise filter by fixed-offset compare: *.pyc, *.so, *.so.*, *.mo. */
static __always_inline int suffix_noise(__u32 slot, const char *buf, __u32 start, __u32 len)
{
    if (len < 4 || len > 2048)
        return 0;
    __u32 end = start + len; /* index of the NUL */
    char c1 = scratch_ch(buf, end - 1), c2 = scratch_ch(buf, end - 2), c3 = scratch_ch(buf, end - 3),
         c4 = scratch_ch(buf, end - 4);
    if (c4 == '.' && c3 == 'p' && c2 == 'y' && c1 == 'c')
        return 1;
    if (c3 == '.' && (c2 == 's' || c2 == 'm') && c1 == 'o')
        return 1;
    struct so_scan_ctx c = {};
    c.slot = slot;
    c.end = end;
    c.len = len;
    bpf_loop(8, so_scan_cb, &c, 0);
    return c.hit;
}

struct comp_scan_ctx {
    __u32 slot;
    __u32 pos;
    __u32 end;
    __u32 hit;
};

static __always_inline int match_at(const char *buf, __u32 p, const char *needle, __u32 n)
{
    for (__u32 i = 0; i < n; i++) {
        if (scratch_ch(buf, p + i) != needle[i])
            return 0;
    }
    return 1;
}

/* bpf_loop body: looks for the "/.git/objects/" and "/__pycache__/" components. */
static long comp_scan_cb(__u64 idx, struct comp_scan_ctx *c)
{
    (void)idx;
    if (c->pos >= c->end)
        return 1;
    char *buf = scratch(c->slot);
    if (!buf)
        return 1;
    __u32 p = c->pos;
    c->pos = p + 1;
    if (scratch_ch(buf, p) != '/')
        return 0;
    if (match_at(buf, p + 1, ".git/objects/", 13) || match_at(buf, p + 1, "__pycache__/", 12)) {
        c->hit = 1;
        return 1;
    }
    return 0;
}

static __always_inline int component_noise(__u32 slot, __u32 start, __u32 len)
{
    struct comp_scan_ctx c = {};
    c.slot = slot;
    c.pos = start;
    c.end = start + len;
    bpf_loop(PATH_SHORT, comp_scan_cb, &c, 0);
    return c.hit;
}

/* ============================================================================================
 * Gear 1: raw_tp/sched_process_fork (spec 4.1.5)
 * ========================================================================================= */
static __always_inline void emit_fork_tagged(__u16 type, const struct proc_key *ck,
                                             const struct proc_key *pk, const struct session_tag *t,
                                             __u16 from_prev, long err, __u32 overflow_map)
{
    struct cortex_ev_fork_tagged *e = hi_reserve(sizeof(*e));
    if (!e)
        return;
    hdr_init(&e->hdr, type, sizeof(*e));
    e->child = *ck;
    e->parent = *pk;
    e->root = t->root;
    e->cmd_root = t->cmd_root;
    e->flags = t->flags;
    e->depth = t->depth;
    e->from_prev = from_prev;
    e->err = (__s32)err;
    e->_pad = overflow_map; /* EV_LINEAGE_OVERFLOW: which map refused (CORTEX_OVERFLOW_*) */
    e->ts_ns = now_ns();
    hi_submit(e);
}

SEC("raw_tp/sched_process_fork")
int cortex_fork(struct cortex_raw_tp_ctx *ctx)
{
    struct task_struct *creator = (struct task_struct *)ctx->args[0]; /* == current: the REAL creator */
    struct task_struct *child = (struct task_struct *)ctx->args[1];
    if (!child)
        return 0;
    __u32 ctgid = BPF_CORE_READ(child, tgid);
    if (ctgid != (__u32)BPF_CORE_READ(child, pid))
        return 0; /* CLONE_THREAD: same key */
    if (self_tgid(BPF_CORE_READ(creator, tgid)))
        return 0;

    struct proc_key pk;
    task_key(creator, &pk);
    struct proc_key ck = {};
    ck.tgid = ctgid;
    __u64 cns = BPF_CORE_READ(child, start_boottime);
    ck.start_ticks = ns_to_ticks(cns);

    __u16 from_prev = 0;
    struct session_tag *pt = bpf_map_lookup_elem(&cortex_lineage, &pk);
    if (!pt && cfg_get(CFG_PREV_ENABLED)) {
        pt = bpf_map_lookup_elem(&cortex_lineage_prev, &pk);
        if (pt) {
            from_prev = 1;
            bump(STAT_PREV_HIT);
        }
    }
    if (!pt) {
        /* untagged: 32 B RAM-only tree record (promotion barrier); off in SAFE */
        if (is_safe())
            return 0;
        struct cortex_ev_fork_tree *e = lo_reserve(sizeof(*e), 0);
        if (!e)
            return 0;
        hdr_init(&e->hdr, EV_FORK_TREE, sizeof(*e));
        e->child = ck;
        e->parent = pk;
        lo_submit(e);
        return 0;
    }

    struct session_tag t = *pt;
    t.flags &= ~TAG_FORK_CLEAR;
    t.depth = pt->depth < 0xffff ? pt->depth + 1 : 0xffff;
    if (pt->flags & (TAG_ROOT | TAG_SUB_AGENT_ROOT))
        t.cmd_root = ck;
    if (BPF_CORE_READ(creator, real_cred, uid.val) != t.owner_uid ||
        BPF_CORE_READ(creator, cred, euid.val) != t.owner_uid)
        t.flags |= TAG_UID_CHANGED;
    t.self_start_boottime_ns = cns;
    t.tagged_at_ns = now_ns();
    struct session_state *s = bpf_map_lookup_elem(&cortex_sessions, &t.root);
    t.parent_exec_seq = s ? s->exec_seq : 0;

    long err = bpf_map_update_elem(&cortex_lineage, &ck, &t, BPF_NOEXIST);
    if (err == -K_EEXIST) {
        bump(STAT_LINEAGE_EEXIST); /* a migration copy pass already inserted this exact key */
    } else if (err != 0) {
        bump(STAT_LINEAGE_INSERT_FAIL);
        cfg_set(CFG_LINEAGE_DEGRADED, 1); /* fail-closed latch (invariants 11, 19) */
        emit_fork_tagged(EV_LINEAGE_OVERFLOW, &ck, &pk, &t, from_prev, err, CORTEX_OVERFLOW_LINEAGE);
        return 0;
    }
    emit_fork_tagged(EV_FORK_TAGGED, &ck, &pk, &t, from_prev, 0, 0);
    return 0;
}

/* ============================================================================================
 * Gear 1: raw_tp/sched_process_exec (spec 4.1.6 Stage K + A1)
 * ========================================================================================= */
#define W8(a, b, c, d, e, f, g, h)                                                               \
    ((__u64)(a) | ((__u64)(b) << 8) | ((__u64)(c) << 16) | ((__u64)(d) << 24) |                 \
     ((__u64)(e) << 32) | ((__u64)(f) << 40) | ((__u64)(g) << 48) | ((__u64)(h) << 56))

static __always_inline __u64 word8(const char *s)
{
    __u64 w = 0;
    __builtin_memcpy(&w, s, 8);
    return w;
}

static __always_inline int comm_is_shell(const char comm[CORTEX_COMM_LEN])
{
    __u64 w = word8(comm);
    return w == W8('b', 'a', 's', 'h', 0, 0, 0, 0) || w == W8('z', 's', 'h', 0, 0, 0, 0, 0) ||
           w == W8('f', 'i', 's', 'h', 0, 0, 0, 0) || w == W8('s', 'h', 0, 0, 0, 0, 0, 0) ||
           w == W8('d', 'a', 's', 'h', 0, 0, 0, 0);
}

/* G2: .../claude/versions/<digits...> (live: ~/.local/share/claude/versions/2.1.347). */
static __always_inline int versioned_claude(struct linux_binprm *bprm)
{
    struct dentry *d = BPF_CORE_READ(bprm, file, f_path.dentry);
    struct dentry *p1 = BPF_CORE_READ(d, d_parent);
    struct dentry *p2 = BPF_CORE_READ(p1, d_parent);
    char n1[16] = {}, n2[16] = {};
    bpf_probe_read_kernel_str(n1, sizeof(n1), BPF_CORE_READ(p1, d_name.name));
    bpf_probe_read_kernel_str(n2, sizeof(n2), BPF_CORE_READ(p2, d_name.name));
    return word8(n1) == W8('v', 'e', 'r', 's', 'i', 'o', 'n', 's') && n1[8] == 0 &&
           word8(n2) == W8('c', 'l', 'a', 'u', 'd', 'e', 0, 0);
}

/* argv bytes [arg_start, arg_end) of the exec'ing task into the fork/exec scratch slot. */
static __always_inline __u32 read_argv(struct task_struct *cur, char *buf)
{
    struct mm_struct *mm = BPF_CORE_READ(cur, mm);
    __u64 a0 = BPF_CORE_READ(mm, arg_start);
    __u64 a1 = BPF_CORE_READ(mm, arg_end);
    if (a1 <= a0)
        return 0;
    __u64 n = a1 - a0;
    barrier_var(n);
    if (n > ARGV_DEEP)
        n = ARGV_DEEP;
    if (bpf_probe_read_user(buf, n, (const void *)a0) != 0) {
        bump(STAT_READ_ERR);
        return 0;
    }
    return (__u32)n;
}

struct argv_parse {
    __u32 len;
    __u32 state; /* 0 argv0, 1 arg start, 2 in flag, 3 in script, 4 done */
    __u32 start; /* basename start of the script argument */
    __u32 end;
};

static long argv_parse_cb(__u64 i, struct argv_parse *p)
{
    if (i >= p->len || p->state == 4)
        return 1;
    char *buf = scratch(SCRATCH_FORK_EXEC);
    if (!buf)
        return 1;
    char c = scratch_ch(buf, (__u32)i);
    switch (p->state) {
    case 0:
        if (c == 0)
            p->state = 1;
        break;
    case 1:
        if (c == '-') {
            p->state = 2;
        } else if (c != 0) {
            p->state = 3;
            p->start = (__u32)i;
        }
        break;
    case 2:
        if (c == 0)
            p->state = 1;
        break;
    case 3:
        if (c == '/') {
            p->start = (__u32)i + 1;
        } else if (c == 0) {
            p->end = (__u32)i;
            p->state = 4;
            return 1;
        }
        break;
    }
    return 0;
}

/* Interpreter rule: basename of the first non-flag argument after argv[0] with .js/.mjs/.cjs/.py
 * stripped (bpf_loop, <= 256 B), looked up in cortex_sig_comm. */
static __always_inline __u8 interp_script_kind(const char *buf, __u32 argv_len)
{
    struct argv_parse p = {};
    p.len = argv_len < ARGV_CRUISE ? argv_len : ARGV_CRUISE;
    bpf_loop(ARGV_CRUISE, argv_parse_cb, &p, 0);
    if (p.state == 3)
        p.end = p.len; /* unterminated last argument */
    else if (p.state != 4)
        return 0;
    if (p.end <= p.start || p.end > ARGV_CRUISE)
        return 0;
    __u32 n = p.end - p.start;
    if (n >= 4 && scratch_ch(buf, p.end - 4) == '.' && scratch_ch(buf, p.end - 1) == 's' &&
        scratch_ch(buf, p.end - 2) == 'j' &&
        (scratch_ch(buf, p.end - 3) == 'm' || scratch_ch(buf, p.end - 3) == 'c'))
        n -= 4;
    else if (n >= 3 && scratch_ch(buf, p.end - 3) == '.' &&
             ((scratch_ch(buf, p.end - 2) == 'j' && scratch_ch(buf, p.end - 1) == 's') ||
              (scratch_ch(buf, p.end - 2) == 'p' && scratch_ch(buf, p.end - 1) == 'y')))
        n -= 3;
    if (n == 0)
        return 0;
    barrier_var(n);
    if (n > CORTEX_COMM_LEN - 1)
        n = CORTEX_COMM_LEN - 1;
    char key[CORTEX_COMM_LEN] = {};
    bpf_probe_read_kernel(key, n, &buf[p.start & (ARGV_DEEP - 1)]);
    __u8 *kv = bpf_map_lookup_elem(&cortex_sig_comm, key);
    return kv ? *kv : 0;
}

static __always_inline void emit_session(__u16 type, const struct proc_key *k,
                                         const struct session_tag *t, const struct proc_key *parent,
                                         __u32 uid, __u8 kind, __u8 reason, __u32 status,
                                         const char comm[CORTEX_COMM_LEN])
{
    struct cortex_ev_session *e = hi_reserve(sizeof(*e));
    if (!e)
        return;
    hdr_init(&e->hdr, type, sizeof(*e));
    e->key = *k;
    e->root = t->root;
    if (parent)
        e->parent = *parent;
    else
        __builtin_memset(&e->parent, 0, sizeof(e->parent));
    e->uid = uid;
    e->flags = t->flags;
    e->harness_kind = kind;
    e->reason = reason;
    e->sub_depth = t->sub_depth;
    e->exit_status = status;
    e->ts_ns = now_ns();
    e->start_boottime_ns = t->self_start_boottime_ns;
    __builtin_memcpy(e->comm, comm, CORTEX_COMM_LEN);
    hi_submit(e);
}

static __always_inline void fill_exec(struct cortex_ev_exec *e, __u16 type, const struct proc_key *k,
                                      const struct proc_key *root, const struct proc_key *parent,
                                      __u32 uid, __u32 euid, __u32 tag_flags, __u32 exec_flags,
                                      __u8 kind, __u32 mode, __u64 seq, __u32 argc,
                                      const char comm[CORTEX_COMM_LEN], const char *argv,
                                      __u32 argv_len, __u32 cap)
{
    hdr_init(&e->hdr, type, sizeof(*e));
    e->key = *k;
    if (root)
        e->root = *root;
    else
        __builtin_memset(&e->root, 0, sizeof(e->root));
    e->parent = *parent;
    e->uid = uid;
    e->euid = euid;
    e->tag_flags = tag_flags;
    __u32 n = argv_len;
    barrier_var(n);
    if (n > cap) {
        n = cap;
        exec_flags |= EXEC_F_ARGV_TRUNC;
    }
    if (n > ARGV_DEEP)
        n = ARGV_DEEP;
    e->exec_flags = exec_flags;
    e->harness_kind = kind;
    e->mode = (__u8)mode;
    e->argc = argc > 0xffff ? 0xffff : (__u16)argc;
    e->argv_len = n;
    e->exec_seq = seq;
    e->ts_ns = now_ns();
    __builtin_memcpy(e->comm, comm, CORTEX_COMM_LEN);
    if (n)
        bpf_probe_read_kernel(e->argv, n, argv);
}

SEC("raw_tp/sched_process_exec")
int cortex_exec(struct cortex_raw_tp_ctx *ctx)
{
    struct task_struct *cur = (struct task_struct *)ctx->args[0]; /* == current */
    struct linux_binprm *bprm = (struct linux_binprm *)ctx->args[2];
    if (self_tgid(BPF_CORE_READ(cur, tgid)))
        return 0;

    struct proc_key k;
    task_key(cur, &k);
    char comm[CORTEX_COMM_LEN] = {};
    bpf_core_read(comm, sizeof(comm), &cur->comm);

    /* ---- Stage K ---- */
    __u8 kind = 0, reason = 0;
    __u8 *kv = bpf_map_lookup_elem(&cortex_sig_comm, comm);
    if (kv && *kv) {
        kind = *kv;
        reason = SESS_REASON_SIG_COMM;
    }
    if (!kind && comm[0] >= '0' && comm[0] <= '9' && versioned_claude(bprm)) {
        char ck[CORTEX_COMM_LEN] = {'c', 'l', 'a', 'u', 'd', 'e'};
        kv = bpf_map_lookup_elem(&cortex_sig_comm, ck);
        kind = (kv && *kv) ? *kv : 1;
        reason = SESS_REASON_VERSIONED;
    }
    int interp = bpf_map_lookup_elem(&cortex_sig_interp, comm) != 0;

    char *argv = scratch(SCRATCH_FORK_EXEC);
    if (!argv)
        return 0;
    __u32 argv_len = 0;
    int argv_read = 0;
    if (!kind && interp) {
        argv_len = read_argv(cur, argv);
        argv_read = 1;
        kind = interp_script_kind(argv, argv_len);
        if (kind)
            reason = SESS_REASON_INTERP;
    }

    struct task_struct *rp = BPF_CORE_READ(cur, real_parent);
    struct proc_key parent;
    task_key(rp, &parent);
    __u32 uid = BPF_CORE_READ(cur, real_cred, uid.val);
    __u32 euid = BPF_CORE_READ(cur, cred, euid.val);
    __u64 bt = BPF_CORE_READ(cur, group_leader, start_boottime);

    struct session_tag *tag = bpf_map_lookup_elem(&cortex_lineage, &k);

    /* ---- A1 exec rule ---- */
    if (kind && !(tag && (key_eq(&tag->root, &k) || key_eq(&tag->sub, &k)))) {
        struct session_tag nt = {};
        if (!tag || (tag->flags & TAG_WATCH_ONLY)) {
            /* rows 1-2: new provisional root (a watch-only tree is converted) */
            __u8 why = tag ? SESS_REASON_WATCH_CONV : reason;
            nt.root = k;
            nt.sub = k;
            nt.owner_uid = uid;
            nt.flags = TAG_ROOT | TAG_PROVISIONAL;
            nt.tagged_at_ns = now_ns();
            nt.self_start_boottime_ns = bt;
            nt.root_start_boottime_ns = bt;
            if (uid != euid)
                nt.flags |= TAG_UID_CHANGED;
            long err = bpf_map_update_elem(&cortex_lineage, &k, &nt, tag ? BPF_EXIST : BPF_NOEXIST);
            if (err) {
                bump(STAT_LINEAGE_INSERT_FAIL);
                cfg_set(CFG_LINEAGE_DEGRADED, 1);
                emit_fork_tagged(EV_LINEAGE_OVERFLOW, &k, &parent, &nt, 0, err, CORTEX_OVERFLOW_LINEAGE);
                return 0;
            }
            struct session_state zs = {};
            long serr = bpf_map_update_elem(&cortex_sessions, &k, &zs, BPF_NOEXIST);
            if (serr && serr != -K_EEXIST) {
                /* Never silent (V3.2): without session state every exec of this tree would hit
                 * STAT_NO_SESSION. Counted in the per-load .bss slot STAT_SESSION_INSERT_FAIL
                 * (the pinned cortex_stats keeps its ABI 3 size) and reported on rb_hi. */
                __sync_fetch_and_add(&cortex_session_insert_fail, 1);
                emit_fork_tagged(EV_LINEAGE_OVERFLOW, &k, &parent, &nt, 0, serr,
                                 CORTEX_OVERFLOW_SESSIONS);
            }
            emit_session(EV_SESSION_START, &k, &nt, &parent, uid, kind, why, 0, comm);
        } else {
            /* row 3: sub-agent root inside an existing session, never a new principal */
            nt = *tag;
            nt.sub = k;
            nt.sub_depth = tag->sub_depth < 0xffff ? tag->sub_depth + 1 : 0xffff;
            nt.flags |= TAG_SUB_AGENT_ROOT;
            if (bpf_map_update_elem(&cortex_lineage, &k, &nt, BPF_EXIST) == 0)
                emit_session(EV_SUB_AGENT, &k, &nt, &parent, uid, kind, reason, 0, comm);
        }
        tag = bpf_map_lookup_elem(&cortex_lineage, &k);
    }

    if (tag) {
        /* ---- tagged exec (row 4 and every agent row) ---- */
        if (uid != tag->owner_uid || euid != tag->owner_uid)
            __sync_fetch_and_or(&tag->flags, TAG_UID_CHANGED);
        struct proc_key root = tag->root;
        __u32 tflags = tag->flags;
        __u32 xflags = key_eq(&tag->cmd_root, &k) ? EXEC_F_CMD_ROOT : 0;
        struct session_state *s = bpf_map_lookup_elem(&cortex_sessions, &root);
        if (!s) {
            bump(STAT_NO_SESSION);
            return 0;
        }
        __sync_fetch_and_add(&s->n_exec, 1);
        __u64 seq = __sync_fetch_and_add(&s->exec_seq, 1);
        /* V3.2: SAFE cuts rb_lo only (spec 2.1 #16); the tagged EV_EXEC is an rb_hi record that
         * episodes need, so it keeps flowing (still bounded by the session bucket below). */
        __u64 now = now_ns();
        __u32 mode = session_mode(s, now);
        if (!take_lo(s, now, mode))
            return 0;
        if (!argv_read)
            argv_len = read_argv(cur, argv);
        if (interp)
            xflags |= EXEC_F_INTERP;
        struct cortex_ev_exec *e = hi_reserve(sizeof(*e));
        if (!e) {
            __sync_fetch_and_add(&s->n_drop_rb, 1);
            return 0;
        }
        fill_exec(e, EV_EXEC, &k, &root, &parent, uid, euid, tflags, xflags, kind, mode, seq,
                  BPF_CORE_READ(bprm, argc), comm, argv, argv_len,
                  (mode & MODE_DEEP) ? ARGV_DEEP : ARGV_CRUISE);
        hi_submit(e);
        return 0;
    }

    /* ---- untagged: TTY-bearing shells (human-shell detection) and interpreters only ---- */
    __u32 xflags = 0;
    if (BPF_CORE_READ(cur, signal, tty))
        xflags |= EXEC_F_TTY;
    if (comm_is_shell(comm))
        xflags |= EXEC_F_SHELL;
    char pcomm[CORTEX_COMM_LEN] = {};
    bpf_core_read(pcomm, sizeof(pcomm), &rp->comm);
    if (comm_is_shell(pcomm))
        xflags |= EXEC_F_PARENT_SH;
    if (interp)
        xflags |= EXEC_F_INTERP;
    int want = ((xflags & EXEC_F_TTY) && (xflags & (EXEC_F_SHELL | EXEC_F_PARENT_SH))) || interp;
    if (!want)
        return 0;
    if (is_safe()) {
        bump(STAT_SAFE_SUPPRESSED);
        return 0;
    }
    if (!take_untagged(now_ns()))
        return 0;
    if (!argv_read)
        argv_len = read_argv(cur, argv);
    struct cortex_ev_exec *e = lo_reserve(sizeof(*e), 0);
    if (!e)
        return 0;
    fill_exec(e, EV_EXEC_UNTAGGED, &k, 0, &parent, uid, euid, 0, xflags, 0, 0, 0,
              BPF_CORE_READ(bprm, argc), comm, argv, argv_len, ARGV_CRUISE);
    lo_submit(e);
    return 0;
}

/* ============================================================================================
 * Gear 1: raw_tp/sched_process_exit (signal->live == 0) and sched_process_free
 * ========================================================================================= */
SEC("raw_tp/sched_process_exit")
int cortex_exit(struct cortex_raw_tp_ctx *ctx)
{
    struct task_struct *t = (struct task_struct *)ctx->args[0];
    if (BPF_CORE_READ(t, signal, live.counter) != 0)
        return 0; /* not the last thread of the group */
    struct proc_key k;
    task_key(t, &k);
    struct session_tag *tag = bpf_map_lookup_elem(&cortex_lineage, &k);
    if (!tag)
        return 0;

    __u32 status = BPF_CORE_READ(t, exit_code);
    if (BPF_CORE_READ(t, signal, flags) & K_SIGNAL_GROUP_EXIT)
        status = BPF_CORE_READ(t, signal, group_exit_code);
    struct proc_key root = tag->root;
    struct proc_key cmd_root = tag->cmd_root;
    __u32 tflags = tag->flags;
    int is_cmd_root = key_eq(&cmd_root, &k);
    int is_root = (tflags & TAG_ROOT) && key_eq(&root, &k);
    char comm[CORTEX_COMM_LEN] = {};
    bpf_core_read(comm, sizeof(comm), &t->comm);

    struct session_state *s = bpf_map_lookup_elem(&cortex_sessions, &root);
    int safe = is_safe();
    __u64 now = now_ns();
    __u32 mode = 0;
    if (s) {
        if (is_cmd_root && status != 0)
            __sync_fetch_and_add(&s->n_exit_fail, 1); /* zoom trigger (a), counted also in SAFE */
        mode = session_mode(s, now);
    }

    /* exit record (lo bucket, rb_hi ring: kept in SAFE like EV_EXEC, V3.2) */
    if (s && take_lo(s, now, mode)) {
        struct cortex_ev_exit *e = hi_reserve(sizeof(*e));
        if (e) {
            hdr_init(&e->hdr, EV_EXIT, sizeof(*e));
            e->key = k;
            e->root = root;
            e->cmd_root = cmd_root;
            e->tag_flags = tflags;
            e->status = status;
            e->code = (status >> 8) & 0xff;
            e->sig = status & 0x7f;
            e->core = (status & 0x80) ? 1 : 0;
            e->is_cmd_root = is_cmd_root;
            e->_pad = 0;
            e->ts_ns = now;
            __builtin_memcpy(e->comm, comm, CORTEX_COMM_LEN);
            hi_submit(e);
        } else {
            __sync_fetch_and_add(&s->n_drop_rb, 1);
        }
    }

    /* cmd_root output tail: failures (and DEEP --tails successes) via the failure bucket */
    if (is_cmd_root) {
        struct out_tail *tail = bpf_map_lookup_elem(&cortex_tails, &k);
        int want = status != 0 || (mode & MODE_F_TAILS);
        if (tail && want && s && !safe && take_fail(s, now)) {
            struct cortex_ev_tail *e = lo_reserve(sizeof(*e), s);
            if (e) {
                hdr_init(&e->hdr, EV_TAIL, sizeof(*e));
                e->cmd_root = k;
                e->root = root;
                e->status = status;
                e->flags = status != 0 ? TAIL_F_FAILED : TAIL_F_SUCCESS;
                e->ts_ns = now;
                bpf_probe_read_kernel(&e->tail, sizeof(e->tail), tail);
                lo_submit(e);
                bump(STAT_TAIL_EMITTED);
            }
        }
        bpf_map_delete_elem(&cortex_tails, &k); /* always deleted */
    }

    /* the zombie keeps its tag until reaped (H-2): never delete cortex_lineage here */
    __sync_fetch_and_or(&tag->flags, TAG_EXITED);

    if (is_root) {
        bpf_map_delete_elem(&cortex_sessions, &k);
        struct session_tag snap = *tag;
        emit_session(EV_SESSION_END, &k, &snap, 0, snap.owner_uid, 0, SESS_REASON_EXIT, status,
                     comm);
    }
    return 0;
}

SEC("raw_tp/sched_process_free")
int cortex_free(struct cortex_raw_tp_ctx *ctx)
{
    struct task_struct *t = (struct task_struct *)ctx->args[0];
    __u32 tgid = BPF_CORE_READ(t, tgid);
    if (tgid != (__u32)BPF_CORE_READ(t, pid))
        return 0; /* only the (current) group leader owns the key */
    struct proc_key k = {};
    k.tgid = tgid;
    k.start_ticks = ns_to_ticks(BPF_CORE_READ(t, start_boottime));
    if (bpf_map_delete_elem(&cortex_lineage, &k) == 0)
        bpf_map_delete_elem(&cortex_tails, &k); /* stray tail re-created by a late writer */
    return 0;
}

/* ============================================================================================
 * Gear 1: fentry/tcp_connect (replaces sys_enter_connect)
 * ========================================================================================= */
SEC("fentry/tcp_connect")
int BPF_PROG(cortex_tcp_connect, struct sock *sk)
{
    if (self_tgid(bpf_get_current_pid_tgid() >> 32))
        return 0;
    __u16 family = sk->__sk_common.skc_family;
    struct netseen_key nk = {};
    __u8 saddr[16] = {};
    int ssh_local = 0;
    __u16 dport = bpf_ntohs(sk->__sk_common.skc_dport);
    if (family == K_AF_INET) {
        __be32 d = sk->__sk_common.skc_daddr;
        __be32 sa = sk->__sk_common.skc_rcv_saddr;
        __builtin_memcpy(nk.daddr, &d, 4);
        __builtin_memcpy(saddr, &sa, 4);
        ssh_local = dport == 22 && d == bpf_htonl(0x7f000001);
    } else if (family == K_AF_INET6) {
        bpf_probe_read_kernel(nk.daddr, 16, &sk->__sk_common.skc_v6_daddr);
        bpf_probe_read_kernel(saddr, 16, &sk->__sk_common.skc_v6_rcv_saddr);
        __u64 lo = 0, hi = 0;
        __builtin_memcpy(&lo, nk.daddr, 8);
        __builtin_memcpy(&hi, &nk.daddr[8], 8);
        ssh_local = dport == 22 && lo == 0 && hi == W8(0, 0, 0, 0, 0, 0, 0, 1);
    } else {
        return 0;
    }
    nk.dport = dport;
    nk.family = family;
    current_key(&nk.key);
    __u16 flags = 0;
    struct session_state *s = 0;
    struct proc_key root = {};
    __u64 now = now_ns();

    struct session_tag *tag = bpf_map_lookup_elem(&cortex_lineage, &nk.key);
    if (tag) {
        root = tag->root;
        s = bpf_map_lookup_elem(&cortex_sessions, &root);
        if (s)
            __sync_fetch_and_add(&s->n_connect, 1);
        if (ssh_local) {
            flags |= NET_F_SSH_LOCAL;
            broker_hit(tag, &nk.key, BROKER_KIND_SSH_LOCAL, 0, 0);
        }
        if (is_safe()) {
            bump(STAT_SAFE_SUPPRESSED);
            return 0;
        }
        if (!s) {
            bump(STAT_NO_SESSION);
            return 0;
        }
        __u32 mode = session_mode(s, now);
        if (!(mode & MODE_DEEP)) {
            __u64 *last = bpf_map_lookup_elem(&cortex_netseen, &nk);
            if (last && now - *last < CORTEX_CONNECT_DEDUP_NS) {
                bump(STAT_DEDUP_HIT);
                return 0;
            }
            bpf_map_update_elem(&cortex_netseen, &nk, &now, BPF_ANY);
        }
        if (!take_lo(s, now, mode))
            return 0;
    } else {
        if (is_safe())
            return 0;
        if (bpf_map_lookup_elem(&cortex_infer_ports, &dport)) {
            flags |= NET_F_INFER_PORT;
        } else if (dport == 443) {
            char comm[CORTEX_COMM_LEN] = {};
            bpf_get_current_comm(comm, sizeof(comm));
            if (bpf_map_lookup_elem(&cortex_sig_interp, comm))
                flags |= NET_F_INTERP_443;
        }
        if (!flags)
            return 0;
        __u64 *last = bpf_map_lookup_elem(&cortex_netseen, &nk);
        if (last && now - *last < CORTEX_CONNECT_DEDUP_NS) {
            bump(STAT_DEDUP_HIT);
            return 0;
        }
        bpf_map_update_elem(&cortex_netseen, &nk, &now, BPF_ANY);
        if (!take_untagged(now))
            return 0;
    }

    struct cortex_ev_connect *e = lo_reserve(sizeof(*e), s);
    if (!e)
        return 0;
    hdr_init(&e->hdr, tag ? EV_CONNECT : EV_NET_CANDIDATE, sizeof(*e));
    e->key = nk.key;
    e->root = root;
    __builtin_memcpy(e->daddr, nk.daddr, 16);
    __builtin_memcpy(e->saddr, saddr, 16);
    e->dport = dport;
    e->sport = sk->__sk_common.skc_num;
    e->family = family;
    e->flags = flags;
    e->ts_ns = now;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    lo_submit(e);
    return 0;
}

/* ============================================================================================
 * Gear 1: classic tracepoints (low rate)
 * ========================================================================================= */
SEC("tp/oom/mark_victim")
int cortex_oom_victim(struct trace_event_raw_mark_victim *ctx)
{
    __u32 pid = ctx->pid;
    if (self_tgid(pid))
        return 0;
    struct cortex_ev_oom *e = hi_reserve(sizeof(*e));
    if (!e)
        return 0;
    hdr_init(&e->hdr, EV_OOM_VICTIM, sizeof(*e));
    e->pid = pid;
    e->_pad = 0;
    e->ts_ns = now_ns();
    /* Linux >= 6.9 adds comm/uid/memory fields to the tracepoint; older kernels carry only `pid`.
     * There the record keeps uid = 0, total_vm_pages = rss_pages = 0, oom_score_adj = 0 and an
     * empty comm (ABI layout unchanged; userspace treats total_vm_pages == 0 as "not reported"). */
    struct trace_event_raw_mark_victim___v69 *v = (void *)ctx;
    if (bpf_core_field_exists(v->total_vm)) {
        e->uid = v->uid;
        e->total_vm_pages = v->total_vm;
        e->rss_pages = v->anon_rss + v->file_rss + v->shmem_rss;
        e->oom_score_adj = v->oom_score_adj;
        __u32 loc = v->__data_loc_comm;
        if (bpf_probe_read_kernel_str(e->comm, sizeof(e->comm), (void *)ctx + (loc & 0xffff)) < 0)
            e->comm[0] = 0;
    } else {
        e->uid = 0;
        e->total_vm_pages = 0;
        e->rss_pages = 0;
        e->oom_score_adj = 0;
        e->comm[0] = 0;
    }
    current_key(&e->killer);
    hi_submit(e);
    return 0;
}

SEC("tp/signal/signal_generate")
int cortex_signal_generate(struct trace_event_raw_signal_generate *ctx)
{
    int sig = ctx->sig;
    if (sig != 9 && sig != 11 && sig != 6 && sig != 7)
        return 0; /* one compare for every other signal */
    __u32 target = ctx->pid;
    if (self_tgid(target))
        return 0;
    struct cortex_ev_signal *e = hi_reserve(sizeof(*e));
    if (!e)
        return 0;
    hdr_init(&e->hdr, EV_FATAL_SIGNAL, sizeof(*e));
    e->target_pid = target;
    e->sig = sig;
    e->code = ctx->code;
    e->result = ctx->result;
    e->group = ctx->group;
    e->_pad = 0;
    current_key(&e->sender);
    e->ts_ns = now_ns();
    bpf_probe_read_kernel(e->target_comm, sizeof(e->target_comm), ctx->comm);
    hi_submit(e);
    return 0;
}

SEC("tp/sock/inet_sock_set_state")
int cortex_inet_listen(struct trace_event_raw_inet_sock_set_state *ctx)
{
    int newstate = ctx->newstate;
    int oldstate = ctx->oldstate;
    /* up: * -> LISTEN. down: LISTEN -> CLOSE only. inet_csk_clone_lock() copies the listener's
     * state into every accepted child and then moves it LISTEN -> SYN_RECV; that is not a
     * listener going away and must not be reported. */
    if (newstate != K_TCP_LISTEN && !(oldstate == K_TCP_LISTEN && newstate == K_TCP_CLOSE))
        return 0;
    if (ctx->protocol != K_IPPROTO_TCP)
        return 0;
    if (self_tgid(bpf_get_current_pid_tgid() >> 32))
        return 0;
    if (is_safe()) {
        bump(STAT_SAFE_SUPPRESSED);
        return 0;
    }
    __u16 family = ctx->family;
    struct cortex_ev_listen *e = lo_reserve(sizeof(*e), 0);
    if (!e)
        return 0;
    hdr_init(&e->hdr, EV_LISTEN, sizeof(*e));
    current_key(&e->key);
    __builtin_memset(e->addr, 0, sizeof(e->addr));
    if (family == K_AF_INET6)
        bpf_probe_read_kernel(e->addr, 16, ctx->saddr_v6);
    else
        bpf_probe_read_kernel(e->addr, 4, ctx->saddr);
    e->port = ctx->sport;
    e->family = family;
    e->up = newstate == K_TCP_LISTEN;
    e->_pad[0] = 0;
    e->_pad[1] = 0;
    e->_pad[2] = 0;
    e->ts_ns = now_ns();
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    lo_submit(e);
    return 0;
}

/* ============================================================================================
 * Gear 2: fexit/security_file_open (spec 4.1.7 order)
 * ========================================================================================= */
/* inode mtime seconds across kernels: i_mtime_sec (>= 6.11), __i_mtime (6.7 .. 6.10), i_mtime
 * (< 6.7). Every read is guarded by a CO-RE field-existence relocation. The 6.11+ read stays a
 * direct BTF load (as before); the older flavors use bpf_core_read so each relocation stays on
 * its own instruction instead of being merged into one shared pointer-plus-offset load. */
static __always_inline __s64 inode_mtime_sec(struct inode *inode)
{
    struct inode___v611 *a = (void *)inode;
    if (bpf_core_field_exists(a->i_mtime_sec))
        return a->i_mtime_sec;
    __s64 sec = 0;
    struct inode___v67 *b = (void *)inode;
    struct inode___pre67 *c = (void *)inode;
    if (bpf_core_field_exists(b->__i_mtime))
        bpf_core_read(&sec, sizeof(sec), &b->__i_mtime.tv_sec);
    else if (bpf_core_field_exists(c->i_mtime))
        bpf_core_read(&sec, sizeof(sec), &c->i_mtime.tv_sec);
    return sec;
}

SEC("fexit/security_file_open")
int BPF_PROG(cortex_file_open, struct file *file, int ret)
{
    if (ret != 0)
        return 0;
    struct proc_key k;
    current_key(&k);
    struct session_tag *tag = bpf_map_lookup_elem(&cortex_lineage, &k);
    if (!tag)
        return 0;
    struct proc_key root = tag->root;
    struct session_state *s = bpf_map_lookup_elem(&cortex_sessions, &root);
    if (!s) {
        bump(STAT_NO_SESSION);
        return 0;
    }

    __u32 f_mode = file->f_mode;
    __u32 f_flags = file->f_flags;
    /* branchless: FMODE_WRITE bit 1, FMODE_CREATED bit 20, O_TRUNC bit 9 */
    __u32 is_mut = ((f_mode >> 1) | (f_mode >> 20) | (f_flags >> 9)) & 1;
    if (is_mut)
        __sync_fetch_and_add(&s->n_mut, 1);
    else
        __sync_fetch_and_add(&s->n_read, 1);
    int safe = is_safe();
    if (safe && !is_mut) {
        bump(STAT_SAFE_SUPPRESSED); /* read attention off in SAFE */
        return 0;
    }

    __u64 now = now_ns();
    __u32 mode = session_mode(s, now);
    struct inode *inode = file->f_inode;
    __u64 ino = inode->i_ino;
    __u32 dev = inode->i_sb->s_dev;

    /* dedup BEFORE d_path: reads per epoch, mutations per 1 s (CRUISE only) */
    if (!(mode & MODE_DEEP)) {
        struct seen_key sk = {};
        sk.root = root;
        sk.dev_ino = ((__u64)dev << 40) ^ ino;
        __u64 val;
        __u64 *seen;
        if (is_mut) {
            sk.dev_ino |= SEEN_MUT_BIT;
            seen = bpf_map_lookup_elem(&cortex_seen, &sk);
            if (seen && now - *seen < CORTEX_MUT_DEDUP_NS) {
                bump(STAT_DEDUP_HIT);
                return 0;
            }
            val = now;
        } else {
            sk.dev_ino &= ~SEEN_MUT_BIT;
            val = cfg_get(CFG_READ_EPOCH);
            seen = bpf_map_lookup_elem(&cortex_seen, &sk);
            if (seen && *seen == val) {
                bump(STAT_DEDUP_HIT);
                return 0;
            }
        }
        bpf_map_update_elem(&cortex_seen, &sk, &val, BPF_ANY);
    }

    char *buf = scratch(SCRATCH_FILE_OPEN);
    if (!buf)
        return 0;
    __u32 fflags = 0;
    int long_path = 0;
    long n = bpf_d_path(&file->f_path, buf, PATH_SHORT);
    if (n == -K_ENAMETOOLONG) {
        n = bpf_d_path(&file->f_path, buf, PATH_LONG);
        long_path = 1;
    }
    __u32 len = 0; /* bytes before the NUL */
    __u8 pol = PATHPOL_MISS;
    if (n > 0 && n <= PATH_LONG) {
        len = (__u32)n - 1;
        pol = pathpol_lookup(buf, 0, len);
    } else {
        bump(STAT_READ_ERR);
        fflags |= FILE_F_TRUNCATED; /* resolve (dev, ino) via open_by_handle_at */
        long_path = 0;
        len = 0;
    }
    if (pol == PATHPOL_DROP)
        return 0;
    if (pol == PATHPOL_TRIPWIRE && is_mut && len)
        broker_hit(tag, &k, BROKER_KIND_PATH_MUT, 0, buf);
    if ((pol == PATHPOL_MUT_ONLY || pol == PATHPOL_TRIPWIRE) && !is_mut)
        return 0;
    if (safe) {
        bump(STAT_SAFE_SUPPRESSED);
        return 0;
    }
    if (len && suffix_noise(SCRATCH_FILE_OPEN, buf, 0, len < 2048 ? len : 2048))
        return 0;
    if (len && is_mut && component_noise(SCRATCH_FILE_OPEN, 0, len < PATH_SHORT ? len : PATH_SHORT))
        return 0;
    if (!take_lo(s, now, mode))
        return 0;

    /* branchless flag extraction (bit positions: include/linux/fs.h, uapi fcntl.h) */
    fflags |= is_mut * FILE_F_MUT;
    fflags |= ((f_mode >> 20) & 1) * FILE_F_CREATED;
    fflags |= ((f_flags >> 9) & 1) * FILE_F_TRUNC;
    fflags |= ((f_flags >> 16) & 1) * FILE_F_DIR;
    fflags |= ((f_mode >> 5) & 1) * FILE_F_EXEC;
    fflags |= ((f_flags >> 10) & 1) * FILE_F_APPEND;
    fflags |= ((f_mode >> 1) & 1) * FILE_F_WRITE;

    if (!long_path) {
        struct cortex_ev_file *e = lo_reserve(sizeof(*e), s);
        if (!e)
            return 0;
        hdr_init(&e->hdr, EV_FILE_OPEN, sizeof(*e));
        e->key = k;
        e->root = root;
        e->dev = dev;
        e->ino = ino;
        e->mtime_sec = inode_mtime_sec(inode);
        e->i_mode = inode->i_mode;
        e->f_mode = f_mode;
        e->f_flags = f_flags;
        e->flags = fflags;
        e->path_len = (__s32)n;
        e->pathpol = pol;
        e->mode = (__u8)mode;
        e->_pad = 0;
        e->ts_ns = now;
        __u32 c = len + 1;
        barrier_var(c);
        if (c > PATH_SHORT)
            c = PATH_SHORT;
        if (len)
            bpf_probe_read_kernel(e->path, c, buf);
        else
            e->path[0] = 0;
        lo_submit(e);
    } else {
        struct cortex_ev_file_long *e = lo_reserve(sizeof(*e), s);
        if (!e)
            return 0;
        hdr_init(&e->hdr, EV_FILE_OPEN_LONG, sizeof(*e));
        e->key = k;
        e->root = root;
        e->dev = dev;
        e->ino = ino;
        e->mtime_sec = inode_mtime_sec(inode);
        e->i_mode = inode->i_mode;
        e->f_mode = f_mode;
        e->f_flags = f_flags;
        e->flags = fflags;
        e->path_len = (__s32)n;
        e->pathpol = pol;
        e->mode = (__u8)mode;
        e->_pad = 0;
        e->ts_ns = now;
        __u32 c = len + 1;
        barrier_var(c);
        if (c > PATH_LONG)
            c = PATH_LONG;
        bpf_probe_read_kernel(e->path, c, buf);
        lo_submit(e);
    }
    return 0;
}

/* ============================================================================================
 * Gear 2: fentry/security_path_* (bounded CO-RE dentry+mount walk, 32 components)
 *
 * The walk writes the path right-to-left into the path-walk scratch slot so it ends at
 * buf[WALK_END] (NUL) and starts at buf[off]: one LPM lookup and one copy, no reversal pass.
 * ========================================================================================= */
#define WALK_MAX 32
#define WALK_END 2048
#define WALK_NAME_MAX 255

struct walk_ctx {
    struct dentry *d;
    struct vfsmount *vmnt;
    struct dentry *root_d;
    struct vfsmount *root_mnt;
    __u32 off;
    __u32 n;
    __u32 flags;
    __u32 _pad;
};

static long walk_cb(__u64 idx, struct walk_ctx *c)
{
    (void)idx;
    struct dentry *d = c->d;
    struct vfsmount *vmnt = c->vmnt;
    if (d == c->root_d && vmnt == c->root_mnt) {
        c->flags |= WALK_F_HIT_ROOT;
        return 1;
    }
    struct dentry *mnt_root = BPF_CORE_READ(vmnt, mnt_root);
    struct dentry *parent = BPF_CORE_READ(d, d_parent);
    if (d == mnt_root || d == parent) {
        struct mount *m = (struct mount *)((void *)vmnt - bpf_core_field_offset(struct mount, mnt));
        struct mount *mp = BPF_CORE_READ(m, mnt_parent);
        if (m == mp) {
            c->flags |= WALK_F_HIT_GLOBAL_ROOT;
            return 1;
        }
        c->d = BPF_CORE_READ(m, mnt_mountpoint);
        c->vmnt = (struct vfsmount *)((void *)mp + bpf_core_field_offset(struct mount, mnt));
        return 0;
    }
    char *buf = scratch(SCRATCH_PATH_WALK);
    if (!buf)
        return 1;
    __u32 len = BPF_CORE_READ(d, d_name.len);
    const unsigned char *name = BPF_CORE_READ(d, d_name.name);
    if (len == 0 || !name) {
        c->flags |= WALK_F_READ_ERR;
        return 1;
    }
    if (len > WALK_NAME_MAX)
        len = WALK_NAME_MAX;
    if (c->off < len + 1) {
        c->flags |= WALK_F_TRUNCATED;
        return 1;
    }
    __u32 off = c->off - len - 1;
    buf[off & (WALK_END - 1)] = '/';
    if (bpf_probe_read_kernel(&buf[(off + 1) & (WALK_END - 1)], len, name) != 0) {
        c->flags |= WALK_F_READ_ERR;
        return 1;
    }
    c->off = off;
    c->n += 1;
    c->d = parent;
    return 0;
}

/* Returns the path start offset in the walk slot; *plen = bytes before the NUL. */
static __always_inline __u32 walk_path(char *buf, struct vfsmount *vmnt, struct dentry *d,
                                       __u32 *plen, __u32 *wflags, __u32 *ncomp)
{
    struct task_struct *cur = (struct task_struct *)bpf_get_current_task();
    struct walk_ctx c = {};
    c.d = d;
    c.vmnt = vmnt;
    c.root_d = BPF_CORE_READ(cur, fs, root.dentry);
    c.root_mnt = BPF_CORE_READ(cur, fs, root.mnt);
    c.off = WALK_END;
    buf[WALK_END] = 0;
    bpf_loop(WALK_MAX, walk_cb, &c, 0);
    if (!(c.flags & (WALK_F_HIT_ROOT | WALK_F_HIT_GLOBAL_ROOT | WALK_F_READ_ERR)))
        c.flags |= WALK_F_TRUNCATED; /* 32 components exhausted */
    if (c.off == WALK_END) { /* the root itself */
        c.off = WALK_END - 1;
        buf[(WALK_END - 1) & (WALK_END - 1)] = '/';
    }
    __u32 off = c.off;
    if (off > WALK_END - 1)
        off = WALK_END - 1;
    *plen = WALK_END - off;
    *wflags = c.flags;
    *ncomp = c.n;
    return off;
}

static __always_inline void path_mut(__u16 op, const struct path *dpath, struct vfsmount *vmnt,
                                     struct dentry *d, __u32 aux, __u64 ts)
{
    struct proc_key k;
    current_key(&k);
    struct session_tag *tag = bpf_map_lookup_elem(&cortex_lineage, &k);
    if (!tag)
        return;
    struct proc_key root = tag->root;
    struct session_state *s = bpf_map_lookup_elem(&cortex_sessions, &root);
    if (!s) {
        bump(STAT_NO_SESSION);
        return;
    }
    __sync_fetch_and_add(&s->n_mut, 1);
    int safe = is_safe();
    __u64 now = now_ns();
    __u32 mode = session_mode(s, now);
    __u64 ino = BPF_CORE_READ(d, d_inode, i_ino);
    __u32 dev = BPF_CORE_READ(d, d_sb, s_dev);

    if (!(mode & MODE_DEEP) && ino) {
        struct seen_key sk = {};
        sk.root = root;
        sk.dev_ino = ((((__u64)dev << 40) ^ ino) ^ ((__u64)op << 52)) | SEEN_MUT_BIT;
        __u64 *seen = bpf_map_lookup_elem(&cortex_seen, &sk);
        if (seen && now - *seen < CORTEX_MUT_DEDUP_NS) {
            bump(STAT_DEDUP_HIT);
            return;
        }
        bpf_map_update_elem(&cortex_seen, &sk, &now, BPF_ANY);
    }

    char *buf = scratch(SCRATCH_PATH_WALK);
    if (!buf)
        return;
    __u32 start = 0, len = 0, wflags = 0, ncomp = 0;
    long plen;
    if (dpath) {
        long r = bpf_d_path((struct path *)dpath, buf, PATH_SHORT);
        wflags = WALK_F_DPATH;
        if (r > 0 && r <= PATH_SHORT) {
            len = (__u32)r - 1;
        } else {
            wflags |= WALK_F_READ_ERR | WALK_F_TRUNCATED;
            bump(STAT_READ_ERR);
        }
        plen = r;
    } else {
        start = walk_path(buf, vmnt, d, &len, &wflags, &ncomp);
        plen = len + 1;
    }
    if (start > WALK_END - 1)
        return;
    __u8 pol = len ? pathpol_lookup(buf, start, len) : PATHPOL_MISS;
    if (pol == PATHPOL_DROP)
        return;
    if (pol == PATHPOL_TRIPWIRE)
        broker_hit(tag, &k, BROKER_KIND_PATH_MUT, 0, &buf[start & (WALK_END - 1)]);
    if (safe) {
        bump(STAT_SAFE_SUPPRESSED);
        return;
    }
    if (len && component_noise(SCRATCH_PATH_WALK, start, len < PATH_SHORT ? len : PATH_SHORT))
        return;
    if (!take_lo(s, now, mode))
        return;

    struct cortex_ev_path *e = lo_reserve(sizeof(*e), s);
    if (!e)
        return;
    hdr_init(&e->hdr, EV_PATH_MUT, sizeof(*e));
    e->key = k;
    e->root = root;
    e->dev = dev;
    e->ino = ino;
    e->op = op;
    e->walk_flags = (__u16)wflags;
    e->ncomp = (__u16)ncomp;
    e->pathpol = pol;
    e->mode = (__u8)mode;
    e->path_len = (__s32)plen;
    e->aux = aux;
    e->ts_ns = ts;
    __u32 c = len + 1;
    barrier_var(c);
    if (c > PATH_SHORT - 1)
        c = PATH_SHORT - 1;
    if (len)
        bpf_probe_read_kernel(e->path, c, &buf[start & (WALK_END - 1)]);
    e->path[c < PATH_SHORT ? c : PATH_SHORT - 1] = 0;
    e->path[PATH_SHORT - 1] = 0;
    lo_submit(e);
}

SEC("fentry/security_path_unlink")
int BPF_PROG(cortex_path_unlink, const struct path *dir, struct dentry *dentry)
{
    path_mut(PATH_OP_UNLINK, 0, dir->mnt, dentry, 0, now_ns());
    return 0;
}

SEC("fentry/security_path_rmdir")
int BPF_PROG(cortex_path_rmdir, const struct path *dir, struct dentry *dentry)
{
    path_mut(PATH_OP_RMDIR, 0, dir->mnt, dentry, 0, now_ns());
    return 0;
}

SEC("fentry/security_path_mkdir")
int BPF_PROG(cortex_path_mkdir, const struct path *dir, struct dentry *dentry, umode_t mode)
{
    path_mut(PATH_OP_MKDIR, 0, dir->mnt, dentry, mode, now_ns());
    return 0;
}

SEC("fentry/security_path_symlink")
int BPF_PROG(cortex_path_symlink, const struct path *dir, struct dentry *dentry,
             const char *old_name)
{
    path_mut(PATH_OP_SYMLINK, 0, dir->mnt, dentry, 0, now_ns());
    return 0;
}

SEC("fentry/security_path_link")
int BPF_PROG(cortex_path_link, struct dentry *old_dentry, const struct path *new_dir,
             struct dentry *new_dentry)
{
    path_mut(PATH_OP_LINK, 0, new_dir->mnt, new_dentry, 0, now_ns());
    return 0;
}

SEC("fentry/security_path_rename")
int BPF_PROG(cortex_path_rename, const struct path *old_dir, struct dentry *old_dentry,
             const struct path *new_dir, struct dentry *new_dentry, unsigned int flags)
{
    __u64 ts = now_ns();
    path_mut(PATH_OP_RENAME_OLD, 0, old_dir->mnt, old_dentry, flags, ts);
    path_mut(PATH_OP_RENAME_NEW, 0, new_dir->mnt, new_dentry, flags, ts);
    return 0;
}

SEC("fentry/security_path_truncate")
int BPF_PROG(cortex_path_truncate, const struct path *path)
{
    path_mut(PATH_OP_TRUNCATE, path, path->mnt, path->dentry, 0, now_ns());
    return 0;
}

/* ============================================================================================
 * Gear 2: command output tails on fentry/pipe_write + fentry/tty_write (PASSED v3-p0 PG3 split)
 * ========================================================================================= */
struct tail_ctx {
    struct proc_key key;
    const char *src;
    __u64 remaining;
};

static long tail_chunk_cb(__u64 idx, struct tail_ctx *c)
{
    (void)idx;
    if (c->remaining == 0)
        return 1;
    struct out_tail *t = bpf_map_lookup_elem(&cortex_tails, &c->key);
    if (!t)
        return 1;
    __u64 n = c->remaining;
    if (n > TAIL_CHUNK)
        n = TAIL_CHUNK;
    __u32 off = t->head & (TAIL_CAP - 1);
    __u64 first = TAIL_CAP - off;
    if (first > n)
        first = n;
    if (first > TAIL_CHUNK)
        first = TAIL_CHUNK;
    bpf_probe_read_user(&t->buf[off], first, c->src);
    __u64 second = n - first;
    if (second > TAIL_CHUNK)
        second = TAIL_CHUNK;
    if (second)
        bpf_probe_read_user(&t->buf[0], second, c->src + first);
    __sync_fetch_and_add(&t->head, n);
    c->src += n;
    c->remaining -= n;
    return 0;
}

static __always_inline void tail_append(const struct proc_key *key, const char *src, __u64 count)
{
    if (count == 0 || !src)
        return;
    struct out_tail *t = bpf_map_lookup_elem(&cortex_tails, key);
    if (!t) {
        __u32 zero = 0;
        struct out_tail *tmpl = bpf_map_lookup_elem(&cortex_tail_tmpl, &zero);
        if (!tmpl)
            return;
        bpf_map_update_elem(&cortex_tails, key, tmpl, BPF_NOEXIST);
        t = bpf_map_lookup_elem(&cortex_tails, key);
        if (!t) {
            bump(STAT_TAIL_CREATE_FAIL);
            return;
        }
    }
    __sync_fetch_and_add(&t->writes, 1);
    struct tail_ctx c = {};
    c.key = *key;
    c.src = src;
    c.remaining = count;
    if (count > TAIL_CAP) {
        /* only the last 8 KiB survive in the ring; keep head consistent with the stream */
        __sync_fetch_and_add(&t->head, count - TAIL_CAP);
        c.src = src + (count - TAIL_CAP);
        c.remaining = TAIL_CAP;
    }
    bpf_loop(TAIL_CAP / TAIL_CHUNK, tail_chunk_cb, &c, 0);
}

static __always_inline int iter_tail(struct kiocb *iocb, struct iov_iter *from)
{
    struct proc_key k;
    current_key(&k);
    struct session_tag *tag = bpf_map_lookup_elem(&cortex_lineage, &k);
    if (!tag)
        return 0;
    struct proc_key cmd = tag->cmd_root;
    if (cmd.tgid == 0)
        return 0; /* a session root's own output (agent TUI) is not a command */
    if (is_safe())
        return 0; /* output tails off in SAFE */

    /* only the writer's stdout/stderr: file == fd[1] or fd[2] (bounds-checked on max_fds) */
    struct file *file = iocb->ki_filp;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct fdtable *fdt = cur->files->fdt;
    if (fdt->max_fds <= 2)
        return 0;
    struct file **fds = fdt->fd;
    struct file *f1 = 0, *f2 = 0;
    bpf_probe_read_kernel(&f1, sizeof(f1), &fds[1]);
    bpf_probe_read_kernel(&f2, sizeof(f2), &fds[2]);
    if (f1 != file && f2 != file)
        return 0;

    /* ITER_UBUF (and iov_iter.ubuf) exist from 6.0; the iovec pointer is `__iov` from 6.4 and
     * `iov` before. Both are CO-RE existence-guarded so the program loads on 5.17+. */
    __u8 type = from->iter_type;
    if (bpf_core_enum_value_exists(enum iter_type, ITER_UBUF) &&
        type == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
        tail_append(&cmd, (const char *)from->ubuf + from->iov_offset, from->count);
    } else if (type == bpf_core_enum_value(enum iter_type, ITER_IOVEC)) {
        const struct iovec *iov;
        if (bpf_core_field_exists(from->__iov)) {
            iov = from->__iov;
        } else {
            struct iov_iter___pre64 *old = (void *)from;
            iov = 0;
            if (bpf_core_read(&iov, sizeof(iov), &old->iov) != 0)
                return 0;
        }
        unsigned long nr = from->nr_segs;
        for (int i = 0; i < 4; i++) { /* writev (Node): first 4 iovecs */
            if ((unsigned long)i >= nr)
                break;
            struct iovec v = {};
            if (bpf_probe_read_kernel(&v, sizeof(v), &iov[i]) != 0)
                break;
            tail_append(&cmd, (const char *)v.iov_base, v.iov_len);
        }
    }
    return 0;
}

SEC("fentry/pipe_write")
int BPF_PROG(cortex_pipe_write, struct kiocb *iocb, struct iov_iter *from)
{
    return iter_tail(iocb, from);
}

SEC("fentry/tty_write")
int BPF_PROG(cortex_tty_write, struct kiocb *iocb, struct iov_iter *from)
{
    return iter_tail(iocb, from);
}

/* ============================================================================================
 * Gear 2: transcript doorbell on fentry/vfs_write + fentry/vfs_writev (zero tail work)
 * ========================================================================================= */
static __always_inline void doorbell(struct file *file, loff_t *pos, __u64 count)
{
    struct inode *inode = file->f_inode;
    struct watch_key wk = {};
    wk.s_dev = inode->i_sb->s_dev;
    wk.i_ino = inode->i_ino;
    struct watch_val *w = bpf_map_lookup_elem(&cortex_watch, &wk);
    if (!w)
        return; /* the common case: one miss per regular write */
    if (cfg_get(CFG_INTENT_MODE) != 0)
        return;
    if (is_safe()) {
        bump(STAT_SAFE_SUPPRESSED);
        return;
    }
    if (__sync_lock_test_and_set(&w->pending, 1) != 0)
        return; /* a doorbell is already in flight for this file */
    struct cortex_ev_doorbell *e = lo_reserve(sizeof(*e), 0);
    if (!e) {
        __sync_lock_test_and_set(&w->pending, 0); /* nothing in flight: re-arm */
        return;
    }
    loff_t p = 0;
    if (pos)
        bpf_probe_read_kernel(&p, sizeof(p), pos);
    hdr_init(&e->hdr, EV_TRANSCRIPT_DIRTY, sizeof(*e));
    e->s_dev = wk.s_dev;
    e->i_ino = wk.i_ino;
    e->pos_end = (__u64)p + count;
    e->ts_ns = now_ns();
    lo_submit(e);
    bump(STAT_DOORBELL);
}

SEC("fentry/vfs_write")
int BPF_PROG(cortex_vfs_write, struct file *file, const char *buf, size_t count, loff_t *pos)
{
    if (!K_S_ISREG(file->f_inode->i_mode))
        return 0;
    doorbell(file, pos, count);
    return 0;
}

SEC("fentry/vfs_writev")
int BPF_PROG(cortex_vfs_writev, struct file *file, const struct iovec *vec, unsigned long vlen,
             loff_t *pos, rwf_t flags)
{
    if (!K_S_ISREG(file->f_inode->i_mode))
        return 0;
    doorbell(file, pos, 0);
    return 0;
}

/* ============================================================================================
 * Gear 2: fentry/security_socket_connect (AF_UNIX broker-escape tripwire)
 * ========================================================================================= */
SEC("fentry/security_socket_connect")
int BPF_PROG(cortex_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
    struct proc_key k;
    current_key(&k);
    struct session_tag *tag = bpf_map_lookup_elem(&cortex_lineage, &k);
    if (!tag)
        return 0;
    sa_family_t fam = 0;
    bpf_probe_read_kernel(&fam, sizeof(fam), address);
    if (fam != K_AF_UNIX)
        return 0;
    int plen = addrlen - (int)sizeof(sa_family_t);
    if (plen <= 0)
        return 0;
    barrier_var(plen);
    if (plen > BROKER_PATH_BYTES)
        plen = BROKER_PATH_BYTES;
    struct broker_key bk = {};
    bk.prefixlen = BROKER_PATH_BYTES * 8;
    /* _str stops at the first NUL, so bytes past the path stay zero (LPM key padding) */
    if (bpf_probe_read_kernel_str(bk.data, plen, (const char *)address + sizeof(sa_family_t)) <= 1)
        return 0;
    if (bk.data[0] == 0)
        return 0; /* abstract namespace: no filesystem broker */
    __u8 *v = bpf_map_lookup_elem(&cortex_brokers, &bk);
    if (!v)
        return 0;
    broker_hit(tag, &k, BROKER_KIND_UNIX_SOCK, *v, bk.data);
    return 0;
}
