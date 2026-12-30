/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/*
 * CortexOS V3 eBPF ABI v3: the single source of truth for every structure shared between
 * cortex_v3.bpf.c and userspace (the userspace protocol_v3 module mirrors this file
 * field for field; every size and offset below is pinned by a _Static_assert).
 *
 * Design reference: V3 technical specification 4.1.2 (maps), 4.1.3 (Gear 1), 4.1.5 (lineage), 4.1.6 (A1),
 * 4.1.7 (Gear 2), 4.1.9 (zoom/budgets/tripwire), 4.8 (event-type registry, record header).
 *
 * Conventions
 *   - Little-endian (bpfel). All structs are naturally aligned with EXPLICIT padding fields; padding
 *     is always written as zero by the kernel side and MUST be zero in keys userspace writes
 *     (keys are hashed byte-wise).
 *   - Timestamps are CLOCK_BOOTTIME nanoseconds (bpf_ktime_get_boot_ns()). Userspace writes
 *     `session_state.deep_until_ns` in the same clock.
 *   - A process instance is `proc_key{tgid, 0, start_ticks}` where start_ticks is
 *     /proc/<tgid>/stat field 22 (group leader start_boottime / ns_per_tick).
 *   - `dev` values are kernel dev_t encodings (MAJOR << 20 | MINOR), NOT the glibc st_dev encoding.
 *   - Every ringbuf record starts with `struct cortex_rec_hdr`; `len` is the full record length in
 *     bytes including the header, `abi` is CORTEX_ABI_VERSION. Unknown `type` values must be
 *     skipped by `len`.
 *   - Variable-length byte fields (path, argv) are fixed-size arrays: only the prefix given by the
 *     matching length field (path_len / argv_len / first NUL) is defined; bytes past it are
 *     unspecified (ringbuf memory is not zeroed) and must be ignored.
 */
#ifndef CORTEX_ABI_H
#define CORTEX_ABI_H

#define CORTEX_ABI_VERSION 3

#ifndef CORTEX_STATIC_ASSERT
#define CORTEX_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif
#define CORTEX_OFFSETOF(t, f) __builtin_offsetof(t, f)

/* =============================================================================================
 * Ringbuf record header and event-type registry (spec 4.8)
 * ========================================================================================== */
struct cortex_rec_hdr {
    __u16 type; /* CORTEX_EV_* */
    __u16 len;  /* total record bytes incl. this header */
    __u32 abi;  /* CORTEX_ABI_VERSION */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_rec_hdr) == 8, "cortex_rec_hdr size");

/* Reserved ranges: 0x0000-0x0FFF core (this file), 0x1000-0x1FFF Tier-B probes (V4; unused in
 * V3, userspace treats them as ephemeral EventKind::Probe), 0x2000-0xFFFF reserved. */
#define CORTEX_EV_CORE_FIRST 0x0000
#define CORTEX_EV_CORE_LAST 0x0FFF
#define CORTEX_EV_TIERB_FIRST 0x1000
#define CORTEX_EV_TIERB_LAST 0x1FFF

/*                        type      ring     struct                       when */
#define EV_FORK_TREE        0x0001 /* rb_lo  cortex_ev_fork_tree      every untagged fork (RAM tree) */
#define EV_FORK_TAGGED      0x0002 /* rb_hi  cortex_ev_fork_tagged    fork inherited a tag (never bucketed) */
#define EV_LINEAGE_OVERFLOW 0x0003 /* rb_hi  cortex_ev_fork_tagged    cortex_lineage insert failed */
#define EV_SESSION_START    0x0010 /* rb_hi  cortex_ev_session        provisional root (A1 rows 1-2) */
#define EV_SUB_AGENT        0x0011 /* rb_hi  cortex_ev_session        sub-agent root (A1 row 3) */
#define EV_SESSION_END      0x0012 /* rb_hi  cortex_ev_session        root thread group exited */
#define EV_EXEC             0x0020 /* rb_hi  cortex_ev_exec           tagged exec (lo bucket) */
#define EV_EXEC_UNTAGGED    0x0021 /* rb_lo  cortex_ev_exec           TTY shell / interpreter exec */
#define EV_EXIT             0x0022 /* rb_hi  cortex_ev_exit           tagged group exit (lo bucket) */
#define EV_TAIL             0x0023 /* rb_lo  cortex_ev_tail           failed cmd_root output tail (fail bucket) */
#define EV_FILE_OPEN        0x0030 /* rb_lo  cortex_ev_file           tagged open, path <= 512 B */
#define EV_FILE_OPEN_LONG   0x0031 /* rb_lo  cortex_ev_file_long      tagged open, 512 < path <= 4096 B */
#define EV_PATH_MUT         0x0032 /* rb_lo  cortex_ev_path           security_path_* mutation */
#define EV_CONNECT          0x0040 /* rb_lo  cortex_ev_connect        tagged tcp_connect */
#define EV_NET_CANDIDATE    0x0041 /* rb_lo  cortex_ev_connect        untagged AI-lane / interp:443 */
#define EV_LISTEN           0x0042 /* rb_lo  cortex_ev_listen         TCP_LISTEN up/down */
#define EV_TRANSCRIPT_DIRTY 0x0050 /* rb_lo  cortex_ev_doorbell       watched transcript appended */
#define EV_BROKER_ESCAPE    0x0060 /* rb_hi  cortex_ev_broker         broker tripwire hit */
#define EV_OOM_VICTIM       0x0070 /* rb_hi  cortex_ev_oom            oom/mark_victim */
#define EV_FATAL_SIGNAL     0x0071 /* rb_hi  cortex_ev_signal         SIGKILL/SEGV/ABRT/BUS generated */

/* =============================================================================================
 * Identity and lineage (spec 4.1.2)
 * ========================================================================================== */
struct proc_key {
    __u32 tgid;
    __u32 _pad; /* MUST be zero (hashed) */
    __u64 start_ticks;
};
CORTEX_STATIC_ASSERT(sizeof(struct proc_key) == 16, "proc_key size");

struct session_tag {                 /* 96 B, 8-aligned */
    struct proc_key root;            /* 0  session root -> "as-<boot8>-<tgid>-<start_ticks>" */
    struct proc_key sub;             /* 16 nearest agent-binary ancestor (== root unless nested) */
    struct proc_key cmd_root;        /* 32 command grouping (G11, tails); zero for a session root */
    __u32 owner_uid;                 /* 48 uid at tag time; never updated on setuid/sudo */
    __u32 flags;                     /* 52 TAG_* */
    __u16 depth;                     /* 56 saturating */
    __u16 sub_depth;                 /* 58 saturating */
    __u32 _pad2;                     /* 60 */
    __u64 parent_exec_seq;           /* 64 session exec_seq when forked */
    __u64 tagged_at_ns;              /* 72 CLOCK_BOOTTIME */
    __u64 self_start_boottime_ns;    /* 80 full start_boottime of the keyed process */
    __u64 root_start_boottime_ns;    /* 88 full start_boottime of the root */
};
CORTEX_STATIC_ASSERT(sizeof(struct session_tag) == 96, "session_tag size");
CORTEX_STATIC_ASSERT(CORTEX_OFFSETOF(struct session_tag, owner_uid) == 48, "session_tag.owner_uid");
CORTEX_STATIC_ASSERT(CORTEX_OFFSETOF(struct session_tag, parent_exec_seq) == 64, "session_tag.pes");
CORTEX_STATIC_ASSERT(CORTEX_OFFSETOF(struct session_tag, root_start_boottime_ns) == 88, "session_tag.rsb");

#define TAG_ROOT           (1u << 0)  /* session root */
#define TAG_SUB_AGENT_ROOT (1u << 1)  /* agent binary exec'd inside a session (A1) */
#define TAG_PROVISIONAL    (1u << 2)  /* kernel signature hit, userspace not yet confirmed (auth: Agent) */
#define TAG_BACKFILLED     (1u << 3)  /* inserted by /proc reconciliation (trust 0.95) */
#define TAG_DAEMON_EXEC    (1u << 4)  /* BoundExecutor root (trust 1.0) */
#define TAG_UID_CHANGED    (1u << 5)  /* cred uid/euid != owner_uid seen at fork/exec (sudo/setuid) */
#define TAG_BROKER_TOUCHED (1u << 6)  /* docker/dbus/systemd/ssh/cron broker contact */
#define TAG_SUSPECTED      (1u << 7)  /* behavioral LLM-client promotion (auth: Agent) */
#define TAG_SANDBOXED      (1u << 8)  /* spawned into a cortex sandbox (auth: Sandboxed) */
#define TAG_WATCH_ONLY     (1u << 9)  /* operator `cortex machine watch --deep` tree (auth: ignored) */
#define TAG_EXITED         (1u << 10) /* thread group exited (zombie until reaped); auth: Unknown */

/* Cleared on the child at fork (the child is never itself a root/sub-root/backfill/zombie). */
#define TAG_FORK_CLEAR (TAG_ROOT | TAG_SUB_AGENT_ROOT | TAG_PROVISIONAL | TAG_BACKFILLED | TAG_EXITED)

/* =============================================================================================
 * Per-session zoom state (spec 4.1.2 + PASSED v3-p0 PG5 lock-free GCRA refinement)
 * ========================================================================================== */
#define MODE_CRUISE  0u
#define MODE_DEEP    (1u << 0) /* DEEP_DEBUG; kernel decays it when now > deep_until_ns */
#define MODE_F_TAILS (1u << 1) /* DEEP with --tails: success tails emitted too (cleared on decay) */

/*
 * raw_tp programs cannot take bpf_spin_lock on 6.14, so each bucket is a single GCRA theoretical
 * arrival time updated with __sync_val_compare_and_swap: interval = 1/rate, tau = (burst-1) *
 * interval; t = max(tat, now); admit iff t - now <= tau, then cmpxchg tat -> t + interval; at most
 * CORTEX_GCRA_TRIES attempts, a lost race is a counted drop (STAT_GCRA_CONTENDED), never a spin.
 * Created zeroed by the kernel (provisional roots) or by userspace (daemon/backfilled/watch roots).
 */
struct session_state {               /* 96 B, keyed by root proc_key */
    __u32 mode_flags;                /* 0  MODE_* (userspace sets DEEP; kernel decays) */
    __u32 deep_extensions;           /* 4  userspace-owned */
    __u64 deep_until_ns;             /* 8  CLOCK_BOOTTIME; now > deep_until => CRUISE */
    __u64 tat_ns;                    /* 16 lo-prio bucket GCRA TAT (exec/exit/file/connect) */
    __u64 fail_tat_ns;               /* 24 failure/tail bucket GCRA TAT */
    __u64 n_exec;                    /* 32 always counted (also in SAFE) */
    __u64 n_exit_fail;               /* 40 non-zero cmd_root exits (zoom trigger a) */
    __u64 n_mut;                     /* 48 */
    __u64 n_read;                    /* 56 */
    __u64 n_connect;                 /* 64 */
    __u64 n_drop_rate;               /* 72 bucket refusals */
    __u64 n_drop_rb;                 /* 80 ringbuf full */
    __u64 exec_seq;                  /* 88 per-session exec counter */
};
CORTEX_STATIC_ASSERT(sizeof(struct session_state) == 96, "session_state size");
CORTEX_STATIC_ASSERT(CORTEX_OFFSETOF(struct session_state, tat_ns) == 16, "session_state.tat_ns");
CORTEX_STATIC_ASSERT(CORTEX_OFFSETOF(struct session_state, exec_seq) == 88, "session_state.exec_seq");

#define CORTEX_GCRA_TRIES 8
/* Default zoom budgets (spec 4.1.9). The .rodata copies in cortex_v3.bpf.c may be overridden by
 * the loader (ZoomPolicy, clamped by the [ebpf] ceilings). */
#define CORTEX_CRUISE_RATE   200ULL
#define CORTEX_CRUISE_BURST  1000ULL
#define CORTEX_DEEP_RATE     2000ULL
#define CORTEX_DEEP_BURST    10000ULL
#define CORTEX_FAIL_RATE     20ULL
#define CORTEX_FAIL_BURST    50ULL
#define CORTEX_UNTAGGED_RATE 200ULL  /* global bucket for untagged rb_lo exec/candidate records */
#define CORTEX_UNTAGGED_BURST 1000ULL

#define CORTEX_MUT_DEDUP_NS     1000000000ULL  /* CRUISE mutation dedup per (root, dev_ino) */
#define CORTEX_CONNECT_DEDUP_NS 60000000000ULL /* CRUISE connect dedup per (key, daddr, dport) */
#define CORTEX_RB_HI_BYTES      (2u << 20)     /* rb_hi ring size (V3.2-2; unpinned) */
#define CORTEX_RB_LO_BYTES      (8u << 20)     /* rb_lo ring size (V3.2-2; unpinned) */
#define CORTEX_RB_LO_WAKE_BYTES (1u << 20)     /* rb_lo: FORCE_WAKEUP once > 1 MiB is pending */

/* =============================================================================================
 * Map keys/values
 * ========================================================================================== */
/* cortex_seen (LRU_HASH 262,144): value = read epoch (reads) or last emit ns (mutations). */
struct seen_key {
    struct proc_key root;
    __u64 dev_ino; /* ((u64)dev << 40) ^ ino, bit 63 set for the mutation-dedup namespace */
};
CORTEX_STATIC_ASSERT(sizeof(struct seen_key) == 24, "seen_key size");
#define SEEN_MUT_BIT (1ULL << 63)

/* cortex_pathpol (LPM_TRIE, BPF_F_NO_PREALLOC, 512): value u8 PATHPOL_*. The kernel looks up
 * prefixlen = 512 with the first 64 path bytes, zero padded. */
#define PATHPOL_KEY_BYTES 64
struct pathpol_key {
    __u32 prefixlen; /* bits */
    __u8 data[PATHPOL_KEY_BYTES];
};
CORTEX_STATIC_ASSERT(sizeof(struct pathpol_key) == 68, "pathpol_key size");
#define PATHPOL_DROP     0 /* never emitted (self-exclusion, system dirs, transcript hard-ban) */
#define PATHPOL_MUT_ONLY 1 /* only mutations emitted (/etc/) */
#define PATHPOL_KEEP     2 /* default for a miss */
#define PATHPOL_TRIPWIRE 3 /* broker tripwire prefix (/var/spool/cron, /var/spool/at, /etc/cron,
                              ~owner/.config/systemd/user): a mutation sets TAG_BROKER_TOUCHED and
                              emits EV_BROKER_ESCAPE; reads behave as MUT_ONLY */
#define PATHPOL_MISS     255 /* in events only: no LPM entry matched (treated as KEEP) */

/* cortex_tails (HASH, BPF_F_NO_PREALLOC, 2,048) keyed by cmd_root; cortex_tail_tmpl source. */
#define TAIL_CAP   8192
#define TAIL_CHUNK 512
#define TAIL_SLACK 512
struct out_tail {                    /* 8,720 B */
    __u64 head;                      /* total bytes ever appended; ring offset = head & (TAIL_CAP-1) */
    __u32 writes;
    __u32 flags;                     /* reserved, 0 */
    __u8 buf[TAIL_CAP + TAIL_SLACK]; /* ring in buf[0..TAIL_CAP); slack keeps verifier bounds simple */
};
CORTEX_STATIC_ASSERT(sizeof(struct out_tail) == 8720, "out_tail size");

/* cortex_watch (HASH 4,096): transcript inodes, inserted by userspace transcript discovery, and
 * at most 256 operator / agent file watches (kind WATCH_KIND_GENERIC, session_root 0). */
#define WATCH_KIND_GENERIC 255 /* never a harness_kind: a profile has at most 255 harnesses */
struct watch_key {
    __u64 s_dev; /* kernel dev_t */
    __u64 i_ino;
};
CORTEX_STATIC_ASSERT(sizeof(struct watch_key) == 16, "watch_key size");
struct watch_val {
    __u8 kind;                       /* 0  harness_kind or WATCH_KIND_GENERIC */
    __u8 _pad[7];                    /* 1 */
    struct proc_key session_root;    /* 8 */
    __u32 pending;                   /* 24 kernel sets 1 (xchg) on doorbell; reader clears to 0 */
    __u32 _pad2;                     /* 28 */
};
CORTEX_STATIC_ASSERT(sizeof(struct watch_val) == 32, "watch_val size");
CORTEX_STATIC_ASSERT(CORTEX_OFFSETOF(struct watch_val, pending) == 24, "watch_val.pending");

/* cortex_netseen (LRU_HASH 65,536): value = last emit ns. */
struct netseen_key {
    struct proc_key key;
    __u8 daddr[16]; /* IPv4 in the first 4 bytes, rest zero */
    __u16 dport;    /* host order */
    __u16 family;   /* AF_INET / AF_INET6 */
    __u32 _pad;
};
CORTEX_STATIC_ASSERT(sizeof(struct netseen_key) == 40, "netseen_key size");

/* cortex_brokers (LPM_TRIE, BPF_F_NO_PREALLOC, 64): AF_UNIX sun_path prefix -> u8 broker kind.
 * The kernel looks up prefixlen = 864 with sun_path zero padded past addrlen. */
#define BROKER_PATH_BYTES 108
struct broker_key {
    __u32 prefixlen; /* bits */
    __u8 data[BROKER_PATH_BYTES];
};
CORTEX_STATIC_ASSERT(sizeof(struct broker_key) == 112, "broker_key size");

/* cortex_sig_comm (HASH 64) / cortex_sig_interp (HASH 32): key char[16] (NUL padded comm) ->
 * u8 harness_kind (index into the profile's harness table, 0 = unknown). */
#define CORTEX_COMM_LEN 16
#define HARNESS_UNKNOWN 0
/* cortex_infer_ports (HASH 32): key u16 dport (host order) -> u8 */

/* cortex_cfg (ARRAY 8, u64) indices */
#define CFG_GLOBAL_SAFE      0 /* 1 = SsdWriteGuard safe mode: rb_lo off, rb_hi security/lineage only */
#define CFG_LINEAGE_DEGRADED 1 /* fail-closed latch; kernel sets 1 on a lineage insert failure */
#define CFG_INTENT_MODE      2 /* 0 = transcript doorbell on (default), 1 = off (inotify fallback) */
#define CFG_MAX_DEEP         3 /* userspace-enforced DEEP session cap (kernel ignores) */
#define CFG_GEN              4 /* userspace config generation (kernel ignores) */
#define CFG_READ_EPOCH       5 /* cortex_seen read-dedup epoch; bump to re-emit reads */
#define CFG_PREV_ENABLED     6 /* 1 during ABI migration steps 2-6: on_fork falls back to cortex_lineage_prev */
#define CFG_UNTAGGED_TAT     7 /* KERNEL-OWNED GCRA TAT of the untagged bucket; userspace never writes */
#define CFG_MAX              8

/* cortex_stats (PERCPU_ARRAY 16, u64) indices */
#define STAT_HI_SUBMIT           0
#define STAT_HI_DROP             1 /* rb_hi reserve failed */
#define STAT_LO_SUBMIT           2
#define STAT_LO_DROP             3 /* rb_lo reserve failed */
#define STAT_RATE_DROP           4 /* GCRA bucket refusals (all buckets) */
#define STAT_READ_ERR            5 /* bpf_d_path / probe_read / walk failures */
#define STAT_LINEAGE_INSERT_FAIL 6
#define STAT_LINEAGE_EEXIST      7 /* child key already present (migration copy pass raced) */
#define STAT_PREV_HIT            8 /* inherited from cortex_lineage_prev */
#define STAT_SAFE_SUPPRESSED     9
#define STAT_NO_SESSION          10 /* tagged event but no cortex_sessions[root] */
#define STAT_GCRA_CONTENDED      11
#define STAT_TAIL_CREATE_FAIL    12
#define STAT_DEDUP_HIT           13
#define STAT_DOORBELL            14
#define STAT_TAIL_EMITTED        15
#define STAT_MAX                 16
/* V3.2: per-load kernel counter in .bss (global cortex_session_insert_fail), NOT a cortex_stats
 * index: the pinned stats map keeps STAT_MAX entries (ABI 3 rebind). Userspace mirrors it as
 * the extended stat slot 16. */
#define STAT_SESSION_INSERT_FAIL 16

/* EV_LINEAGE_OVERFLOW cortex_ev_fork_tagged._pad: which map refused the insert. */
#define CORTEX_OVERFLOW_LINEAGE  0 /* cortex_lineage (fail-closed latch set) */
#define CORTEX_OVERFLOW_SESSIONS 1 /* cortex_sessions (root tagged, no session state) */

/* cortex_scratch (PERCPU_ARRAY 4 x 4 KiB): one slot per program class, never shared. */
#define SCRATCH_BYTES      4096
#define SCRATCH_FORK_EXEC  0 /* argv (exec) */
#define SCRATCH_FILE_OPEN  1 /* bpf_d_path (fexit/security_file_open) */
#define SCRATCH_PATH_WALK  2 /* security_path_* dentry walk / truncate d_path */
#define SCRATCH_WRITE      3 /* write-path class (reserved; tails write straight into cortex_tails) */
#define SCRATCH_SLOTS      4

/* =============================================================================================
 * Events
 * ========================================================================================== */
#define ARGV_CRUISE 256
#define ARGV_DEEP   1024
#define PATH_SHORT  512
#define PATH_LONG   4096

/* EV_FORK_TREE (rb_lo, 32 B payload): RAM-only promotion tree. */
struct cortex_ev_fork_tree {
    struct cortex_rec_hdr hdr;       /* 0 */
    struct proc_key child;           /* 8 */
    struct proc_key parent;          /* 24 creator (args[0]) */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_fork_tree) == 40, "ev_fork_tree size");

/* EV_FORK_TAGGED / EV_LINEAGE_OVERFLOW (rb_hi). */
struct cortex_ev_fork_tagged {
    struct cortex_rec_hdr hdr;       /* 0 */
    struct proc_key child;           /* 8 */
    struct proc_key parent;          /* 24 */
    struct proc_key root;            /* 40 */
    struct proc_key cmd_root;        /* 56 */
    __u32 flags;                     /* 72 child TAG_* */
    __u16 depth;                     /* 76 */
    __u16 from_prev;                 /* 78 1 = parent tag found in cortex_lineage_prev */
    __s32 err;                       /* 80 overflow: bpf_map_update_elem error, else 0 */
    __u32 _pad;                      /* 84 overflow: CORTEX_OVERFLOW_* (0 otherwise) */
    __u64 ts_ns;                     /* 88 */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_fork_tagged) == 96, "ev_fork_tagged size");

/* EV_SESSION_START / EV_SUB_AGENT / EV_SESSION_END (rb_hi). */
#define SESS_REASON_SIG_COMM   1 /* comm in cortex_sig_comm */
#define SESS_REASON_VERSIONED  2 /* G2 .../claude/versions/<ver> binary */
#define SESS_REASON_INTERP     3 /* interpreter + script basename in cortex_sig_comm */
#define SESS_REASON_WATCH_CONV 4 /* TAG_WATCH_ONLY tree converted to an agent root */
#define SESS_REASON_EXIT       5 /* EV_SESSION_END */
struct cortex_ev_session {
    struct cortex_rec_hdr hdr;       /* 0 */
    struct proc_key key;             /* 8  the root / sub-root itself */
    struct proc_key root;            /* 24 session root (== key for a root) */
    struct proc_key parent;          /* 40 real_parent */
    __u32 uid;                       /* 56 real uid */
    __u32 flags;                     /* 60 TAG_* after the transition */
    __u8 harness_kind;               /* 64 */
    __u8 reason;                     /* 65 SESS_REASON_* */
    __u16 sub_depth;                 /* 66 */
    __u32 exit_status;               /* 68 EV_SESSION_END: raw wait status */
    __u64 ts_ns;                     /* 72 */
    __u64 start_boottime_ns;         /* 80 */
    char comm[CORTEX_COMM_LEN];      /* 88 */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_session) == 104, "ev_session size");

/* EV_EXEC (rb_hi, tagged, lo bucket) / EV_EXEC_UNTAGGED (rb_lo, untagged bucket). */
#define EXEC_F_TTY       (1u << 0) /* signal->tty != NULL */
#define EXEC_F_SHELL     (1u << 1) /* comm is bash/zsh/fish/sh/dash */
#define EXEC_F_PARENT_SH (1u << 2) /* real_parent comm is a shell */
#define EXEC_F_INTERP    (1u << 3) /* comm in cortex_sig_interp */
#define EXEC_F_ARGV_TRUNC (1u << 4)
#define EXEC_F_CMD_ROOT  (1u << 5) /* this process is its own cmd_root */
struct cortex_ev_exec {
    struct cortex_rec_hdr hdr;       /* 0 */
    struct proc_key key;             /* 8 */
    struct proc_key root;            /* 24 zero when untagged */
    struct proc_key parent;          /* 40 real_parent */
    __u32 uid;                       /* 56 */
    __u32 euid;                      /* 60 */
    __u32 tag_flags;                 /* 64 */
    __u32 exec_flags;                /* 68 EXEC_F_* */
    __u8 harness_kind;               /* 72 */
    __u8 mode;                       /* 73 MODE_* at emission */
    __u16 argc;                      /* 74 saturating */
    __u32 argv_len;                  /* 76 bytes valid in argv (NUL separated) */
    __u64 exec_seq;                  /* 80 */
    __u64 ts_ns;                     /* 88 */
    char comm[CORTEX_COMM_LEN];      /* 96 */
    char argv[ARGV_DEEP];            /* 112 CRUISE fills <= 256 B */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_exec) == 1136, "ev_exec size");

/* EV_EXIT (rb_hi, tagged, lo bucket). status is the raw wait status: code = (status >> 8) & 0xff,
 * signal = status & 0x7f, core = status & 0x80 (G3/G5). */
struct cortex_ev_exit {
    struct cortex_rec_hdr hdr;       /* 0 */
    struct proc_key key;             /* 8 */
    struct proc_key root;            /* 24 */
    struct proc_key cmd_root;        /* 40 */
    __u32 tag_flags;                 /* 56 */
    __u32 status;                    /* 60 */
    __u8 code;                       /* 64 */
    __u8 sig;                        /* 65 */
    __u8 core;                       /* 66 */
    __u8 is_cmd_root;                /* 67 */
    __u32 _pad;                      /* 68 */
    __u64 ts_ns;                     /* 72 */
    char comm[CORTEX_COMM_LEN];      /* 80 */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_exit) == 96, "ev_exit size");

/* EV_TAIL (rb_lo, failure bucket): last <= 8 KiB of stdout/stderr of a cmd_root tree. Valid
 * bytes: n = min(tail.head, TAIL_CAP); they end at ring offset tail.head & (TAIL_CAP-1). */
#define TAIL_F_FAILED  (1u << 0)
#define TAIL_F_SUCCESS (1u << 1) /* DEEP --tails success tail */
struct cortex_ev_tail {
    struct cortex_rec_hdr hdr;       /* 0 */
    struct proc_key cmd_root;        /* 8 */
    struct proc_key root;            /* 24 */
    __u32 status;                    /* 40 raw wait status */
    __u32 flags;                     /* 44 TAIL_F_* */
    __u64 ts_ns;                     /* 48 */
    struct out_tail tail;            /* 56 */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_tail) == 8776, "ev_tail size");

/* EV_FILE_OPEN (rb_lo). */
#define FILE_F_MUT       (1u << 0) /* FMODE_WRITE | FMODE_CREATED | O_TRUNC */
#define FILE_F_CREATED   (1u << 1)
#define FILE_F_TRUNC     (1u << 2)
#define FILE_F_DIR       (1u << 3) /* O_DIRECTORY */
#define FILE_F_EXEC      (1u << 4) /* FMODE_EXEC */
#define FILE_F_APPEND    (1u << 5)
#define FILE_F_WRITE     (1u << 6) /* FMODE_WRITE */
#define FILE_F_TRUNCATED (1u << 7) /* path did not fit 4096 B: resolve (dev, ino) by handle */
struct cortex_ev_file {
    struct cortex_rec_hdr hdr;       /* 0 */
    struct proc_key key;             /* 8 */
    struct proc_key root;            /* 24 */
    __u64 dev;                       /* 40 */
    __u64 ino;                       /* 48 */
    __s64 mtime_sec;                 /* 56 */
    __u32 i_mode;                    /* 64 */
    __u32 f_mode;                    /* 68 */
    __u32 f_flags;                   /* 72 */
    __u32 flags;                     /* 76 FILE_F_* */
    __s32 path_len;                  /* 80 bpf_d_path return (bytes incl. NUL) or -errno */
    __u8 pathpol;                    /* 84 PATHPOL_* */
    __u8 mode;                       /* 85 MODE_* */
    __u16 _pad;                      /* 86 */
    __u64 ts_ns;                     /* 88 */
    char path[PATH_SHORT];           /* 96 NUL terminated; may end in " (deleted)" */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_file) == 608, "ev_file size");

struct cortex_ev_file_long {         /* EV_FILE_OPEN_LONG: identical prefix, 4 KiB path */
    struct cortex_rec_hdr hdr;
    struct proc_key key;
    struct proc_key root;
    __u64 dev;
    __u64 ino;
    __s64 mtime_sec;
    __u32 i_mode;
    __u32 f_mode;
    __u32 f_flags;
    __u32 flags;
    __s32 path_len;
    __u8 pathpol;
    __u8 mode;
    __u16 _pad;
    __u64 ts_ns;
    char path[PATH_LONG];
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_file_long) == 4192, "ev_file_long size");
CORTEX_STATIC_ASSERT(CORTEX_OFFSETOF(struct cortex_ev_file_long, path) ==
                         CORTEX_OFFSETOF(struct cortex_ev_file, path), "ev_file prefix");

/* EV_PATH_MUT (rb_lo): security_path_* via the bounded CO-RE dentry+mount walk (truncate: d_path). */
#define PATH_OP_UNLINK     1
#define PATH_OP_RMDIR      2
#define PATH_OP_MKDIR      3
#define PATH_OP_SYMLINK    4
#define PATH_OP_LINK       5 /* path = the new link name */
#define PATH_OP_RENAME_OLD 6 /* followed by PATH_OP_RENAME_NEW with the same ts_ns */
#define PATH_OP_RENAME_NEW 7
#define PATH_OP_TRUNCATE   8
#define WALK_F_TRUNCATED       (1u << 0) /* 32 components or 2 KiB exhausted: path is a suffix */
#define WALK_F_HIT_ROOT        (1u << 1) /* stopped at the task's fs root (chroot-relative) */
#define WALK_F_HIT_GLOBAL_ROOT (1u << 2)
#define WALK_F_DPATH           (1u << 3) /* path came from bpf_d_path (truncate) */
#define WALK_F_READ_ERR        (1u << 4)
struct cortex_ev_path {
    struct cortex_rec_hdr hdr;       /* 0 */
    struct proc_key key;             /* 8 */
    struct proc_key root;            /* 24 */
    __u64 dev;                       /* 40 */
    __u64 ino;                       /* 48 0 for a negative dentry (mkdir/symlink target) */
    __u16 op;                        /* 56 PATH_OP_* */
    __u16 walk_flags;                /* 58 WALK_F_* */
    __u16 ncomp;                     /* 60 */
    __u8 pathpol;                    /* 62 */
    __u8 mode;                       /* 63 */
    __s32 path_len;                  /* 64 bytes incl. NUL */
    __u32 aux;                       /* 68 mkdir mode / rename flags */
    __u64 ts_ns;                     /* 72 */
    char path[PATH_SHORT];           /* 80 */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_path) == 592, "ev_path size");

/* EV_CONNECT (tagged) / EV_NET_CANDIDATE (untagged) (rb_lo). */
#define NET_F_INFER_PORT (1u << 0) /* dport in cortex_infer_ports */
#define NET_F_INTERP_443 (1u << 1) /* dport 443 and comm in cortex_sig_interp */
#define NET_F_SSH_LOCAL  (1u << 2) /* 127.0.0.1:22 / ::1:22 (broker tripwire also fired) */
struct cortex_ev_connect {
    struct cortex_rec_hdr hdr;       /* 0 */
    struct proc_key key;             /* 8 */
    struct proc_key root;            /* 24 zero when untagged */
    __u8 daddr[16];                  /* 40 */
    __u8 saddr[16];                  /* 56 */
    __u16 dport;                     /* 72 host order */
    __u16 sport;                     /* 74 host order */
    __u16 family;                    /* 76 */
    __u16 flags;                     /* 78 NET_F_* */
    __u64 ts_ns;                     /* 80 */
    char comm[CORTEX_COMM_LEN];      /* 88 */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_connect) == 104, "ev_connect size");

/* EV_LISTEN (rb_lo): up = * -> TCP_LISTEN, down = TCP_LISTEN -> TCP_CLOSE (accepted-child clones
 * that move LISTEN -> SYN_RECV are filtered in-kernel). */
struct cortex_ev_listen {
    struct cortex_rec_hdr hdr;       /* 0 */
    struct proc_key key;             /* 8 current task (owner on listen(2); may be a kthread on down) */
    __u8 addr[16];                   /* 24 */
    __u16 port;                      /* 40 host order */
    __u16 family;                    /* 42 */
    __u8 up;                         /* 44 */
    __u8 _pad[3];                    /* 45 */
    __u64 ts_ns;                     /* 48 */
    char comm[CORTEX_COMM_LEN];      /* 56 */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_listen) == 72, "ev_listen size");

/* EV_TRANSCRIPT_DIRTY (rb_lo, 40 B): <= 1 in flight per watched file (watch_val.pending). */
struct cortex_ev_doorbell {
    struct cortex_rec_hdr hdr;       /* 0 */
    __u64 s_dev;                     /* 8 */
    __u64 i_ino;                     /* 16 */
    __u64 pos_end;                   /* 24 *pos + count (vfs_writev: *pos) */
    __u64 ts_ns;                     /* 32 */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_doorbell) == 40, "ev_doorbell size");

/* EV_BROKER_ESCAPE (rb_hi): security.lineage.broker_escape_suspected. */
#define BROKER_KIND_UNIX_SOCK 1 /* AF_UNIX connect to a cortex_brokers prefix; path = sun_path */
#define BROKER_KIND_SSH_LOCAL 2 /* tcp_connect to 127.0.0.1:22 / ::1:22 */
#define BROKER_KIND_PATH_MUT  3 /* mutation under a PATHPOL_TRIPWIRE prefix; path = first 108 B */
struct cortex_ev_broker {
    struct cortex_rec_hdr hdr;       /* 0 */
    struct proc_key key;             /* 8 */
    struct proc_key root;            /* 24 */
    __u16 kind;                      /* 40 BROKER_KIND_* */
    __u8 broker_class;               /* 42 cortex_brokers value (UNIX_SOCK) */
    __u8 _pad;                       /* 43 */
    __u32 tag_flags;                 /* 44 */
    __u64 ts_ns;                     /* 48 */
    char path[112];                  /* 56 NUL padded */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_broker) == 168, "ev_broker size");

/* EV_OOM_VICTIM (rb_hi). The victim is identified by pid only (classic tracepoint); userspace
 * pairs it with its ProcTable entry. killer = the task that ran the OOM killer. */
struct cortex_ev_oom {
    struct cortex_rec_hdr hdr;       /* 0 */
    __u32 pid;                       /* 8 */
    __u32 uid;                       /* 12 */
    __u64 total_vm_pages;            /* 16 */
    __u64 rss_pages;                 /* 24 anon + file + shmem */
    __s32 oom_score_adj;             /* 32 */
    __u32 _pad;                      /* 36 */
    __u64 ts_ns;                     /* 40 */
    char comm[CORTEX_COMM_LEN];      /* 48 */
    struct proc_key killer;          /* 64 */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_oom) == 80, "ev_oom size");

/* EV_FATAL_SIGNAL (rb_hi): sig in {SIGKILL 9, SIGSEGV 11, SIGABRT 6, SIGBUS 7}. */
struct cortex_ev_signal {
    struct cortex_rec_hdr hdr;       /* 0 */
    __u32 target_pid;                /* 8 */
    __s32 sig;                       /* 12 */
    __s32 code;                      /* 16 si_code */
    __s32 result;                    /* 20 TRACE_SIGNAL_* */
    __s32 group;                     /* 24 */
    __u32 _pad;                      /* 28 */
    struct proc_key sender;          /* 32 current task */
    __u64 ts_ns;                     /* 48 */
    char target_comm[CORTEX_COMM_LEN]; /* 56 */
};
CORTEX_STATIC_ASSERT(sizeof(struct cortex_ev_signal) == 72, "ev_signal size");

#endif /* CORTEX_ABI_H */
