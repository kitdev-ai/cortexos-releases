/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/*
 * CortexOS V3 vendored minimal CO-RE kernel type header (ABI v3, spec 4.1.1).
 *
 * This file replaces a `bpftool btf dump file /sys/kernel/btf/vmlinux format c` vmlinux.h for
 * cortex_v3.bpf.c so the BPF object is byte-reproducible: the build never reads the build host's
 * kernel BTF. Set CORTEX_EBPF_FULL_VMLINUX=1 to compile against a generated full vmlinux.h instead
 * (developer option, build.rs passes -DCORTEX_FULL_VMLINUX and puts the generated header first on
 * the include path).
 *
 * Rules:
 *   - Every kernel record is declared under `preserve_access_index`, so each field access emits a
 *     CO-RE relocation that aya resolves against the running kernel's BTF at load time. Field
 *     ORDER and OFFSETS here do not matter; field NAMES, TYPES and anonymous nesting must match
 *     the kernel (aya-obj walks anonymous target members when matching a name, so a field that
 *     the kernel keeps inside an anonymous struct/union may be declared flat here).
 *   - Only the fields cortex_v3.bpf.c reads are declared. Add a field here before reading it.
 *   - The raw_tp context and the uapi constants are NOT kernel records and are never relocated.
 *   - Base records declare only fields present on every supported kernel (Linux 5.17+ x86_64,
 *     6.4+ arm64). A field that exists only on some kernels lives in a `<name>___<flavor>` record
 *     (see the end of this file) and is read only behind `bpf_core_field_exists()`, so a missing
 *     field turns into a dead, verifier-pruned branch instead of a load failure.
 *
 * Kernel reference: Linux 6.14 (6.14.0-37-generic), verified against its BTF.
 */
#ifndef CORTEX_VMLINUX_MIN_H
#define CORTEX_VMLINUX_MIN_H

#ifdef CORTEX_FULL_VMLINUX
#include "vmlinux.h"
#else

/* ---------------------------------------------------------------------------------------------
 * Base types (include/uapi/asm-generic/int-ll64.h, include/linux/types.h)
 * ------------------------------------------------------------------------------------------- */
typedef signed char __s8;
typedef unsigned char __u8;
typedef short int __s16;
typedef short unsigned int __u16;
typedef int __s32;
typedef unsigned int __u32;
typedef long long int __s64;
typedef long long unsigned int __u64;

typedef __s8 s8;
typedef __u8 u8;
typedef __s16 s16;
typedef __u16 u16;
typedef __s32 s32;
typedef __u32 u32;
typedef __s64 s64;
typedef __u64 u64;

typedef __u16 __be16;
typedef __u32 __be32;
typedef __u64 __be64;
typedef __u32 __wsum;

typedef _Bool bool;
enum {
    false = 0,
    true = 1,
};

typedef long unsigned int size_t;
typedef long int ssize_t;
typedef long long int loff_t;
typedef unsigned short umode_t;
typedef unsigned int fmode_t;
typedef __u32 dev_t;
typedef int pid_t;
typedef unsigned int uid_t;
typedef unsigned int gid_t;
typedef __s64 time64_t;
typedef int rwf_t;
typedef unsigned short sa_family_t;

/* libbpf's bpf_helper_defs.h names this enum in a prototype. */
enum rc_proto {
    RC_PROTO_UNKNOWN = 0,
};

/* ---------------------------------------------------------------------------------------------
 * uapi constants (include/uapi/linux/bpf.h). Values are ABI-stable.
 * ------------------------------------------------------------------------------------------- */
enum bpf_map_type {
    BPF_MAP_TYPE_UNSPEC = 0,
    BPF_MAP_TYPE_HASH = 1,
    BPF_MAP_TYPE_ARRAY = 2,
    BPF_MAP_TYPE_PERCPU_ARRAY = 6,
    BPF_MAP_TYPE_LRU_HASH = 9,
    BPF_MAP_TYPE_LPM_TRIE = 11,
    BPF_MAP_TYPE_RINGBUF = 27,
};

enum {
    BPF_ANY = 0,
    BPF_NOEXIST = 1,
    BPF_EXIST = 2,
    BPF_F_LOCK = 4,
};

enum {
    BPF_F_NO_PREALLOC = 1,
};

enum {
    BPF_RB_NO_WAKEUP = 1,
    BPF_RB_FORCE_WAKEUP = 2,
};

enum {
    BPF_RB_AVAIL_DATA = 0,
    BPF_RB_RING_SIZE = 1,
    BPF_RB_CONS_POS = 2,
    BPF_RB_PROD_POS = 3,
};

/* uapi struct iovec (include/uapi/linux/uio.h); read with bpf_probe_read_*, never relocated. */
struct iovec {
    void *iov_base;
    size_t iov_len;
};

/* include/linux/uio.h `enum iter_type` (values resolved by CO-RE enum relocations). */
enum iter_type {
    ITER_UBUF = 0,
    ITER_IOVEC = 1,
    ITER_BVEC = 2,
    ITER_KVEC = 3,
    ITER_FOLIOQ = 4,
    ITER_XARRAY = 5,
    ITER_DISCARD = 6,
};

/* ---------------------------------------------------------------------------------------------
 * Kernel records (CO-RE relocated)
 * ------------------------------------------------------------------------------------------- */
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)

typedef struct {
    int counter;
} atomic_t;

typedef struct {
    uid_t val;
} kuid_t;

/* include/linux/time64.h */
struct timespec64 {
    time64_t tv_sec;
    long int tv_nsec;
};

struct qstr {
    union {
        struct {
            u32 hash;
            u32 len;
        };
        u64 hash_len;
    };
    const unsigned char *name;
};

struct super_block {
    dev_t s_dev;
};

struct inode {
    umode_t i_mode;
    kuid_t i_uid;
    struct super_block *i_sb;
    long unsigned int i_ino;
    dev_t i_rdev;
    /* mtime: kernel-version dependent, see the inode___* flavors below. */
};

struct dentry {
    struct dentry *d_parent;
    struct qstr d_name;
    struct inode *d_inode;
    struct super_block *d_sb;
};

struct vfsmount {
    struct dentry *mnt_root;
    struct super_block *mnt_sb;
};

/* fs/mount.h: `struct vfsmount mnt` is embedded; container_of uses bpf_core_field_offset. */
struct mount {
    struct mount *mnt_parent;
    struct dentry *mnt_mountpoint;
    struct vfsmount mnt;
};

struct path {
    struct vfsmount *mnt;
    struct dentry *dentry;
};

struct file {
    fmode_t f_mode;
    struct inode *f_inode;
    unsigned int f_flags;
    struct path f_path;
    loff_t f_pos;
};

struct fdtable {
    unsigned int max_fds;
    struct file **fd;
};

struct files_struct {
    struct fdtable *fdt;
};

struct fs_struct {
    struct path root;
    struct path pwd;
};

struct cred {
    kuid_t uid;
    kuid_t euid;
};

struct tty_struct;

struct signal_struct {
    atomic_t live;
    int group_exit_code;
    unsigned int flags;
    struct tty_struct *tty;
};

/* Kernel nests these inside an anonymous `struct { ... } __randomize_layout`. */
struct mm_struct {
    long unsigned int arg_start;
    long unsigned int arg_end;
};

struct task_struct {
    pid_t pid;
    pid_t tgid;
    struct task_struct *real_parent;
    struct task_struct *group_leader;
    u64 start_boottime;
    const struct cred *real_cred;
    const struct cred *cred;
    char comm[16];
    struct fs_struct *fs;
    struct files_struct *files;
    struct signal_struct *signal;
    struct mm_struct *mm;
    int exit_code;
};

struct linux_binprm {
    struct mm_struct *mm;
    long unsigned int p;
    struct file *file;
    int argc;
    const char *filename;
    const char *interp;
};

struct in6_addr {
    union {
        __u8 u6_addr8[16];
        __be16 u6_addr16[8];
        __be32 u6_addr32[4];
    } in6_u;
};

struct sock_common {
    union {
        struct {
            __be32 skc_daddr;
            __be32 skc_rcv_saddr;
        };
    };
    union {
        struct {
            __be16 skc_dport;
            __u16 skc_num;
        };
    };
    short unsigned int skc_family;
    struct in6_addr skc_v6_daddr;
    struct in6_addr skc_v6_rcv_saddr;
};

struct sock {
    struct sock_common __sk_common;
};

struct socket {
    short int type;
    struct file *file;
    struct sock *sk;
};

struct sockaddr {
    sa_family_t sa_family;
};

struct kiocb {
    struct file *ki_filp;
};

struct kvec;
struct bio_vec;
struct folio_queue;
struct xarray;

struct iov_iter {
    u8 iter_type;
    bool nofault;
    bool data_source;
    size_t iov_offset;
    union {
        struct iovec __ubuf_iovec;
        struct {
            union {
                const struct iovec *__iov;
                const struct kvec *kvec;
                const struct bio_vec *bvec;
                const struct folio_queue *folioq;
                struct xarray *xarray;
                void *ubuf;
            };
            size_t count;
        };
    };
    union {
        long unsigned int nr_segs;
        u8 folioq_slot;
        loff_t xarray_start;
    };
};

/* ---- classic tracepoint contexts (include/trace/events/{oom,signal,sock}.h) ---- */
struct trace_entry {
    short unsigned int type;
    unsigned char flags;
    unsigned char preempt_count;
    int pid;
};

/* Linux < 6.9 has only `pid`; the rich fields are in trace_event_raw_mark_victim___v69. */
struct trace_event_raw_mark_victim {
    struct trace_entry ent;
    int pid;
    char __data[0];
};

struct trace_event_raw_signal_generate {
    struct trace_entry ent;
    int sig;
    int errno;
    int code;
    char comm[16];
    pid_t pid;
    int group;
    int result;
    char __data[0];
};

struct trace_event_raw_inet_sock_set_state {
    struct trace_entry ent;
    const void *skaddr;
    int oldstate;
    int newstate;
    __u16 sport;
    __u16 dport;
    __u16 family;
    __u16 protocol;
    __u8 saddr[4];
    __u8 daddr[4];
    __u8 saddr_v6[16];
    __u8 daddr_v6[16];
    char __data[0];
};

#pragma clang attribute pop

#endif /* CORTEX_FULL_VMLINUX */

/* ---------------------------------------------------------------------------------------------
 * CO-RE flavors (kernel-version dependent fields). Declared OUTSIDE the CORTEX_FULL_VMLINUX switch:
 * a generated vmlinux.h never contains `___` flavors. aya-obj (like libbpf) strips the `___<suffix>`
 * when it looks up the kernel type, so every flavor matches the same kernel record. Each field is
 * read only behind `bpf_core_field_exists()` (or `bpf_core_enum_value_exists()`); on a kernel that
 * lacks it the relocation resolves to 0, the verifier prunes the branch, and the poisoned load in
 * it is never reached.
 * ------------------------------------------------------------------------------------------- */
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)

/* tp/oom/mark_victim, Linux >= 6.9 (include/trace/events/oom.h). */
struct trace_event_raw_mark_victim___v69 {
    int pid;
    u32 __data_loc_comm;
    long unsigned int total_vm;
    long unsigned int anon_rss;
    long unsigned int file_rss;
    long unsigned int shmem_rss;
    uid_t uid;
    long unsigned int pgtables;
    short int oom_score_adj;
};

/* inode mtime, Linux >= 6.11 (include/linux/fs.h). */
struct inode___v611 {
    time64_t i_mtime_sec;
};

/* inode mtime, Linux 6.7 .. 6.10 (6.7 renamed i_mtime to __i_mtime). */
struct inode___v67 {
    struct timespec64 __i_mtime;
};

/* inode mtime, Linux < 6.7. */
struct inode___pre67 {
    struct timespec64 i_mtime;
};

/* iov_iter iovec pointer, Linux < 6.4 (`iov`; renamed `__iov` in 6.4, include/linux/uio.h). */
struct iov_iter___pre64 {
    const struct iovec *iov;
};

#pragma clang attribute pop

/* Fixed raw_tp context. Deliberately NOT a kernel record: vmlinux.h's flexible `args[0]` defeats
 * aya's CO-RE access-index check, and a raw_tp ctx is a plain u64 array (PG1-PG5 finding). */
struct cortex_raw_tp_ctx {
    __u64 args[6];
};

#endif /* CORTEX_VMLINUX_MIN_H */
