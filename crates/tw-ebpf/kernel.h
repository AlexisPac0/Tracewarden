/* SPDX-License-Identifier: GPL-2.0 OR MIT */
/*
 * The few things of the kernel that our programs read, and the helpers they call.
 *
 * Structures only have the fields we use. `preserve_access_index` makes the loader put the real place of each field, as
 * the running kernel says it in its BTF: one object works on every kernel (CO-RE).
 */
#ifndef TRACEWARDEN_KERNEL_H
#define TRACEWARDEN_KERNEL_H

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef u8 bool;

#define NULL ((void *)0)
#define SEC(name) __attribute__((section(name), used))
#define INLINE static __attribute__((always_inline))
/* Description of maps in BTF, as libbpf reads them. */
#define UINT(name, value) int(*name)[value]
#define TYPE(name, value) typeof(value) *name

enum {
	BPF_MAP_TYPE_ARRAY = 2,
	BPF_MAP_TYPE_LRU_HASH = 9,
	BPF_MAP_TYPE_RINGBUF = 27,
};

static void *(*const bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*const bpf_map_update_elem)(void *map, const void *key, const void *value, u64 flags) = (void *)2;
static u64 (*const bpf_ktime_get_ns)(void) = (void *)5;
static u64 (*const bpf_get_current_task)(void) = (void *)35;
static long (*const bpf_probe_read_user)(void *to, u32 size, const void *from) = (void *)112;
static long (*const bpf_probe_read_kernel)(void *to, u32 size, const void *from) = (void *)113;
static long (*const bpf_probe_read_kernel_str)(void *to, u32 size, const void *from) = (void *)115;
static void *(*const bpf_ringbuf_reserve)(void *ring, u64 size, u64 flags) = (void *)131;
static void (*const bpf_ringbuf_submit)(void *data, u64 flags) = (void *)132;

/*
 * Keeps the low bits of `value`. Written in assembly: the compiler knows when it is useless and drops it, and the kernel
 * then does not see that the value is in bounds.
 */
#define KEEP(value, mask) asm volatile("%0 &= %1" : "+r"(value) : "i"(mask))

/*
 * Reads `from->field`, wherever this kernel puts it. Zero if it cannot. Never read a structure whole: ours is not laid out as
 * the kernel's, only the place of a named field is right.
 */
#define READ(from, field)                                                                          \
	({                                                                                         \
		typeof(from) base = (from);                                                        \
		typeof(base->field) got = {};                                                      \
		bpf_probe_read_kernel(&got, sizeof(got),                                           \
				      __builtin_preserve_access_index(&base->field));              \
		got;                                                                               \
	})

/* The structure of `type` that holds the `field` at `pointer`. */
#define AROUND(pointer, type, field)                                                               \
	((type *)((char *)(pointer) - __builtin_preserve_field_info(((type *)0)->field, 0)))

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)

struct qstr {
	const u8 *name;
};

struct inode {
	u16 i_mode;
	unsigned long i_ino;
};

struct dentry {
	struct dentry *d_parent;
	struct qstr d_name;
	struct inode *d_inode;
};

struct vfsmount {
	struct dentry *mnt_root;
};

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
	struct path f_path;
	struct inode *f_inode;
	void *private_data;
};

struct fdtable {
	u32 max_fds;
	struct file **fd;
};

struct files_struct {
	struct fdtable *fdt;
};

struct mm_struct {
	struct file *exe_file;
	unsigned long arg_start;
	unsigned long arg_end;
};

struct user_namespace {
	int level;
};

typedef struct {
	u32 val;
} kuid_t;

/* Two halves on older kernels, in the same place and the same order on the machines we run on. */
typedef struct {
	u64 val;
} kernel_cap_t;

struct cred {
	kuid_t uid;
	kuid_t suid;
	kuid_t euid;
	kernel_cap_t cap_permitted;
	struct user_namespace *user_ns;
};

struct ns_common {
	u32 inum;
};

struct net {
	struct ns_common ns;
};

struct nsproxy {
	struct net *net_ns;
};

struct task_struct {
	int pid;
	int tgid;
	struct task_struct *real_parent;
	struct cred *real_cred;
	struct mm_struct *mm;
	struct files_struct *files;
	struct nsproxy *nsproxy;
	/* One more at each start of a program. A fork keeps it. */
	u32 self_exec_id;
};

struct linux_binprm {
	struct file *file;
	const char *filename;
	const char *interp;
};

struct in6_addr {
	u8 bytes[16];
};

struct sock_common {
	u32 skc_daddr;
	u16 skc_dport;
	u16 skc_family;
	struct in6_addr skc_v6_daddr;
};

struct sock {
	struct sock_common __sk_common;
};

struct socket {
	struct sock *sk;
};

#pragma clang attribute pop

#endif
