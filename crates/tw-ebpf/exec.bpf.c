/* SPDX-License-Identifier: GPL-2.0 OR MIT */
/*
 * Tells which program each process starts, and what led to it (TW-EXE-001, ADR 0027), and which goes to another machine
 * (TW-NET-004, ADR 0039).
 *
 * It runs inside the kernel at each start of a program and at each connection, and changes nothing. The kernel proved before loading it that it
 * ends and reads nothing out of bounds. What it says is read by `src/exec/record.rs` and
 * `src/connect/record.rs` of `tw-sensor`: keep them the same.
 */
#include "kernel.h"

/* Most names of folders in a path, and most bytes of them. */
#define MAX_NAMES 32
#define PATH_BYTES 1024
#define NAME_BYTES 256
#define SCRIPT_BYTES 512
#define ARGS_BYTES 4096

/* What a process ran before, and with which rights. */
struct image {
	/* Where its program is in the memory of the kernel: a number that no other has while it runs. */
	u64 inode;
	u32 uid;
	/* Whether it may become root by itself, as `sudo` may. */
	u32 may_be_root;
	/* Which start it was, in the count of the process. */
	u32 start;
	u32 unused;
};

/* `flags` */
#define GAINED_ROOT 1u
#define PATH_CUT 2u
#define NO_ARGS 4u
#define IS_SCRIPT 8u
#define IN_NO_FOLDER 16u

struct record {
	u64 inode;
	u64 before_inode;
	u32 pid;
	u32 ppid;
	u32 uid;
	u32 before_uid;
	u32 flags;
	/* Bytes used in `path`, and in `args`. */
	u32 path_len;
	u32 args_len;
	/* All the bytes of the arguments, even those that did not fit. */
	u32 args_total;
	/* The other end of the connection that is its input or its output. */
	u8 remote[16];
	u16 remote_family;
	/* In the order of the network. */
	u16 remote_port;
	/* The number of the network that it sees. A container has its own. */
	u32 network;
	/* The numbers of the pipes that are its input and its output; 0 for anything else. */
	u32 pipes[2];
	/* The names of the folders, the last first, each with a zero at its end. One more so that the last always fits. */
	u8 path[PATH_BYTES + NAME_BYTES];
	/* The file that was asked for, when an interpreter runs it. */
	u8 script[SCRIPT_BYTES];
	u8 args[ARGS_BYTES];
};

struct {
	UINT(type, BPF_MAP_TYPE_RINGBUF);
	UINT(max_entries, 4 * 1024 * 1024);
} RECORDS SEC(".maps");

/* By process. The oldest go when it is full. */
struct {
	UINT(type, BPF_MAP_TYPE_LRU_HASH);
	UINT(max_entries, 65536);
	TYPE(key, u32);
	TYPE(value, struct image);
} IMAGES SEC(".maps");

/* How many starts, then how many connections, could not be told for lack of room. */
struct {
	UINT(type, BPF_MAP_TYPE_ARRAY);
	UINT(max_entries, 2);
	TYPE(key, u32);
	TYPE(value, u64);
} LOST SEC(".maps");

#define CAP_SETUID 7

/* What `task` runs, by its rights of now. */
INLINE struct image image_of(struct task_struct *task)
{
	struct image image = {};
	struct cred *cred = READ(task, real_cred);
	struct mm_struct *mm = READ(task, mm);
	struct file *file = mm ? READ(mm, exe_file) : NULL;

	image.start = READ(task, self_exec_id);
	image.inode = file ? (u64)READ(file, f_inode) : 0;
	image.uid = READ(cred, uid).val;
	/*
	 * Root in one of its three users, or the right to choose its user. That right only counts on the machine itself: anyone
	 * has it in a user namespace of their own, where it gives nothing outside.
	 */
	bool on_the_machine = READ(READ(cred, user_ns), level) == 0;
	bool may_choose = (READ(cred, cap_permitted).val >> CAP_SETUID) & 1;
	image.may_be_root = image.uid == 0 || READ(cred, euid).val == 0 || READ(cred, suid).val == 0 ||
			    (may_choose && on_the_machine);
	return image;
}

INLINE int on_fork(u64 *ctx)
{
	struct task_struct *parent = (void *)ctx[0];
	struct task_struct *child = (void *)ctx[1];
	u32 from = READ(parent, tgid);
	u32 to = READ(child, tgid);

	/* A thread is the same process. */
	if (from == to)
		return 0;
	struct image *known = bpf_map_lookup_elem(&IMAGES, &from);
	/* One that ran before us: as it is now. */
	struct image image = known ? *known : image_of(parent);
	bpf_map_update_elem(&IMAGES, &to, &image, 0);
	return 0;
}

/* Writes the names from the file up to the root. Nobody can change them meanwhile and be told otherwise. */
INLINE void write_path(struct record *record, struct file *file)
{
	struct dentry *dentry = READ(file, f_path.dentry);
	struct vfsmount *of = READ(file, f_path.mnt);
	struct mount *mount = AROUND(of, struct mount, mnt);
	struct dentry *top = READ(of, mnt_root);
	u32 len = 0;

	for (int i = 0; i < MAX_NAMES; i++) {
		struct dentry *parent = READ(dentry, d_parent);

		if (dentry == top || dentry == parent) {
			struct mount *above = READ(mount, mnt_parent);

			/* The root, or a file that is in no folder: then its name is all there is. */
			if (above == mount || dentry != top) {
				if (i == 0) {
					record->flags |= IN_NO_FOLDER;
					const u8 *name = READ(dentry, d_name.name);
					long n = bpf_probe_read_kernel_str(record->path, NAME_BYTES, name);
					len = n > 0 ? n : 0;
				}
				record->path_len = len;
				return;
			}
			dentry = READ(mount, mnt_mountpoint);
			mount = above;
			top = READ(mount, mnt.mnt_root);
			continue;
		}
		if (len >= PATH_BYTES)
			break;
		const u8 *name = READ(dentry, d_name.name);
		u64 at = len;
		KEEP(at, PATH_BYTES - 1);
		long n = bpf_probe_read_kernel_str(&record->path[at], NAME_BYTES, name);
		if (n <= 0)
			break;
		len += n;
		dentry = parent;
	}
	record->flags |= PATH_CUT;
	record->path_len = 0;
}

INLINE void write_args(struct record *record, struct mm_struct *mm)
{
	unsigned long start = READ(mm, arg_start);
	unsigned long total = READ(mm, arg_end) - start;
	u64 len = total < ARGS_BYTES ? total : ARGS_BYTES;

	record->args_total = total;
	KEEP(len, 2 * ARGS_BYTES - 1);
	/* The kernel just wrote them: they are in memory, or the program is gone. */
	if (len == 0 || len > ARGS_BYTES || bpf_probe_read_user(record->args, len, (void *)start))
		record->flags |= NO_ARGS;
	else
		record->args_len = len;
}

#define S_IFMT 0170000
#define S_IFSOCK 0140000
#define S_IFIFO 0010000
#define AF_INET 2
#define AF_INET6 10

/* The file number `fd` of `task`, if it is open. */
INLINE struct file *file_of(struct task_struct *task, u32 fd)
{
	struct fdtable *table = READ(READ(task, files), fdt);
	struct file **files = READ(table, fd);
	struct file *file = NULL;

	if (fd >= READ(table, max_fds) || bpf_probe_read_kernel(&file, sizeof(file), &files[fd]))
		return NULL;
	return file;
}

/* The number of the pipe that `file` is; two programs that have the same one speak to each other. */
INLINE u32 pipe_of(struct file *file)
{
	struct inode *inode = file ? READ(file, f_inode) : NULL;

	if (!inode || (READ(inode, i_mode) & S_IFMT) != S_IFIFO)
		return 0;
	return READ(inode, i_ino);
}

/* Says who is at the other end of `file`, if it is a connection of the network. */
INLINE bool write_remote(struct record *record, struct file *file)
{
	if (!file || (READ(READ(file, f_inode), i_mode) & S_IFMT) != S_IFSOCK)
		return 0;
	struct socket *socket = READ(file, private_data);
	struct sock *sock = READ(socket, sk);
	u16 family = READ(sock, __sk_common.skc_family);
	u16 port = READ(sock, __sk_common.skc_dport);

	/* Without a port, it waits for someone, or nobody answered. */
	if (port == 0)
		return 0;
	if (family == AF_INET) {
		*(u32 *)record->remote = READ(sock, __sk_common.skc_daddr);
	} else if (family == AF_INET6) {
		struct in6_addr address = READ(sock, __sk_common.skc_v6_daddr);
		__builtin_memcpy(record->remote, &address, sizeof(address));
	} else {
		return 0;
	}
	record->remote_family = family;
	record->remote_port = port;
	return 1;
}

INLINE int on_exec(u64 *ctx)
{
	struct task_struct *task = (void *)ctx[0];
	struct linux_binprm *program = (void *)ctx[2];
	u32 pid = READ(task, tgid);
	struct task_struct *parent = READ(task, real_parent);
	struct image now = image_of(task);
	struct image *known = bpf_map_lookup_elem(&IMAGES, &pid);
	struct image before = known ? *known : image_of(parent);

	/* Another copy of us told this start. */
	if (known && known->start == now.start)
		return 0;
	bpf_map_update_elem(&IMAGES, &pid, &now, 0);

	struct record *record = bpf_ringbuf_reserve(&RECORDS, sizeof(*record), 0);
	if (!record) {
		u32 first = 0;
		u64 *lost = bpf_map_lookup_elem(&LOST, &first);
		if (lost)
			__sync_fetch_and_add(lost, 1);
		return 0;
	}
	record->inode = now.inode;
	record->before_inode = before.inode;
	record->pid = pid;
	record->ppid = READ(parent, tgid);
	record->uid = now.uid;
	record->before_uid = before.uid;
	/* `sudo` starts with the user's number, and is allowed to change it: what it then starts is explained. */
	record->flags = now.uid == 0 && !before.may_be_root ? GAINED_ROOT : 0;
	record->path_len = 0;
	record->args_len = 0;
	record->args_total = 0;
	record->remote_family = 0;
	record->remote_port = 0;
	record->network = READ(READ(READ(task, nsproxy), net_ns), ns.inum);
	__builtin_memset(record->remote, 0, sizeof(record->remote));

	write_path(record, READ(program, file));
	write_args(record, READ(task, mm));
	struct file *input = file_of(task, 0);
	struct file *output = file_of(task, 1);
	record->pipes[0] = pipe_of(input);
	record->pipes[1] = pipe_of(output);
	if (!write_remote(record, input))
		write_remote(record, output);
	const char *asked = READ(program, filename);
	record->script[0] = 0;
	if (asked != READ(program, interp)) {
		bpf_probe_read_kernel_str(record->script, SCRIPT_BYTES, asked);
		record->flags |= IS_SCRIPT;
	}
	bpf_ringbuf_submit(record, 0);
	return 0;
}

/* A process that goes to another machine. */
struct connection {
	u64 inode;
	u32 pid;
	u32 ppid;
	u32 uid;
	u16 family;
	/* In the order of the network, as the address. */
	u16 port;
	u8 remote[16];
};

struct {
	UINT(type, BPF_MAP_TYPE_RINGBUF);
	UINT(max_entries, 256 * 1024);
} CONNECTIONS SEC(".maps");

struct reached {
	u32 pid;
	u32 family;
	u8 remote[16];
};

/* When a process was last told going to a machine: a browser goes a thousand times to the same. The oldest go when it is full. */
struct {
	UINT(type, BPF_MAP_TYPE_LRU_HASH);
	UINT(max_entries, 8192);
	TYPE(key, struct reached);
	TYPE(value, u64);
} REACHED SEC(".maps");

#define TCP_SYN_SENT 2
#define QUIET_NS (3600ull * 1000 * 1000 * 1000)

/*
 * At each change of state of a TCP connection. The one that asks for it is changed by the process that asks, before anything is
 * sent: what others do to it later is not our business.
 */
INLINE int on_connect(u64 *ctx)
{
	struct sock *sock = (void *)ctx[0];

	if ((int)ctx[2] != TCP_SYN_SENT)
		return 0;
	struct task_struct *task = (void *)bpf_get_current_task();
	/* The kernel itself, for a shared folder. */
	if (!READ(task, mm))
		return 0;

	struct reached to = {};
	to.pid = READ(task, tgid);
	to.family = READ(sock, __sk_common.skc_family);
	if (to.family == AF_INET) {
		*(u32 *)to.remote = READ(sock, __sk_common.skc_daddr);
		/* This machine: 127.0.0.0/8. */
		if (to.remote[0] == 127)
			return 0;
	} else if (to.family == AF_INET6) {
		struct in6_addr address = READ(sock, __sk_common.skc_v6_daddr);
		__builtin_memcpy(to.remote, &address, sizeof(address));
	} else {
		return 0;
	}
	u64 now = bpf_ktime_get_ns();
	u64 *last = bpf_map_lookup_elem(&REACHED, &to);
	if (last && now - *last < QUIET_NS)
		return 0;

	struct connection *told = bpf_ringbuf_reserve(&CONNECTIONS, sizeof(*told), 0);
	if (!told) {
		u32 second = 1;
		u64 *lost = bpf_map_lookup_elem(&LOST, &second);
		if (lost)
			__sync_fetch_and_add(lost, 1);
		return 0;
	}
	struct image image = image_of(task);
	told->inode = image.inode;
	told->uid = image.uid;
	told->pid = to.pid;
	told->ppid = READ(READ(task, real_parent), tgid);
	told->family = to.family;
	told->port = READ(sock, __sk_common.skc_dport);
	__builtin_memcpy(told->remote, to.remote, sizeof(told->remote));
	bpf_ringbuf_submit(told, 0);
	bpf_map_update_elem(&REACHED, &to, &now, 0);
	return 0;
}

/*
 * The kernel skips a program on a processor that is already in the middle of it. Where tracepoints can be interrupted (seen on
 * 7.0, not on 6.8), a process that starts just then would not be told. So there are several copies: where one is busy, the
 * next one runs.
 */
#define COPY(n)                                                                                    \
	SEC("tp_btf/sched_process_fork") int on_fork_##n(u64 *ctx) { return on_fork(ctx); }        \
	SEC("tp_btf/sched_process_exec") int on_exec_##n(u64 *ctx) { return on_exec(ctx); }

COPY(1)
COPY(2)
COPY(3)
COPY(4)

/* Two are enough here: what is missed once is nearly always tried again. */
#define COPY_CONNECT(n)                                                                            \
	SEC("tp_btf/inet_sock_set_state") int on_connect_##n(u64 *ctx) { return on_connect(ctx); }

COPY_CONNECT(1)
COPY_CONNECT(2)

char LICENSE[] SEC("license") = "Dual MIT/GPL";
