// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Process exec and exit events with the parent pid chain, outgoing TCP connections to the ports the agent watches, and
// writes, renames and links of the credential files and folders the agent watches, sent to user space through one ring
// buffer.
#include "sensor.h"
#include "path.h"

#define MAX_PARENTS 8
#define COMM_LEN 16
#define EVENTS_BYTES (1024 * 1024)
#define MAX_CONNECT_PORTS 64
#define TCP_SYN_SENT 2
#define TCP_CLOSE 7
#define CONNECT_ALLOW_LOOPBACK 1
#define FMODE_WRITE 0x2
#define NAME_PROBE 32
#define FLAG_RENAMED 4
#define FLAG_LINKED 8
#define FLAG_INODE 16
#define WRITE_LIMIT_ENTRIES 4096
#define CREDENTIAL_SLOT_BITS 10
#define CREDENTIAL_SLOTS (1 << CREDENTIAL_SLOT_BITS)
#define CREDENTIAL_PROBES 8
#define CREDENTIAL_HASH 0x9E3779B97F4A7C15ULL
// The agent's merge window (rules.MergeWindow): it would fold the repeats into one hit anyway.
#define WRITE_LIMIT_NS (600ULL * 1000000000ULL)

enum event_kind {
	EVENT_EXEC = 1,
	EVENT_EXIT = 2,
	EVENT_CONNECT = 3,
	EVENT_FILE_WRITE = 4,
};

// path holds the executable's path components from the file up to its mount namespace's root, each ending in a NUL;
// path_len is how many bytes of it are used. A file write event holds the written file's path there instead. The stdio
// fields describe an inet socket on fd 0, or else fd 1, with both ports in host order and the remote address in network
// order (its first four bytes for IPv4); a family of 0 means neither is one.
struct event {
	__u32 kind;
	__u32 pid;
	__u32 uid;
	__s32 exit_code;
	__u32 parents[MAX_PARENTS];
	__u64 inode;
	__u32 flags;
	__u32 mnt_ns;
	__u32 dev;
	__u32 path_len;
	__u16 stdio_family;
	__u16 stdio_protocol;
	__u16 stdio_remote_port;
	__u16 stdio_local_port;
	__u8 stdio_remote[IPV6_BYTES];
	char comm[COMM_LEN];
	char path[PATH_BUF];
};

// pid is the process (tgid) and tid the thread that connected; port is in host order and addr in network order, its
// first four bytes for IPv4.
struct connection {
	__u32 kind;
	__u32 pid;
	__u32 tid;
	__u32 uid;
	__u32 parents[MAX_PARENTS];
	__u16 family;
	__u16 port;
	__u8 addr[IPV6_BYTES];
	char comm[COMM_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, EVENTS_BYTES);
} events SEC(".maps");

// Events lost because the ring buffer was full. The agent maps this slot into its memory before it drops its
// capabilities and reads it from there, because kernels before 5.19 refuse it the lookup afterwards.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, __u64);
} drops SEC(".maps");

// The remote ports whose connections are reported; the agent fills it before attaching the programs.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_CONNECT_PORTS);
	__type(key, __u16);
	__type(value, __u8);
} connect_ports SEC(".maps");

// Flags for the connect program in its one slot. Only tests set CONNECT_ALLOW_LOOPBACK, so a kernel test can connect
// to a local listener; the agent leaves the slot at 0.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} connect_flags SEC(".maps");

// A process's write to one name in one folder; name_hash is the dentry's hash_len, which the kernel salts with the
// folder.
struct write_key {
	__u64 name_hash;
	__u64 folder_inode;
	__u32 pid;
	__u32 pad;
};

// When each process last reported a write to each credential name, so a loop of writes reserves one record per
// window instead of filling the ring buffer the exec and connect events share.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, WRITE_LIMIT_ENTRIES);
	__type(key, struct write_key);
	__type(value, __u64);
} file_write_limit SEC(".maps");

// A credential file's inode and its file system's device as the kernel encodes it; an inode of 0 marks a free slot.
struct credential_inode {
	__u64 ino;
	__u32 dev;
	__u32 pad;
};

// The credential files the agent found, each at the slot its hash names or one of the next CREDENTIAL_PROBES. The
// agent writes the whole table through its memory mapping, which needs no capability once it gives them up.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, CREDENTIAL_SLOTS);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, struct credential_inode);
} credential_inodes SEC(".maps");

// Keeps struct event and struct connection in the object's BTF, so bpf2go generates their Go types.
const struct event *unused_event __attribute__((unused));
const struct connection *unused_connection __attribute__((unused));

static __attribute__((always_inline)) void *reserve(__u64 size)
{
	void *record = bpf_ringbuf_reserve(&events, size, 0);
	if (!record) {
		__u32 key = 0;
		__u64 *dropped = bpf_map_lookup_elem(&drops, &key);
		if (dropped)
			__sync_fetch_and_add(dropped, 1);
	}
	return record;
}

// Fills parents with the tgids above task, stopping after pid 1. LOAD reads one field: a direct load where task is a
// trusted BTF pointer (the exec and exit tracepoints), a probe read where it is not (the current task in the connect
// program).
#define PARENT_CHAIN(task, parents, LOAD)                                       \
	({                                                                      \
		struct task_struct *parent = (task);                            \
		_Pragma("unroll") for (int i = 0; i < MAX_PARENTS; i++)         \
		{                                                               \
			__u32 pid = 0;                                          \
			if (parent) {                                           \
				LOAD(parent, parent->real_parent);              \
				if (parent)                                     \
					LOAD(pid, parent->tgid);                \
				if (pid <= 1)                                   \
					parent = 0;                             \
			}                                                       \
			(parents)[i] = pid;                                     \
		}                                                               \
	})
#define LOAD_DIRECT(dst, src) ((dst) = (src))

// A loopback, private (RFC 1918), link-local or unspecified IPv4 address, in network order; a pool is never there.
static __attribute__((always_inline)) int local_ipv4(const __u8 *a, int allow_loopback)
{
	if (a[0] == 127)
		return !allow_loopback;
	return a[0] == 10 || (a[0] == 172 && (a[1] & 0xf0) == 16) || (a[0] == 192 && a[1] == 168) ||
	       (a[0] == 169 && a[1] == 254) || (a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0);
}

// The IPv6 counterpart: ::1, ::, fc00::/7, fe80::/10, and an IPv4-mapped address that local_ipv4 refuses.
static __attribute__((always_inline)) int local_ipv6(const __u8 *a, int allow_loopback)
{
	if ((a[0] & 0xfe) == 0xfc || (a[0] == 0xfe && (a[1] & 0xc0) == 0x80))
		return 1;
	__u8 zero = 0;
#pragma unroll
	for (int i = 0; i < 10; i++)
		zero |= a[i];
	if (zero)
		return 0;
	if (a[10] == 0xff && a[11] == 0xff)
		return local_ipv4(a + 12, allow_loopback);
	if (a[10] || a[11] || a[12] || a[13] || a[14])
		return 0;
	if (a[15] == 1)
		return !allow_loopback;
	return a[15] == 0;
}

// begin fills the fields every event record starts with and zeroes the others.
static __attribute__((always_inline)) void begin(struct event *e, __u32 kind, __u32 pid)
{
	e->kind = kind;
	e->pid = pid;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->exit_code = 0;
	e->inode = 0;
	e->flags = 0;
	e->mnt_ns = 0;
	e->dev = 0;
	e->path_len = 0;
	e->stdio_family = 0;
	e->stdio_protocol = 0;
	e->stdio_remote_port = 0;
	e->stdio_local_port = 0;
	__builtin_memset(e->stdio_remote, 0, sizeof(e->stdio_remote));
	bpf_get_current_comm(e->comm, sizeof(e->comm));
}

static __attribute__((always_inline)) struct event *start(struct task_struct *task, __u32 kind)
{
	struct event *e = reserve(sizeof(*e));
	if (!e)
		return 0;
	begin(e, kind, task->tgid);
	PARENT_CHAIN(task, e->parents, LOAD_DIRECT);
	return e;
}

// start_current begins a record for the current task, which the file write programs reach only through a probe read,
// with its mount namespace.
static __attribute__((always_inline)) struct event *start_current(__u32 kind)
{
	struct event *e = reserve(sizeof(*e));
	if (!e)
		return 0;
	begin(e, kind, bpf_get_current_pid_tgid() >> 32);
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct nsproxy *namespaces = 0;
	struct mnt_namespace *mnt_ns = 0;
	READ_KERNEL(namespaces, task->nsproxy);
	if (namespaces)
		READ_KERNEL(mnt_ns, namespaces->mnt_ns);
	if (mnt_ns)
		READ_KERNEL(e->mnt_ns, mnt_ns->ns.inum);
	PARENT_CHAIN(task, e->parents, READ_KERNEL);
	return e;
}

// The reader drains the ring on a timer, so a record wakes it only once half the ring is taken. Flags 0 would not
// do there: the kernel then wakes only a reader that has caught up.
static __attribute__((always_inline)) void submit(void *e)
{
	__u64 flags = BPF_RB_NO_WAKEUP;
	if (bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA) > EVENTS_BYTES / 2)
		flags = BPF_RB_FORCE_WAKEUP;
	bpf_ringbuf_submit(e, flags);
}

// Writes nothing unless the fd holds a socket inet_socket accepts.
static __attribute__((always_inline)) int stdio_socket(struct event *e, struct file **fds, unsigned int max_fds, int fd)
{
	if (fd >= max_fds)
		return 0;
	struct file *file = 0;
	bpf_probe_read_kernel(&file, sizeof(file), &fds[fd]);
	if (!file)
		return 0;
	__u16 family = 0;
	__u16 protocol = 0;
	__u16 dport = 0;
	struct sock *sk = inet_socket(file, &family, &protocol);
	if (!sk)
		return 0;
	READ_KERNEL(dport, sk->__sk_common.skc_dport);
	READ_KERNEL(e->stdio_local_port, sk->__sk_common.skc_num);
	if (family == AF_INET)
		bpf_probe_read_kernel(e->stdio_remote, IPV4_BYTES, __builtin_preserve_access_index(&sk->__sk_common.skc_daddr));
	else if (__builtin_preserve_field_info(sk->__sk_common.skc_v6_daddr, BPF_FIELD_EXISTS))
		bpf_probe_read_kernel(e->stdio_remote, IPV6_BYTES, __builtin_preserve_access_index(&sk->__sk_common.skc_v6_daddr));
	e->stdio_family = family;
	e->stdio_protocol = protocol;
	e->stdio_remote_port = __builtin_bswap16(dport);
	return 1;
}

static __attribute__((always_inline)) void stdio(struct event *e, struct task_struct *task)
{
	struct files_struct *files = 0;
	struct fdtable *fdt = 0;
	struct file **fds = 0;
	unsigned int max_fds = 0;
	READ_KERNEL(files, task->files);
	if (!files)
		return;
	READ_KERNEL(fdt, files->fdt);
	if (!fdt)
		return;
	READ_KERNEL(max_fds, fdt->max_fds);
	READ_KERNEL(fds, fdt->fd);
	if (fds && !stdio_socket(e, fds, max_fds, 0))
		stdio_socket(e, fds, max_fds, 1);
}

SEC("tp_btf/sched_process_exec")
int handle_exec(__u64 *ctx)
{
	struct task_struct *task = (struct task_struct *)ctx[0];
	struct linux_binprm *bprm = (struct linux_binprm *)ctx[2];
	struct event *e = start(task, EVENT_EXEC);
	if (!e)
		return 0;
	struct file *file;
	struct inode *inode;
	struct super_block *sb;
	struct nsproxy *namespaces;
	struct mnt_namespace *mnt_ns;
	READ_KERNEL(file, bprm->file);
	READ_KERNEL(inode, file->f_inode);
	READ_KERNEL(e->inode, inode->i_ino);
	READ_KERNEL(sb, inode->i_sb);
	READ_KERNEL(e->dev, sb->s_dev);
	READ_KERNEL(namespaces, task->nsproxy);
	READ_KERNEL(mnt_ns, namespaces->mnt_ns);
	READ_KERNEL(e->mnt_ns, mnt_ns->ns.inum);
	walk(e->path, &e->path_len, &e->flags, file);
	stdio(e, task);
	submit(e);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int handle_exit(__u64 *ctx)
{
	struct task_struct *task = (struct task_struct *)ctx[0];
	if (task->pid != task->tgid)
		return 0;
	struct event *e = start(task, EVENT_EXIT);
	if (!e)
		return 0;
	e->exit_code = task->exit_code;
	submit(e);
	return 0;
}

// tcp_set_state calls this inside connect(), so the current task is the one connecting. Every other state change
// returns before any read, and only a watched port to a destination that is not local reserves a record, so looping
// connects to a closed local port cannot fill the ring.
SEC("tp_btf/inet_sock_set_state")
int handle_connect(__u64 *ctx)
{
	struct sock *sk = (struct sock *)ctx[0];
	if ((int)ctx[1] != TCP_CLOSE || (int)ctx[2] != TCP_SYN_SENT)
		return 0;
	__u16 dport = 0;
	READ_KERNEL(dport, sk->__sk_common.skc_dport);
	__u16 port = __builtin_bswap16(dport);
	if (!bpf_map_lookup_elem(&connect_ports, &port))
		return 0;
	__u16 family = 0;
	READ_KERNEL(family, sk->__sk_common.skc_family);
	__u8 addr[IPV6_BYTES] = {};
	if (family == AF_INET)
		bpf_probe_read_kernel(addr, IPV4_BYTES, __builtin_preserve_access_index(&sk->__sk_common.skc_daddr));
	else if (family == AF_INET6 && __builtin_preserve_field_info(sk->__sk_common.skc_v6_daddr, BPF_FIELD_EXISTS))
		bpf_probe_read_kernel(addr, IPV6_BYTES, __builtin_preserve_access_index(&sk->__sk_common.skc_v6_daddr));
	else
		return 0;
	__u32 key = 0;
	__u32 *flags = bpf_map_lookup_elem(&connect_flags, &key);
	int allow_loopback = flags && (*flags & CONNECT_ALLOW_LOOPBACK);
	if (family == AF_INET ? local_ipv4(addr, allow_loopback) : local_ipv6(addr, allow_loopback))
		return 0;
	struct connection *c = reserve(sizeof(*c));
	if (!c)
		return 0;
	__u64 id = bpf_get_current_pid_tgid();
	c->kind = EVENT_CONNECT;
	c->pid = id >> 32;
	c->tid = (__u32)id;
	c->uid = (__u32)bpf_get_current_uid_gid();
	c->family = family;
	c->port = port;
	__builtin_memcpy(c->addr, addr, sizeof(c->addr));
	bpf_get_current_comm(c->comm, sizeof(c->comm));
	PARENT_CHAIN((struct task_struct *)bpf_get_current_task(), c->parents, READ_KERNEL);
	submit(c);
	return 0;
}

// name_is compares the first size bytes of a name read into a NAME_PROBE buffer with a word; with the word's NUL
// counted it is an exact match, without it a prefix.
static __attribute__((always_inline)) int name_is(const char *name, const char *word, int size)
{
#pragma unroll
	for (int i = 0; i < size; i++)
		if (name[i] != word[i])
			return 0;
	return 1;
}
#define NAME_IS(name, word) name_is(name, word, sizeof(word))
#define NAME_STARTS(name, word) name_is(name, word, sizeof(word) - 1)

// credential_dentry answers whether a file's name and its folder's name can make one of the credential files or
// folders: shadow, gshadow, sudoers, passwd, group or the sudoers.d folder in a folder named etc, anything in
// sudoers.d, a folder named .ssh, and authorized_keys, authorized_keys2 or id_* in .ssh. The agent checks the path;
// this only keeps every other write out of the ring buffer.
static __attribute__((always_inline)) int credential_dentry(struct dentry *dentry)
{
	char name[NAME_PROBE] = {};
	char folder[NAME_PROBE] = {};
	const unsigned char *text = 0;
	struct dentry *parent = 0;
	if (!dentry)
		return 0;
	READ_KERNEL(parent, dentry->d_parent);
	if (!parent || parent == dentry)
		return 0;
	READ_KERNEL(text, parent->d_name.name);
	if (bpf_probe_read_kernel_str(folder, sizeof(folder), text) <= 0)
		return 0;
	READ_KERNEL(text, dentry->d_name.name);
	if (bpf_probe_read_kernel_str(name, sizeof(name), text) <= 0)
		return 0;
	if (NAME_IS(name, ".ssh"))
		return 1;
	if (NAME_IS(folder, "etc"))
		return NAME_IS(name, "shadow") || NAME_IS(name, "gshadow") || NAME_IS(name, "sudoers") ||
		       NAME_IS(name, "passwd") || NAME_IS(name, "group") || NAME_IS(name, "sudoers.d");
	if (NAME_IS(folder, "sudoers.d"))
		return 1;
	if (NAME_IS(folder, ".ssh"))
		return NAME_IS(name, "authorized_keys") || NAME_IS(name, "authorized_keys2") || NAME_STARTS(name, "id_");
	return 0;
}

// first_write answers whether the current process has reported no write to this name in this folder within the
// window, and starts a new window when it has not.
static __attribute__((always_inline)) int first_write(struct dentry *dentry)
{
	struct write_key key = {};
	struct dentry *parent = 0;
	struct inode *folder = 0;
	key.pid = bpf_get_current_pid_tgid() >> 32;
	READ_KERNEL(key.name_hash, dentry->d_name.hash_len);
	READ_KERNEL(parent, dentry->d_parent);
	if (parent)
		READ_KERNEL(folder, parent->d_inode);
	if (folder)
		READ_KERNEL(key.folder_inode, folder->i_ino);
	__u64 now = bpf_ktime_get_ns();
	__u64 *last = bpf_map_lookup_elem(&file_write_limit, &key);
	if (last && now - *last < WRITE_LIMIT_NS)
		return 0;
	bpf_map_update_elem(&file_write_limit, &key, &now, BPF_ANY);
	return 1;
}

// credential_inode answers whether an inode is one of the credential files in the agent's table, whatever name it is
// reached by, and fills id with its inode and device when it is.
static __attribute__((always_inline)) int credential_inode(struct inode *inode, struct credential_inode *id)
{
	struct super_block *sb = 0;
	__u64 ino = 0;
	__u32 dev = 0;
	if (!inode)
		return 0;
	READ_KERNEL(ino, inode->i_ino);
	READ_KERNEL(sb, inode->i_sb);
	if (!ino || !sb)
		return 0;
	READ_KERNEL(dev, sb->s_dev);
	__u32 slot = ((ino ^ ((__u64)dev << 32)) * CREDENTIAL_HASH) >> (64 - CREDENTIAL_SLOT_BITS);
#pragma unroll
	for (int i = 0; i < CREDENTIAL_PROBES; i++) {
		__u32 key = (slot + i) & (CREDENTIAL_SLOTS - 1);
		struct credential_inode *entry = bpf_map_lookup_elem(&credential_inodes, &key);
		if (!entry || !entry->ino)
			return 0;
		if (entry->ino == ino && entry->dev == dev) {
			id->ino = ino;
			id->dev = dev;
			return 1;
		}
	}
	return 0;
}

static __attribute__((always_inline)) int credential_dentry_inode(struct dentry *dentry, struct credential_inode *id)
{
	struct inode *inode = 0;
	if (!dentry)
		return 0;
	READ_KERNEL(inode, dentry->d_inode);
	return credential_inode(inode, id);
}

// mark_inode flags a record whose file the table matched, with the file's inode and device, so the agent names the
// credential file instead of the name it was reached by.
static __attribute__((always_inline)) void mark_inode(struct event *e, const struct credential_inode *id)
{
	if (!id->ino)
		return;
	e->flags |= FLAG_INODE;
	e->inode = id->ino;
	e->dev = id->dev;
}

// security_file_open runs for every open once the path is resolved, a file that O_CREAT just made included. Only an
// open for writing of a file credential_dentry accepts, or of a credential file in the table under any name, reserves
// a record.
static __attribute__((always_inline)) int file_open(struct file *file)
{
	unsigned int mode = 0;
	struct dentry *dentry = 0;
	struct credential_inode id = {};
	READ_KERNEL(mode, file->f_mode);
	if (!(mode & FMODE_WRITE))
		return 0;
	READ_KERNEL(dentry, file->f_path.dentry);
	if (!credential_dentry(dentry)) {
		struct inode *inode = 0;
		READ_KERNEL(inode, file->f_inode);
		if (!credential_inode(inode, &id))
			return 0;
	}
	if (!first_write(dentry))
		return 0;
	struct event *e = start_current(EVENT_FILE_WRITE);
	if (!e)
		return 0;
	walk(e->path, &e->path_len, &e->flags, file);
	mark_inode(e, &id);
	submit(e);
	return 0;
}

// report_dentry sends a rename or link of a dentry that has no mount at hand, so its path runs up to its file system's
// root. id holds the credential file the table matched, or an inode of 0 for a name match.
static __attribute__((always_inline)) int report_dentry(struct dentry *dentry, __u32 flag, const struct credential_inode *id)
{
	if (!first_write(dentry))
		return 0;
	struct event *e = start_current(EVENT_FILE_WRITE);
	if (!e)
		return 0;
	e->flags = flag;
	walk_dentry(e->path, &e->path_len, &e->flags, dentry);
	mark_inode(e, id);
	submit(e);
	return 0;
}

// security_inode_rename(old_dir, old_dentry, new_dir, new_dentry, flags): a credential file or folder moved onto, or
// moved away, which also covers both sides of RENAME_EXCHANGE. The target is reported when both match; names are
// checked before the table.
static __attribute__((always_inline)) int file_rename(struct dentry *source, struct dentry *target)
{
	struct credential_inode id = {};
	if (credential_dentry(target))
		return report_dentry(target, FLAG_RENAMED, &id);
	if (credential_dentry(source))
		return report_dentry(source, FLAG_RENAMED, &id);
	if (credential_dentry_inode(target, &id))
		return report_dentry(target, FLAG_RENAMED, &id);
	if (credential_dentry_inode(source, &id))
		return report_dentry(source, FLAG_RENAMED, &id);
	return 0;
}

// security_inode_symlink(dir, dentry, old_name): a symbolic link made with a credential name, the file or a whole
// .ssh or sudoers.d folder pointing elsewhere.
static __attribute__((always_inline)) int file_symlink(struct dentry *dentry)
{
	struct credential_inode id = {};
	if (!credential_dentry(dentry))
		return 0;
	return report_dentry(dentry, FLAG_LINKED, &id);
}

// security_inode_link(old_dentry, dir, new_dentry): a hard link made with a credential name, or to a credential file
// in the table under any name.
static __attribute__((always_inline)) int file_link(struct dentry *old, struct dentry *dentry)
{
	struct credential_inode id = {};
	if (credential_dentry(dentry))
		return report_dentry(dentry, FLAG_LINKED, &id);
	if (credential_dentry_inode(old, &id))
		return report_dentry(dentry, FLAG_LINKED, &id);
	return 0;
}

SEC("fentry/security_file_open")
int handle_file_open(__u64 *ctx)
{
	return file_open((struct file *)ctx[0]);
}

SEC("fentry/security_inode_rename")
int handle_rename(__u64 *ctx)
{
	return file_rename((struct dentry *)ctx[1], (struct dentry *)ctx[3]);
}

SEC("fentry/security_inode_symlink")
int handle_symlink(__u64 *ctx)
{
	return file_symlink((struct dentry *)ctx[1]);
}

SEC("fentry/security_inode_link")
int handle_link(__u64 *ctx)
{
	return file_link((struct dentry *)ctx[0], (struct dentry *)ctx[2]);
}

// The kprobe fallback, for kernels that cannot attach fentry to a kernel function (arm64 before Linux 6.4). A kprobe
// sees the registers, so KPROBE_ARG reads the argument from the one the kernel's architecture passes it in.
SEC("kprobe/security_file_open")
int handle_file_open_kprobe(void *ctx)
{
	return file_open((struct file *)KPROBE_ARG(ctx, 0, di));
}

SEC("kprobe/security_inode_rename")
int handle_rename_kprobe(void *ctx)
{
	return file_rename((struct dentry *)KPROBE_ARG(ctx, 1, si), (struct dentry *)KPROBE_ARG(ctx, 3, cx));
}

SEC("kprobe/security_inode_symlink")
int handle_symlink_kprobe(void *ctx)
{
	return file_symlink((struct dentry *)KPROBE_ARG(ctx, 1, si));
}

SEC("kprobe/security_inode_link")
int handle_link_kprobe(void *ctx)
{
	return file_link((struct dentry *)KPROBE_ARG(ctx, 0, di), (struct dentry *)KPROBE_ARG(ctx, 2, dx));
}

char LICENSE[] SEC("license") = "GPL";
