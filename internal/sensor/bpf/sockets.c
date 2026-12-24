// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Listening TCP and bound, unconnected UDP inet sockets with the process that holds them and its executable, written
// to the iterator's output each time the agent reads it.
#include "sensor.h"
#include "path.h"

#define TCP_CLOSE 7
#define TCP_LISTEN 10

// Only the header and the path_len bytes of path that are used are written. addr holds the bound address in network
// order, its first four bytes for IPv4.
struct listener {
	__u64 sock_inode;
	__u32 pid;
	__u32 mnt_ns;
	__u32 flags;
	__u32 path_len;
	__u16 family;
	__u16 port;
	__u16 protocol;
	__u16 pad;
	__u8 addr[IPV6_BYTES];
	char path[PATH_BUF];
};

// A record is larger than the program stack, so it is built here.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct listener);
} scratch SEC(".maps");

// Keeps struct listener in the object's BTF, so bpf2go generates its Go type.
const struct listener *unused_listener __attribute__((unused));

// An MPTCP listener, the default for Go programs since Go 1.24, holds its TCP subflows out of the fd table, so it
// counts as the TCP listener.
static __attribute__((always_inline)) int listening(__u16 protocol, unsigned char state, __u16 port)
{
	if (protocol == IPPROTO_TCP || protocol == IPPROTO_MPTCP)
		return state == TCP_LISTEN;
	if (protocol == IPPROTO_UDP)
		return state == TCP_CLOSE && port != 0;
	return 0;
}

SEC("iter/task_file")
int list_sockets(struct bpf_iter__task_file *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct task_struct *task = ctx->task;
	struct file *file = ctx->file;
	if (!task || !file)
		return 0;
	__u16 family = 0;
	__u16 protocol = 0;
	__u16 port = 0;
	unsigned char state = 0;
	struct sock *sk = inet_socket(file, &family, &protocol);
	if (!sk)
		return 0;
	READ_KERNEL(state, sk->__sk_common.skc_state);
	READ_KERNEL(port, sk->__sk_common.skc_num);
	if (!listening(protocol, state, port))
		return 0;
	__u32 key = 0;
	struct listener *l = bpf_map_lookup_elem(&scratch, &key);
	if (!l)
		return 0;
	struct inode *inode = 0;
	READ_KERNEL(inode, file->f_inode);
	READ_KERNEL(l->sock_inode, inode->i_ino);
	READ_KERNEL(l->pid, task->tgid);
	l->mnt_ns = 0;
	l->flags = 0;
	l->path_len = 0;
	l->family = family;
	l->port = port;
	l->protocol = protocol;
	l->pad = 0;
	__builtin_memset(l->addr, 0, sizeof(l->addr));
	if (family == AF_INET)
		bpf_probe_read_kernel(l->addr, IPV4_BYTES, __builtin_preserve_access_index(&sk->__sk_common.skc_rcv_saddr));
	else
		bpf_probe_read_kernel(l->addr, IPV6_BYTES, __builtin_preserve_access_index(&sk->__sk_common.skc_v6_rcv_saddr));
	struct nsproxy *namespaces = 0;
	struct mnt_namespace *mnt_ns = 0;
	READ_KERNEL(namespaces, task->nsproxy);
	if (namespaces) {
		READ_KERNEL(mnt_ns, namespaces->mnt_ns);
		if (mnt_ns)
			READ_KERNEL(l->mnt_ns, mnt_ns->ns.inum);
	}
	struct mm_struct *mm = 0;
	struct file *exe = 0;
	READ_KERNEL(mm, task->mm);
	if (mm)
		READ_KERNEL(exe, mm->exe_file);
	if (exe)
		walk(l->path, &l->path_len, &l->flags, exe);
	else
		l->flags |= FLAG_TRUNCATED;
	__u32 used = l->path_len & (PATH_BUF - 1);
	bpf_seq_write(seq, l, __builtin_offsetof(struct listener, path) + used);
	return 0;
}

// The initial mount namespace, which init_task (pid 0) holds and kernel threads share; on a host it is init's, and a
// program outside it runs in another namespace. pid 0 is never visited, so it is read as the parent of pids 1 and 2.
// The agent reads the first value written.
SEC("iter/task")
int host_namespace(struct bpf_iter__task *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct task_struct *task = ctx->task;
	if (!task)
		return 0;
	struct task_struct *parent = 0;
	int pid = -1;
	READ_KERNEL(parent, task->real_parent);
	if (!parent)
		return 0;
	READ_KERNEL(pid, parent->pid);
	if (pid != 0)
		return 0;
	struct nsproxy *namespaces = 0;
	struct mnt_namespace *mnt_ns = 0;
	__u32 inum = 0;
	READ_KERNEL(namespaces, parent->nsproxy);
	if (!namespaces)
		return 0;
	READ_KERNEL(mnt_ns, namespaces->mnt_ns);
	if (!mnt_ns)
		return 0;
	READ_KERNEL(inum, mnt_ns->ns.inum);
	if (inum)
		bpf_seq_write(seq, &inum, sizeof(inum));
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
