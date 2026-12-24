/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * The few kernel types and BPF helpers the sensor programs use, instead of a generated vmlinux.h. Kernel structs carry
 * preserve_access_index, so clang emits CO-RE relocations and the loader fixes each field offset against the running
 * kernel's BTF. Helper ids come from the kernel's include/uapi/linux/bpf.h.
 */
#ifndef AUDITWARD_SENSOR_H
#define AUDITWARD_SENSOR_H

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef int __s32;
typedef unsigned long long __u64;

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int(*name)[val]
#define __type(name, val) typeof(val) *name

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_ANY 0
#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_F_MMAPABLE (1U << 10)
#define BPF_RB_NO_WAKEUP (1ULL << 0)
#define BPF_RB_FORCE_WAKEUP (1ULL << 1)
#define BPF_RB_AVAIL_DATA 0
#define BPF_FIELD_BYTE_OFFSET 0
#define BPF_FIELD_BYTE_SIZE 1
#define BPF_FIELD_EXISTS 2
#define BPF_FIELD_LSHIFT_U64 4
#define BPF_FIELD_RSHIFT_U64 5

#define SOCKFS_MAGIC 0x534F434B
#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_MPTCP 262
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define IPV4_BYTES 4
#define IPV6_BYTES 16

#define READ_KERNEL(dst, src) bpf_probe_read_kernel(&(dst), sizeof(dst), __builtin_preserve_access_index(&(src)))

// Reads an unsigned field that some kernels keep in a bitfield (RHEL 8's sk_protocol and sk_type): the loader relocates the byte
// offset and size of the unit holding it and the two shifts that leave only its bits, as libbpf's
// BPF_CORE_READ_BITFIELD_PROBED does. On a kernel where it is a plain field the shifts keep the whole value.
#define READ_KERNEL_BITFIELD(dst, s, field)                                                                      \
	({                                                                                                        \
		__u64 unit = 0;                                                                                   \
		bpf_probe_read_kernel(&unit, __builtin_preserve_field_info((s)->field, BPF_FIELD_BYTE_SIZE),      \
				      (const char *)(s) +                                                         \
					      __builtin_preserve_field_info((s)->field, BPF_FIELD_BYTE_OFFSET));  \
		unit <<= __builtin_preserve_field_info((s)->field, BPF_FIELD_LSHIFT_U64);                         \
		unit >>= __builtin_preserve_field_info((s)->field, BPF_FIELD_RSHIFT_U64);                         \
		(dst) = unit;                                                                                     \
	})

struct qstr {
	__u64 hash_len;
	const unsigned char *name;
} __attribute__((preserve_access_index));

struct hlist_bl_node {
	struct hlist_bl_node **pprev;
} __attribute__((preserve_access_index));

struct inode;

struct dentry {
	struct hlist_bl_node d_hash;
	struct dentry *d_parent;
	struct qstr d_name;
	struct inode *d_inode;
} __attribute__((preserve_access_index));

struct super_block {
	__u32 s_dev;
	unsigned long s_magic;
} __attribute__((preserve_access_index));

struct inode {
	unsigned long i_ino;
	struct super_block *i_sb;
} __attribute__((preserve_access_index));

struct vfsmount {
	struct dentry *mnt_root;
} __attribute__((preserve_access_index));

struct mount {
	struct mount *mnt_parent;
	struct dentry *mnt_mountpoint;
	struct vfsmount mnt;
} __attribute__((preserve_access_index));

struct path {
	struct vfsmount *mnt;
	struct dentry *dentry;
} __attribute__((preserve_access_index));

struct file {
	struct path f_path;
	struct inode *f_inode;
	unsigned int f_mode;
	void *private_data;
} __attribute__((preserve_access_index));

struct ns_common {
	unsigned int inum;
} __attribute__((preserve_access_index));

struct mnt_namespace {
	struct ns_common ns;
} __attribute__((preserve_access_index));

struct nsproxy {
	struct mnt_namespace *mnt_ns;
} __attribute__((preserve_access_index));

struct mm_struct {
	struct file *exe_file;
} __attribute__((preserve_access_index));

typedef struct {
	__u32 val;
} kuid_t;

struct cred {
	kuid_t uid;
} __attribute__((preserve_access_index));

struct fdtable {
	unsigned int max_fds;
	struct file **fd;
} __attribute__((preserve_access_index));

struct files_struct {
	struct fdtable *fdt;
} __attribute__((preserve_access_index));

struct task_struct {
	int pid;
	int tgid;
	int exit_code;
	struct task_struct *real_parent;
	struct nsproxy *nsproxy;
	struct mm_struct *mm;
	const struct cred *cred;
	struct files_struct *files;
} __attribute__((preserve_access_index));

struct vm_area_struct {
	unsigned long vm_flags;
	struct file *vm_file;
} __attribute__((preserve_access_index));

struct linux_binprm {
	struct file *file;
} __attribute__((preserve_access_index));

struct in6_addr {
	__u8 s6_addr[16];
} __attribute__((preserve_access_index));

// The kernel keeps these fields inside anonymous unions and structs; CO-RE finds them by name.
struct sock_common {
	__u32 skc_daddr;
	__u32 skc_rcv_saddr;
	__u16 skc_dport;
	unsigned short skc_family;
	unsigned char skc_state;
	__u16 skc_num;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
} __attribute__((preserve_access_index));

struct sock {
	struct sock_common __sk_common;
	__u16 sk_protocol;
	__u16 sk_type;
} __attribute__((preserve_access_index));

struct socket {
	struct sock *sk;
} __attribute__((preserve_access_index));

// The registers a kprobe gets, as x86_64 and arm64 name the first four argument registers. Both are flavors of the
// kernel's struct pt_regs, so one object reads arguments on either architecture: the loader fixes the reads of the
// flavor the running kernel has and poisons the other's, which the verifier never reaches.
struct pt_regs___x86 {
	unsigned long di;
	unsigned long si;
	unsigned long dx;
	unsigned long cx;
} __attribute__((preserve_access_index));

struct pt_regs___arm64 {
	unsigned long regs[31];
} __attribute__((preserve_access_index));

// Reads argument n of a kprobed function: regs[n] on arm64, the register x86 names on x86_64.
#define KPROBE_ARG(ctx, n, x86)                                                                               \
	({                                                                                                     \
		__u64 arg = 0;                                                                                 \
		if (__builtin_preserve_field_info(((struct pt_regs___arm64 *)(ctx))->regs, BPF_FIELD_EXISTS)) \
			READ_KERNEL(arg, ((struct pt_regs___arm64 *)(ctx))->regs[n]);                          \
		else                                                                                           \
			READ_KERNEL(arg, ((struct pt_regs___x86 *)(ctx))->x86);                                \
		arg;                                                                                           \
	})

struct seq_file;

struct bpf_iter_meta {
	struct seq_file *seq;
} __attribute__((preserve_access_index));

struct bpf_iter__task {
	struct bpf_iter_meta *meta;
	struct task_struct *task;
} __attribute__((preserve_access_index));

struct bpf_iter__task_vma {
	struct bpf_iter_meta *meta;
	struct task_struct *task;
	struct vm_area_struct *vma;
} __attribute__((preserve_access_index));

struct bpf_iter__task_file {
	struct bpf_iter_meta *meta;
	struct task_struct *task;
	__u32 fd;
	struct file *file;
} __attribute__((preserve_access_index));

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *)16;
static __u64 (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)113;
static long (*bpf_probe_read_kernel_str)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)115;
static long (*bpf_seq_write)(struct seq_file *m, const void *data, __u32 len) = (void *)127;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
static __u64 (*bpf_ringbuf_query)(void *ringbuf, __u64 flags) = (void *)134;

// Answers the struct sock behind a file when it is a TCP, MPTCP or UDP socket of an inet family, with that family and
// protocol, and 0 otherwise. A socket is a file on sockfs: an S_IFSOCK mode would also match an O_PATH descriptor of a
// socket file on disk, whose private_data is no struct socket. Only stream and datagram sockets count, since a raw
// socket carries the protocol number it was opened with.
static __attribute__((always_inline)) struct sock *inet_socket(struct file *file, __u16 *family, __u16 *protocol)
{
	struct inode *inode = 0;
	struct super_block *sb = 0;
	unsigned long magic = 0;
	READ_KERNEL(inode, file->f_inode);
	if (!inode)
		return 0;
	READ_KERNEL(sb, inode->i_sb);
	if (!sb)
		return 0;
	READ_KERNEL(magic, sb->s_magic);
	if (magic != SOCKFS_MAGIC)
		return 0;
	struct socket *sock = 0;
	struct sock *sk = 0;
	READ_KERNEL(sock, file->private_data);
	if (!sock)
		return 0;
	READ_KERNEL(sk, sock->sk);
	if (!sk)
		return 0;
	__u16 type = 0;
	READ_KERNEL(*family, sk->__sk_common.skc_family);
	if (*family != AF_INET && *family != AF_INET6)
		return 0;
	READ_KERNEL_BITFIELD(*protocol, sk, sk_protocol);
	if (*protocol != IPPROTO_TCP && *protocol != IPPROTO_MPTCP && *protocol != IPPROTO_UDP)
		return 0;
	READ_KERNEL_BITFIELD(type, sk, sk_type);
	if (type != SOCK_STREAM && type != SOCK_DGRAM)
		return 0;
	return sk;
}

#endif
