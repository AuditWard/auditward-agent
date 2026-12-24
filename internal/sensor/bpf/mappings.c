// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// Files every process maps as code (its binary and shared libraries), with the process's uid and mount namespace,
// written to the iterator's output each time the agent reads it.
#include "sensor.h"
#include "path.h"

#define VM_EXEC 0x4

// Only the header and the path_len bytes of path that are used are written.
struct mapping {
	__u64 inode;
	__u32 pid;
	__u32 uid;
	__u32 mnt_ns;
	__u32 dev;
	__u32 flags;
	__u32 path_len;
	char path[PATH_BUF];
};

// A record is larger than the program stack, so it is built here.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct mapping);
} scratch SEC(".maps");

// Keeps struct mapping in the object's BTF, so bpf2go generates its Go type.
const struct mapping *unused_mapping __attribute__((unused));

SEC("iter/task_vma")
int list_mappings(struct bpf_iter__task_vma *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct task_struct *task = ctx->task;
	struct vm_area_struct *vma = ctx->vma;
	if (!task || !vma)
		return 0;
	unsigned long vm_flags = 0;
	struct file *file = 0;
	READ_KERNEL(vm_flags, vma->vm_flags);
	if (!(vm_flags & VM_EXEC))
		return 0;
	READ_KERNEL(file, vma->vm_file);
	if (!file)
		return 0;
	__u32 key = 0;
	struct mapping *m = bpf_map_lookup_elem(&scratch, &key);
	if (!m)
		return 0;
	struct inode *inode = 0;
	struct super_block *sb = 0;
	m->inode = 0;
	m->dev = 0;
	m->uid = 0;
	m->mnt_ns = 0;
	m->flags = 0;
	m->path_len = 0;
	READ_KERNEL(m->pid, task->tgid);
	READ_KERNEL(inode, file->f_inode);
	if (inode) {
		READ_KERNEL(m->inode, inode->i_ino);
		READ_KERNEL(sb, inode->i_sb);
		if (sb)
			READ_KERNEL(m->dev, sb->s_dev);
	}
	const struct cred *cred = 0;
	READ_KERNEL(cred, task->cred);
	if (cred)
		READ_KERNEL(m->uid, cred->uid.val);
	struct nsproxy *namespaces = 0;
	struct mnt_namespace *mnt_ns = 0;
	READ_KERNEL(namespaces, task->nsproxy);
	if (namespaces) {
		READ_KERNEL(mnt_ns, namespaces->mnt_ns);
		if (mnt_ns)
			READ_KERNEL(m->mnt_ns, mnt_ns->ns.inum);
	}
	walk(m->path, &m->path_len, &m->flags, file);
	__u32 used = m->path_len & (PATH_BUF - 1);
	bpf_seq_write(seq, m, __builtin_offsetof(struct mapping, path) + used);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
