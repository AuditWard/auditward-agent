/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/* Resolves a file to its path in its mount namespace, shared by the exec, file write and socket programs. */
#ifndef AUDITWARD_PATH_H
#define AUDITWARD_PATH_H

#include "sensor.h"

#define NAME_LEN 256
#define PATH_BUF 1024
#define MAX_WALK 20

enum path_flag {
	FLAG_TRUNCATED = 1,
	FLAG_DELETED = 2,
};

// append_name adds the dentry's name and its NUL at byte used of path, returning the new length, or -1 when the
// name does not fit or cannot be read.
static __attribute__((always_inline)) long append_name(char *path, __u32 used, struct dentry *dentry)
{
	if (used >= PATH_BUF - NAME_LEN)
		return -1;
	const unsigned char *name;
	READ_KERNEL(name, dentry->d_name.name);
	long n = bpf_probe_read_kernel_str(&path[used & (PATH_BUF - 1)], NAME_LEN, name);
	if (n <= 0)
		return -1;
	return (used + n) & (PATH_BUF - 1);
}

// walk follows d_parent from the file up to the root of its mount namespace, stepping from each mount's root to its
// mount point, the way the kernel's d_path does. It stops after MAX_WALK steps and marks the path truncated. path
// holds the components from the file up to the root, each ending in a NUL, and path_len how many of its bytes are used.
static __attribute__((always_inline)) void walk(char *path, __u32 *path_len, __u32 *flags, struct file *file)
{
	long mnt_offset = __builtin_preserve_field_info(((struct mount *)0)->mnt, BPF_FIELD_BYTE_OFFSET);
	struct vfsmount *vfsmnt;
	struct dentry *dentry;
	READ_KERNEL(vfsmnt, file->f_path.mnt);
	READ_KERNEL(dentry, file->f_path.dentry);
	struct mount *mnt = (void *)vfsmnt - mnt_offset;
	struct dentry *parent;
	struct hlist_bl_node **hashed;
	READ_KERNEL(parent, dentry->d_parent);
	READ_KERNEL(hashed, dentry->d_hash.pprev);
	if (!hashed && dentry != parent)
		*flags |= FLAG_DELETED;
	__u32 used = 0;
	for (int i = 0; i < MAX_WALK; i++) {
		struct dentry *root;
		READ_KERNEL(parent, dentry->d_parent);
		READ_KERNEL(root, mnt->mnt.mnt_root);
		if (dentry == root || dentry == parent) {
			// A dentry that is its own parent but no mount's root has no place in the tree: a pseudo file such as a
			// memfd, which d_path names "/<d_name> (deleted)". Its name is all there is.
			if (dentry != root) {
				*flags |= FLAG_DELETED;
				long named = append_name(path, used, dentry);
				if (named < 0)
					break;
				*path_len = named;
				return;
			}
			struct mount *up;
			READ_KERNEL(up, mnt->mnt_parent);
			if (up == mnt) {
				*path_len = used;
				return;
			}
			READ_KERNEL(dentry, mnt->mnt_mountpoint);
			mnt = up;
			continue;
		}
		long next = append_name(path, used, dentry);
		if (next < 0)
			break;
		used = next;
		dentry = parent;
	}
	*path_len = used;
	*flags |= FLAG_TRUNCATED;
}

// walk_dentry is walk for a dentry without its mount: it follows d_parent up to the root of the dentry's file system,
// so a file on a file system mounted below / gets its path from that file system's root.
static __attribute__((always_inline)) void walk_dentry(char *path, __u32 *path_len, __u32 *flags, struct dentry *dentry)
{
	__u32 used = 0;
	for (int i = 0; i < MAX_WALK; i++) {
		struct dentry *parent;
		READ_KERNEL(parent, dentry->d_parent);
		if (dentry == parent) {
			*path_len = used;
			return;
		}
		long next = append_name(path, used, dentry);
		if (next < 0)
			break;
		used = next;
		dentry = parent;
	}
	*path_len = used;
	*flags |= FLAG_TRUNCATED;
}

#endif
