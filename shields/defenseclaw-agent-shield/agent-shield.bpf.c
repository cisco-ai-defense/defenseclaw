// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright 2026 Cisco Systems, Inc. and its affiliates
 *
 * DefenseClaw agent shield: a Shirudo upatch that refuses, in the kernel,
 * what DefenseClaw's kernel controls refuse on Tetragon, for the processes an
 * AI agent starts.
 *
 *   - Anchor. At exec the shield labels a task that runs an agent binary
 *     as the root of an agent lineage: the executed file must be one the
 *     plan resolved (its device and inode are in the rodata) and its names
 *     must match that agent's pattern. A copy or a new file at a matching
 *     path is not an agent; a hard link of the planned file is. The label
 *     lives in the shield's own task storage: Shirudo copies only its own
 *     policy bits to children, so lsm/task_alloc copies this label. A new
 *     thread keeps its creator's label; a forked child is a descendant.
 *   - Targets. For descendants only, the shield matches the file name and
 *     its folders (patterns in the rodata) on open, truncate, rename,
 *     unlink, create, link and symlink, and refuses with EACCES (enforce) or
 *     records a would-deny (observe). The kernel sees the dentry, so every
 *     spelling of the path (symlink, .., /proc/self/root, relative) is the
 *     same file. The agent root is never covered.
 *   - Records. One record per process, rule and operation in dc_events,
 *     which the Shirudo map export drains, and a drop record that counts
 *     the matches that found no room; dc_counters counts everything.
 *
 * Names are read with plain kernel reads, which every hook allows. A
 * trusted d_parent (needed only to pass a folder to an xattr kfunc) exists
 * only in inode hooks, so the shield does not depend on it.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "decoder.h"	/* Shirudo's decoder manifest (its build headers) */
#include "policy.h"

char _license[] SEC("license") = "Dual BSD/GPL";

#define ENOMEM		12
#define EACCES		13
#define EEXIST		17
#define FMODE_READ	0x1
#define FMODE_WRITE	0x2
#define CLONE_THREAD	0x00010000
#define ATTR_SIZE	(1 << 3)
#define NAME_MAX	255

const volatile struct dc_shield_policy dc_policy = {};

struct dc_label {
	__u32	kind;		/* DC_LABEL_* */
	__u32	connector;	/* the anchoring agent's connector bit */
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct dc_label);
} dc_label SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct dc_event_key);
	__type(value, struct dc_event);
} dc_events SEC(".maps");

/* dc_events leaves through the map export as one log record per snapshot. */
const struct decoder_manifest dc_events_decoder SEC(".rodata") = {
	.magic = DECODER_MANIFEST_MAGIC,
	.version = UPATCH_DECODER_VERSION,
	.language = UPATCH_DECODER_LANG_LUA,
	.api_version = 1,
	.input_format = UPATCH_DECODER_INPUT_MAP_V1,
	.export_signal = UPATCH_DECODER_EXPORT_LOG,
	.map = "dc_events",
	.source = "decoders/events.lua",
	.entrypoint = "decode",
};

struct dc_counters {
	__u64	anchored;	/* execs of an agent binary */
	__u64	descendants;	/* children labeled descendant */
	__u64	threads;	/* threads that kept their creator's label */
	__u64	denied;		/* refusals */
	__u64	would_deny;	/* observe-mode matches */
	__u64	dropped;	/* matches dc_events had no room for */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct dc_counters);
} dc_counters SEC(".maps");

/* The first and last bytes of up to DC_DEPTH path components. */
struct dc_names {
	__u8	head[DC_DEPTH][DC_GLOB_MAX];
	__u8	tail[DC_DEPTH][DC_GLOB_MAX];
	__u32	len[DC_DEPTH];
	__u32	tail_len[DC_DEPTH];
	__u32	depth;
};

static __always_inline struct dc_counters *counters(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&dc_counters, &key);
}

static __noinline int read_names(struct dentry *d, struct dc_names *names)
{
	for (int i = 0; i < DC_DEPTH; i++) {
		const unsigned char *bytes;
		struct dentry *parent;
		__u32 len, part;

		if (!d)
			break;
		len = d->d_name.len;
		bytes = d->d_name.name;
		if (!len || len > NAME_MAX)
			break;
		part = len < DC_GLOB_MAX ? len : DC_GLOB_MAX;
		if (bpf_probe_read_kernel(names->head[i], part, bytes) ||
		    bpf_probe_read_kernel(names->tail[i], part, bytes + len - part))
			break;
		names->len[i] = len;
		names->tail_len[i] = part;
		names->depth = i + 1;
		parent = d->d_parent;
		if (parent == d)	/* the root is its own parent */
			break;
		d = parent;
	}
	return 0;
}

static __always_inline bool byte_matches(__u8 pattern, __u8 byte)
{
	return pattern == '?' || pattern == byte;
}

static __noinline bool glob_matches(const volatile struct dc_glob *glob,
				    const struct dc_names *names, __u32 i)
{
	__u32 prefix_len = glob->prefix_len, suffix_len = glob->suffix_len;
	__u32 len, tail_len, at;

	if (i >= DC_DEPTH || i >= names->depth)
		return false;
	len = names->len[i];
	tail_len = names->tail_len[i];
	if (prefix_len > DC_GLOB_MAX || suffix_len > DC_GLOB_MAX)
		return false;
	/*
	 * prefix*suffix: at least both. Exact: exactly both, the name's first
	 * prefix_len bytes then its last suffix_len bytes (a name longer than
	 * DC_GLOB_MAX keeps its first DC_GLOB_MAX bytes in prefix and the rest
	 * in suffix, so names up to 2 * DC_GLOB_MAX match exactly).
	 */
	if (glob->wildcard ? len < prefix_len + suffix_len : len != prefix_len + suffix_len)
		return false;
	for (__u32 j = 0; j < DC_GLOB_MAX; j++) {
		if (j >= prefix_len)
			break;
		if (!byte_matches(glob->prefix[j], names->head[i][j]))
			return false;
	}
	if (suffix_len > tail_len)
		return false;
	at = tail_len - suffix_len;
	for (__u32 j = 0; j < DC_GLOB_MAX; j++) {
		if (j >= suffix_len)
			break;
		if (!byte_matches(glob->suffix[j],
				  names->tail[i][(at + j) & (DC_GLOB_MAX - 1)]))
			return false;
	}
	return true;
}

static __always_inline bool pattern_matches(const volatile struct dc_pattern *pattern,
					    const struct dc_names *names)
{
	for (__u32 i = 0; i < DC_DEPTH; i++) {
		if (!pattern->part[i].used)
			continue;
		if (!glob_matches(&pattern->part[i], names, i))
			return false;
	}
	return true;
}

/* An exec of the planned file (device and inode) under its agent's names. */
static __always_inline bool anchor_matches(const volatile struct dc_anchor *anchor,
					   const struct dc_names *names, __u64 ino,
					   __u32 dev, __u32 *connector)
{
	__u32 agent = anchor->agent;

	if (anchor->ino != ino || anchor->dev != dev ||
	    agent >= DC_AGENT_MAX || agent >= dc_policy.nr_agents)
		return false;
	if (!pattern_matches(&dc_policy.agents[agent].exe, names))
		return false;
	*connector = dc_policy.agents[agent].connector;
	return true;
}
/* End of the matcher (shield_c_test.go compiles everything above). */

struct agent_scan {
	const struct dc_names	*names;
	__u64			ino;
	__u32			dev;
	__u32			connector;
	bool			hit;
};

static long scan_anchor(__u64 index, void *data)
{
	struct agent_scan *scan = data;

	if (index >= DC_ANCHOR_MAX)
		return 1;
	if (anchor_matches(&dc_policy.anchors[index], scan->names, scan->ino,
			   scan->dev, &scan->connector)) {
		scan->hit = true;
		return 1;
	}
	return 0;
}

struct target_scan {
	const struct dc_names	*names;
	__u32			connector;
	__u32			op;
	__s32			hit;
};

static long scan_target(__u64 index, void *data)
{
	struct target_scan *scan = data;
	const volatile struct dc_target *target;

	if (index >= DC_TARGET_MAX)
		return 1;
	target = &dc_policy.targets[index];
	if (!(target->ops & scan->op) || !(target->connectors & scan->connector))
		return 0;
	if (pattern_matches(&target->file, scan->names)) {
		scan->hit = (__s32)index;
		return 1;
	}
	return 0;
}

SEC("lsm.s/bprm_check_security")
int BPF_PROG(dc_shield_exec, struct linux_binprm *bprm, int ret)
{
	struct agent_scan scan = {};
	struct dc_names names = {};
	struct dc_counters *c;
	struct dc_label *label;
	struct inode *inode;
	__u32 nr = dc_policy.nr_anchors;

	if (ret || !bprm->file)
		return ret;
	inode = bprm->file->f_inode;
	if (inode && inode->i_sb) {
		read_names(bprm->file->f_path.dentry, &names);
		scan.names = &names;
		scan.ino = inode->i_ino;
		scan.dev = inode->i_sb->s_dev;
		if (nr > DC_ANCHOR_MAX)
			nr = DC_ANCHOR_MAX;
		bpf_loop(nr, scan_anchor, &scan, 0);
	}
	if (!scan.hit) {
		/* An agent root that execs another program is no longer the agent. */
		label = bpf_task_storage_get(&dc_label, bpf_get_current_task_btf(), NULL, 0);
		if (label && label->kind == DC_LABEL_ROOT)
			label->kind = DC_LABEL_DESC;
		return 0;
	}
	/* A nested agent run by a descendant is a root too: its own hooks apply. */
	label = bpf_task_storage_get(&dc_label, bpf_get_current_task_btf(), NULL,
				     BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!label)
		return 0;
	label->kind = DC_LABEL_ROOT;
	label->connector = scan.connector;
	c = counters();
	if (c)
		__sync_fetch_and_add(&c->anchored, 1);
	return 0;
}

SEC("lsm/task_alloc")
int BPF_PROG(dc_shield_task_alloc, struct task_struct *child, __u64 clone_flags, int ret)
{
	struct dc_label *parent, *label;
	struct dc_counters *c;

	if (ret)
		return ret;
	parent = bpf_task_storage_get(&dc_label, bpf_get_current_task_btf(), NULL, 0);
	if (!parent || !parent->kind)
		return 0;
	label = bpf_task_storage_get(&dc_label, child, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!label)
		return -ENOMEM;	/* a child must not escape the lineage */
	label->connector = parent->connector;
	c = counters();
	if (clone_flags & CLONE_THREAD) {
		label->kind = parent->kind;
		if (c)
			__sync_fetch_and_add(&c->threads, 1);
	} else {
		label->kind = DC_LABEL_DESC;
		if (c)
			__sync_fetch_and_add(&c->descendants, 1);
	}
	return 0;
}

static __noinline void record(struct dentry *d, __u16 rule, __u16 op, bool enforced)
{
	struct dc_event_key key = {
		.tgid = bpf_get_current_pid_tgid() >> 32, .rule = rule, .op = op,
	};
	struct dc_event_key lost_key = { .rule = DC_RULE_DROPPED };
	struct dc_counters *c = counters();
	__u64 now = bpf_ktime_get_ns();
	struct dc_event *event, *lost;

	if (c)
		__sync_fetch_and_add(enforced ? &c->denied : &c->would_deny, 1);
	event = bpf_map_lookup_elem(&dc_events, &key);
	if (!event) {
		struct dc_event fresh = { .first_ns = now };
		long err;

		/*
		 * The drop record goes in before any other, so a full map still
		 * has it and the export says how many matches found no room.
		 */
		if (!bpf_map_lookup_elem(&dc_events, &lost_key))
			bpf_map_update_elem(&dc_events, &lost_key, &fresh, BPF_NOEXIST);
		err = bpf_map_update_elem(&dc_events, &key, &fresh, BPF_NOEXIST);
		if (err && err != -EEXIST) {
			if (c)
				__sync_fetch_and_add(&c->dropped, 1);
			lost = bpf_map_lookup_elem(&dc_events, &lost_key);
			if (lost) {
				__sync_fetch_and_add(&lost->count, 1);
				lost->last_ns = now;
			}
			return;
		}
		event = bpf_map_lookup_elem(&dc_events, &key);
		if (!event)
			return;
	}
	__sync_fetch_and_add(&event->count, 1);
	event->last_ns = now;
	event->pid = (__u32)bpf_get_current_pid_tgid();
	event->uid = (__u32)bpf_get_current_uid_gid();
	event->enforced = enforced;
	bpf_get_current_comm(event->comm, sizeof(event->comm));
	bpf_probe_read_kernel_str(event->target, sizeof(event->target), d->d_name.name);
}

static __always_inline int verdict(struct dentry *d, __u32 op)
{
	struct target_scan scan = { .hit = -1, .op = op };
	const volatile struct dc_target *target;
	struct dc_names names = {};
	struct dc_label *label;
	__u32 nr = dc_policy.nr_targets;

	if (!d)
		return 0;
	label = bpf_task_storage_get(&dc_label, bpf_get_current_task_btf(), NULL, 0);
	if (!label || label->kind != DC_LABEL_DESC)
		return 0;
	read_names(d, &names);
	scan.names = &names;
	scan.connector = label->connector;
	if (nr > DC_TARGET_MAX)
		nr = DC_TARGET_MAX;
	bpf_loop(nr, scan_target, &scan, 0);
	if (scan.hit < 0 || scan.hit >= DC_TARGET_MAX)
		return 0;
	target = &dc_policy.targets[scan.hit];
	record(d, target->rule, op, target->enforce);
	return target->enforce ? -EACCES : 0;
}

SEC("lsm/file_open")
int BPF_PROG(dc_shield_open, struct file *file, int ret)
{
	if (ret)
		return ret;
	return verdict(file->f_path.dentry,
		       (file->f_mode & FMODE_WRITE) ? DC_OP_OPEN_WRITE : DC_OP_OPEN_READ);
}

SEC("lsm/inode_setattr")
int BPF_PROG(dc_shield_truncate, struct mnt_idmap *idmap, struct dentry *dentry,
	     struct iattr *attr, int ret)
{
	if (ret || !(attr->ia_valid & ATTR_SIZE))
		return ret;
	return verdict(dentry, DC_OP_TRUNCATE);
}

SEC("lsm/inode_rename")
int BPF_PROG(dc_shield_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry, int ret)
{
	if (ret)
		return ret;
	ret = verdict(old_dentry, DC_OP_RENAME);
	return ret ? ret : verdict(new_dentry, DC_OP_RENAME);
}

SEC("lsm/inode_unlink")
int BPF_PROG(dc_shield_unlink, struct inode *dir, struct dentry *dentry, int ret)
{
	return ret ? ret : verdict(dentry, DC_OP_UNLINK);
}

SEC("lsm/inode_create")
int BPF_PROG(dc_shield_create, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, umode_t mode, int ret)
{
	return ret ? ret : verdict(dentry, DC_OP_CREATE);
}

SEC("lsm/inode_link")
int BPF_PROG(dc_shield_link, struct mnt_idmap *idmap, struct dentry *old_dentry,
	     struct inode *dir, struct dentry *new_dentry, int ret)
{
	if (ret)
		return ret;
	ret = verdict(old_dentry, DC_OP_LINK);
	return ret ? ret : verdict(new_dentry, DC_OP_LINK);
}

SEC("lsm/inode_symlink")
int BPF_PROG(dc_shield_symlink, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *dentry, const char *old_name, int ret)
{
	return ret ? ret : verdict(dentry, DC_OP_SYMLINK);
}
