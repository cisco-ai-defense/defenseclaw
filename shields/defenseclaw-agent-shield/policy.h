/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright 2026 Cisco Systems, Inc. and its affiliates
 *
 * The rodata layout of the DefenseClaw agent shield. The policy is compiled
 * into the signed upatch, one build per host (signed per-host rodata).
 * internal/sensor/kernelbackend/shirudo writes the same layout and its test
 * pins every size and offset below: change both together.
 *
 * Integers are little-endian. A pattern matches the last path components of
 * a dentry: part 0 is the file name, part 1 its folder, parts 2 and 3 the
 * folders above. A part is a glob with at most one star: prefix, then any
 * bytes, then suffix; a question mark in either matches any one byte. An
 * exact part (no star) is the name's first prefix_len bytes then its last
 * suffix_len bytes, nothing between: a name longer than DC_GLOB_MAX keeps
 * DC_GLOB_MAX bytes in prefix and the rest in suffix, so exact names of up
 * to 2 * DC_GLOB_MAX bytes match exactly. An unused part matches anything.
 */
#ifndef DC_SHIELD_POLICY_H
#define DC_SHIELD_POLICY_H

#define DC_GLOB_MAX	32	/* bytes of a prefix or of a suffix */
#define DC_DEPTH	4	/* name and three folders: the deepest catalog name */
#define DC_AGENT_MAX	16
#define DC_TARGET_MAX	64

/* Operations a target covers. */
#define DC_OP_OPEN_WRITE	(1u << 0)	/* open for writing */
#define DC_OP_OPEN_READ		(1u << 1)	/* open for reading only */
#define DC_OP_TRUNCATE		(1u << 2)
#define DC_OP_RENAME		(1u << 3)	/* rename onto or away */
#define DC_OP_UNLINK		(1u << 4)
#define DC_OP_CREATE		(1u << 5)
#define DC_OP_LINK		(1u << 6)	/* a new hard link, either name */
#define DC_OP_SYMLINK		(1u << 7)	/* a symbolic link made at the name */

/*
 * Task labels. The agent process and its threads are the root, which no
 * target covers: the agent edits its own settings and its provider SDK reads
 * credentials in process. Every process it forks, and their children, are
 * descendants.
 */
#define DC_LABEL_ROOT	1
#define DC_LABEL_DESC	2

struct dc_glob {
	__u8	prefix[DC_GLOB_MAX];
	__u8	suffix[DC_GLOB_MAX];
	__u8	prefix_len;
	__u8	suffix_len;
	__u8	wildcard;	/* 1: prefix*suffix; 0: exactly prefix then suffix */
	__u8	used;		/* 0: the part matches anything */
};				/* 68 bytes */

struct dc_pattern {
	struct dc_glob	part[DC_DEPTH];
};				/* 272 bytes */

struct dc_agent {
	struct dc_pattern	exe;
	__u32			connector;	/* one bit per connector */
};				/* 276 bytes */

struct dc_target {
	struct dc_pattern	file;
	__u32			connectors;	/* agents whose descendants it covers */
	__u16			rule;		/* index into the build's rule table */
	__u16			ops;		/* DC_OP_* */
	__u8			enforce;	/* 1: refuse; 0: record a would-deny only */
	__u8			pad[3];
};				/* 284 bytes */

struct dc_shield_policy {
	__u32			version;	/* DC_POLICY_VERSION */
	__u32			nr_agents;
	__u32			nr_targets;
	__u32			pad;
	struct dc_agent		agents[DC_AGENT_MAX];
	struct dc_target	targets[DC_TARGET_MAX];
};				/* 16 + 16*276 + 64*284 = 22608 bytes */

#define DC_POLICY_VERSION	1

/* One record per process, rule and operation. */
struct dc_event_key {
	__u32	tgid;
	__u16	rule;
	__u16	op;
};				/* 8 bytes */

struct dc_event {
	__u64	count;
	__u64	first_ns;
	__u64	last_ns;
	__u32	pid;
	__u32	uid;
	__u8	enforced;	/* 1: refused; 0: would have been refused */
	__u8	pad[7];
	char	comm[16];
	char	target[2 * DC_GLOB_MAX];	/* the file name, cut at 63 bytes */
};				/* 120 bytes */

#endif
