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
#define DC_ANCHOR_MAX	128	/* agent files: one per planned (device, inode) */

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

/*
 * An agent file the plan resolved: an exec is an agent root only when the
 * executed file is one of these (same device and inode) and its names match
 * the agent's pattern. A copy, or a new file at a matching path, is a
 * different inode; a hard link of the planned file is the same file.
 */
struct dc_anchor {
	__u64	ino;		/* inode->i_ino */
	__u32	dev;		/* inode->i_sb->s_dev: major << 20 | minor */
	__u32	agent;		/* index into agents */
};				/* 16 bytes */

struct dc_shield_policy {
	__u32			version;	/* DC_POLICY_VERSION */
	__u32			nr_agents;
	__u32			nr_targets;
	__u32			nr_anchors;
	struct dc_agent		agents[DC_AGENT_MAX];
	struct dc_target	targets[DC_TARGET_MAX];
	struct dc_anchor	anchors[DC_ANCHOR_MAX];
};				/* 16 + 16*276 + 64*284 + 128*16 = 24656 bytes */

#define DC_POLICY_VERSION	2

/*
 * One record per process, rule and operation. The key {0, DC_RULE_DROPPED,
 * 0} is the drop record: its count is the matches that found no room.
 */
#define DC_RULE_DROPPED	65535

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

/*
 * Every offset and size the DefenseClaw encoder writes and the event decoder
 * (decoders/events.lua) reads. The build fails here when a field moves;
 * TestLayoutAssertsMatchTheEncoder and TestLayoutAssertsMatchTheDecoder read
 * these lines and the field declarations, so a reordered field also fails in
 * Go.
 */
_Static_assert(__builtin_offsetof(struct dc_glob, prefix) == 0, "dc_glob.prefix");
_Static_assert(__builtin_offsetof(struct dc_glob, suffix) == 32, "dc_glob.suffix");
_Static_assert(__builtin_offsetof(struct dc_glob, prefix_len) == 64, "dc_glob.prefix_len");
_Static_assert(__builtin_offsetof(struct dc_glob, suffix_len) == 65, "dc_glob.suffix_len");
_Static_assert(__builtin_offsetof(struct dc_glob, wildcard) == 66, "dc_glob.wildcard");
_Static_assert(__builtin_offsetof(struct dc_glob, used) == 67, "dc_glob.used");
_Static_assert(sizeof(struct dc_glob) == 68, "dc_glob");
_Static_assert(__builtin_offsetof(struct dc_pattern, part) == 0, "dc_pattern.part");
_Static_assert(sizeof(struct dc_pattern) == 272, "dc_pattern");
_Static_assert(__builtin_offsetof(struct dc_agent, exe) == 0, "dc_agent.exe");
_Static_assert(__builtin_offsetof(struct dc_agent, connector) == 272, "dc_agent.connector");
_Static_assert(sizeof(struct dc_agent) == 276, "dc_agent");
_Static_assert(__builtin_offsetof(struct dc_target, file) == 0, "dc_target.file");
_Static_assert(__builtin_offsetof(struct dc_target, connectors) == 272, "dc_target.connectors");
_Static_assert(__builtin_offsetof(struct dc_target, rule) == 276, "dc_target.rule");
_Static_assert(__builtin_offsetof(struct dc_target, ops) == 278, "dc_target.ops");
_Static_assert(__builtin_offsetof(struct dc_target, enforce) == 280, "dc_target.enforce");
_Static_assert(sizeof(struct dc_target) == 284, "dc_target");
_Static_assert(__builtin_offsetof(struct dc_anchor, ino) == 0, "dc_anchor.ino");
_Static_assert(__builtin_offsetof(struct dc_anchor, dev) == 8, "dc_anchor.dev");
_Static_assert(__builtin_offsetof(struct dc_anchor, agent) == 12, "dc_anchor.agent");
_Static_assert(sizeof(struct dc_anchor) == 16, "dc_anchor");
_Static_assert(__builtin_offsetof(struct dc_shield_policy, version) == 0, "dc_shield_policy.version");
_Static_assert(__builtin_offsetof(struct dc_shield_policy, nr_agents) == 4, "dc_shield_policy.nr_agents");
_Static_assert(__builtin_offsetof(struct dc_shield_policy, nr_targets) == 8, "dc_shield_policy.nr_targets");
_Static_assert(__builtin_offsetof(struct dc_shield_policy, nr_anchors) == 12, "dc_shield_policy.nr_anchors");
_Static_assert(__builtin_offsetof(struct dc_shield_policy, agents) == 16, "dc_shield_policy.agents");
_Static_assert(__builtin_offsetof(struct dc_shield_policy, targets) == 4432, "dc_shield_policy.targets");
_Static_assert(__builtin_offsetof(struct dc_shield_policy, anchors) == 22608, "dc_shield_policy.anchors");
_Static_assert(sizeof(struct dc_shield_policy) == 24656, "dc_shield_policy");
_Static_assert(__builtin_offsetof(struct dc_event_key, tgid) == 0, "dc_event_key.tgid");
_Static_assert(__builtin_offsetof(struct dc_event_key, rule) == 4, "dc_event_key.rule");
_Static_assert(__builtin_offsetof(struct dc_event_key, op) == 6, "dc_event_key.op");
_Static_assert(sizeof(struct dc_event_key) == 8, "dc_event_key");
_Static_assert(__builtin_offsetof(struct dc_event, count) == 0, "dc_event.count");
_Static_assert(__builtin_offsetof(struct dc_event, first_ns) == 8, "dc_event.first_ns");
_Static_assert(__builtin_offsetof(struct dc_event, last_ns) == 16, "dc_event.last_ns");
_Static_assert(__builtin_offsetof(struct dc_event, pid) == 24, "dc_event.pid");
_Static_assert(__builtin_offsetof(struct dc_event, uid) == 28, "dc_event.uid");
_Static_assert(__builtin_offsetof(struct dc_event, enforced) == 32, "dc_event.enforced");
_Static_assert(__builtin_offsetof(struct dc_event, comm) == 40, "dc_event.comm");
_Static_assert(__builtin_offsetof(struct dc_event, target) == 56, "dc_event.target");
_Static_assert(sizeof(struct dc_event) == 120, "dc_event");

#endif
