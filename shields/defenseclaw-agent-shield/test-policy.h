/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright 2026 Cisco Systems, Inc. and its affiliates
 *
 * The fixed policy of a live-lane build (DC_SHIELD_TEST_POLICY): agent =
 * an exec of agentbin/fakeagent (connector bit 1); targets = the hook
 * configuration file .claude/settings.json (every write-side operation,
 * enforce) and .aws/credentials (every open, observe only). Never used by a
 * customer build, whose policy the DefenseClaw generator writes.
 */
#define DC_TEST_GLOB(s) { .prefix = s, .prefix_len = sizeof(s) - 1, .used = 1 }

const volatile struct dc_shield_policy dc_policy = {
	.version = DC_POLICY_VERSION,
	.nr_agents = 1,
	.nr_targets = 2,
	.agents = {
		{ .exe = { .part = { DC_TEST_GLOB("fakeagent"), DC_TEST_GLOB("agentbin") } }, .connector = 1 },
	},
	.targets = {
		{
			.file = { .part = { DC_TEST_GLOB("settings.json"), DC_TEST_GLOB(".claude") } },
			.connectors = 1, .rule = 0, .enforce = 1,
			.ops = DC_OP_OPEN_WRITE | DC_OP_TRUNCATE | DC_OP_RENAME | DC_OP_UNLINK |
			       DC_OP_CREATE | DC_OP_LINK | DC_OP_SYMLINK,
		},
		{
			.file = { .part = { DC_TEST_GLOB("credentials"), DC_TEST_GLOB(".aws") } },
			.connectors = 1, .rule = 1, .enforce = 0,
			.ops = DC_OP_OPEN_READ | DC_OP_OPEN_WRITE,
		},
	},
};
