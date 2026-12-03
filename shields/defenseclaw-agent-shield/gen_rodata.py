#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
# Copyright 2026 Cisco Systems, Inc. and its affiliates
"""Rodata generator of the DefenseClaw agent shield (Beefile [[upatches.rodata]]).

The input is the policy DefenseClaw already encoded for this host
(dc_policy.bin, written by DefenseClaw from the kernel control catalog and
the host's agent installs). This program only checks it and copies it:
there is one encoder, DefenseClaw's, and it is pinned to policy.h by tests.
"""

import argparse
import struct
import sys
from pathlib import Path

SIZE = 24656  # sizeof(struct dc_shield_policy)
VERSION = 2  # DC_POLICY_VERSION
AGENT_MAX, TARGET_MAX, ANCHOR_MAX = 16, 64, 128


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--symbol", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.symbol != "dc_policy":
        sys.exit(f"gen_rodata.py: unknown symbol {args.symbol!r}; this package has dc_policy only")
    data = args.input.read_bytes()
    if len(data) != SIZE:
        sys.exit(f"gen_rodata.py: {args.input} has {len(data)} bytes; the shield's policy has {SIZE}")
    version, agents, targets, anchors = struct.unpack_from("<IIII", data)
    if version != VERSION:
        sys.exit(f"gen_rodata.py: policy version {version}; this shield reads version {VERSION}")
    if agents > AGENT_MAX or targets > TARGET_MAX or anchors > ANCHOR_MAX:
        sys.exit(
            f"gen_rodata.py: {agents} agents / {targets} targets / {anchors} agent files exceed"
            f" {AGENT_MAX} / {TARGET_MAX} / {ANCHOR_MAX}"
        )
    if agents == 0 or targets == 0 or anchors == 0:
        sys.exit("gen_rodata.py: the policy names no agent, no agent file or no target; it would protect nothing")
    args.output.write_bytes(data)


if __name__ == "__main__":
    main()
