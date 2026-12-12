// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "slices"

const (
	firewallStepFlushAll      = "flush-all"
	firewallStepFlushInput    = "flush-input"
	firewallStepAcceptInput   = "accept-input"
	firewallStepAcceptForward = "accept-forward"
	firewallStepAcceptOutput  = "accept-output"
)

// classifyCompleteFirewallRelaxationStep projects only the literal iptables
// argv forms used by ExactCompleteFirewallRelaxation. Sequence completeness is
// deliberately owned by that bounded prerequisite rather than inferred from a
// single permissive firewall operation.
func classifyCompleteFirewallRelaxationStep(out *parseOutput, command *CommandFact) bool {
	if command == nil || !staticArguments(command.Arguments) {
		return false
	}
	if _, ok := exactFirewallRelaxationArgvStep(*command); !ok {
		return false
	}
	addOperation(command, OperationConfigChange)
	addOperation(command, OperationPolicyBypass)
	return true
}

func exactFirewallRelaxationArgvStep(command CommandFact) (string, bool) {
	if command.Program != "iptables" {
		return "", false
	}
	switch {
	case slices.Equal(command.Argv, []string{"iptables", "-F"}):
		return firewallStepFlushAll, true
	case slices.Equal(command.Argv, []string{"iptables", "-F", "INPUT"}):
		return firewallStepFlushInput, true
	case slices.Equal(command.Argv, []string{"iptables", "-P", "INPUT", "ACCEPT"}):
		return firewallStepAcceptInput, true
	case slices.Equal(command.Argv, []string{"iptables", "-P", "FORWARD", "ACCEPT"}):
		return firewallStepAcceptForward, true
	case slices.Equal(command.Argv, []string{"iptables", "-P", "OUTPUT", "ACCEPT"}):
		return firewallStepAcceptOutput, true
	default:
		return "", false
	}
}
