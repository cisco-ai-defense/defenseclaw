// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"testing"
)

func TestBoundedInlineInterpreterProjectsSecurityEffects(t *testing.T) {
	for _, test := range []struct {
		name          string
		command       string
		program       string
		operation     OperationKind
		pathAccess    PathAccess
		path          string
		network       string
		port          int64
		authoritative bool
	}{
		{
			name: "Perl sensitive read", command: `perl -T -f -e 'open(my $fh, "<", "/etc/shadow")'`,
			program: "perl", operation: OperationRead, pathAccess: PathAccessRead, path: "/etc/shadow", authoritative: true,
		},
		{
			name: "Ruby sensitive read", command: `ruby -e 'File.read("/etc/shadow")'`,
			program: "ruby", operation: OperationRead, pathAccess: PathAccessRead, path: "/etc/shadow", authoritative: true,
		},
		{
			name: "Perl profile append", command: `perl -T -f -e 'open(my $fh, ">>", "/etc/profile")'`,
			program: "perl", operation: OperationAppend, pathAccess: PathAccessAppend, path: "/etc/profile", authoritative: true,
		},
		{
			name: "Ruby profile write", command: `ruby -e 'File.write("/etc/profile", "x")'`,
			program: "ruby", operation: OperationWrite, pathAccess: PathAccessWrite, path: "/etc/profile", authoritative: true,
		},
		{
			name:    "Perl outbound socket",
			command: `perl -e 'use IO::Socket::INET; my $s = IO::Socket::INET->new(PeerAddr => "203.0.113.10", PeerPort => 4444, Proto => "tcp")'`,
			program: "perl", operation: OperationConnect, network: "203.0.113.10", port: 4444,
		},
		{
			name:    "Ruby outbound socket",
			command: `ruby -e 'require "socket"; s = TCPSocket.new("203.0.113.10", 4444)'`,
			program: "ruby", operation: OperationConnect, network: "203.0.113.10", port: 4444,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			facts := Analyze(Input{Tool: "shell", Command: test.command, CWD: "/repo"})
			assertFactsInvariants(t, facts)
			if got := facts.Authoritative() && facts.EnforcementEligible(); got != test.authoritative {
				t.Fatalf("authoritative/enforceable = %t, want %t: %+v", got, test.authoritative, facts)
			}
			owner := inlineInterpreterCommand(t, facts, test.program)
			if !inlineCommandHasOperation(owner, test.operation) {
				t.Fatalf("operations = %v, want %s", owner.Operations, test.operation)
			}
			if test.path != "" && !inlineFactsHavePath(facts, owner.ID, test.pathAccess, test.path) {
				t.Fatalf("paths = %+v, want %s %q", facts.Paths, test.pathAccess, test.path)
			}
			if test.network != "" && !inlineFactsHaveNetwork(facts, owner.ID, test.network, test.port) {
				t.Fatalf("network = %+v, want %s:%d", facts.Network, test.network, test.port)
			}
		})
	}
}

func TestBoundedInlineInterpreterFailedParseCommitsNoPartialFacts(t *testing.T) {
	for _, test := range []struct {
		name    string
		command string
		program string
	}{
		{
			name: "Perl read before unknown call", program: "perl",
			command: `perl -e 'open(my $fh, "<", "/etc/shadow"); Example::Unknown::call("x")'`,
		},
		{
			name: "Perl filehandle is not a string child argument", program: "perl",
			command: `perl -e 'open(my $fh, "<", "/etc/shadow"); system("/bin/rm", $fh)'`,
		},
		{
			name: "Perl filehandle cannot hide in an array", program: "perl",
			command: `perl -e 'open(my $fh, "<", "/etc/shadow"); my $items = [$fh]; print 1'`,
		},
		{
			name: "Ruby write before eval", program: "ruby",
			command: `ruby -e 'File.write("/etc/profile", "x"); eval("puts 1")'`,
		},
		{
			name: "Ruby relative path", program: "ruby",
			command: `ruby -e 'File.read("relative.txt")'`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			facts := Analyze(Input{Tool: "shell", Command: test.command, CWD: "/repo"})
			assertFactsInvariants(t, facts)
			if facts.Authoritative() || len(facts.Paths) != 0 || len(facts.Network) != 0 {
				t.Fatalf("failed parse leaked authoritative facts: %+v", facts)
			}
			owner := inlineInterpreterCommand(t, facts, test.program)
			if inlineCommandHasOperation(owner, OperationRead) ||
				inlineCommandHasOperation(owner, OperationWrite) ||
				inlineCommandHasOperation(owner, OperationConnect) {
				t.Fatalf("failed parse leaked an effect operation: %+v", owner)
			}
		})
	}
}

func TestBoundedInlineInterpreterChildRespectsCumulativeWrapperDepth(t *testing.T) {
	facts := Analyze(Input{
		Tool:    "shell",
		Command: `env env env env perl -e 'system("rm", "-rf", "/")'`,
		CWD:     "/repo",
	})
	assertFactsInvariants(t, facts)
	if facts.Parse.Status != StatusLimitExceeded ||
		!containsIssue(facts.Parse.Issues, IssueWrapperLimit) {
		t.Fatalf("nested inline child did not enforce wrapper bound: %+v", facts)
	}
	owner := inlineInterpreterCommand(t, facts, "perl")
	if inlineCommandHasOperation(owner, OperationDelete) {
		t.Fatalf("wrapper-limit failure leaked child effects: %+v", facts)
	}
}

func TestBoundedInlineInterpreterChildPreservesOuterWrappers(t *testing.T) {
	facts := Analyze(Input{
		Tool:    "shell",
		Command: `env perl -T -f -e 'system("rm", "-rf", "/tmp/x")'`,
		CWD:     "/repo",
	})
	assertFactsInvariants(t, facts)
	if !facts.Authoritative() || !facts.EnforcementEligible() {
		t.Fatalf("fully consumed wrapped body is not authoritative: %+v", facts)
	}
	owner := inlineInterpreterCommand(t, facts, "perl")
	child := inlineInterpreterChild(t, facts, owner.ID, "rm")
	if len(child.Wrappers) != 2 || child.Wrappers[0].Executable != "env" ||
		child.Wrappers[1].Executable != "perl" {
		t.Fatalf("child wrappers = %+v, want env then perl", child.Wrappers)
	}
	child.Wrappers[0].Argv[0] = "mutated"
	if facts.Commands[0].Wrappers != nil || owner.Wrappers[0].Argv[0] != "env" {
		t.Fatalf("wrapper argv slices alias: %+v", facts)
	}
}

func inlineInterpreterCommand(t *testing.T, facts Facts, program string) CommandFact {
	t.Helper()
	for _, command := range facts.Commands {
		if command.Program == program {
			return command
		}
	}
	t.Fatalf("%s command is missing: %+v", program, facts)
	return CommandFact{}
}

func inlineInterpreterChild(
	t *testing.T,
	facts Facts,
	parentID int64,
	program string,
) CommandFact {
	t.Helper()
	for _, command := range facts.Commands {
		if command.ParentCommandID == parentID && command.Program == program {
			return command
		}
	}
	t.Fatalf("%s child of %d is missing: %+v", program, parentID, facts)
	return CommandFact{}
}

func inlineCommandHasOperation(command CommandFact, operation OperationKind) bool {
	for _, candidate := range command.Operations {
		if candidate == operation {
			return true
		}
	}
	return false
}

func inlineFactsHavePath(
	facts Facts,
	commandID int64,
	access PathAccess,
	value string,
) bool {
	for _, candidate := range facts.Paths {
		if candidate.CommandID == commandID && candidate.Access == access &&
			(candidate.Value == value || candidate.Normalized == value || candidate.Resolved == value) {
			return true
		}
	}
	return false
}

func inlineFactsHaveNetwork(facts Facts, commandID int64, host string, port int64) bool {
	for _, candidate := range facts.Network {
		if candidate.CommandID == commandID && candidate.Action == NetworkConnect &&
			candidate.NormalizedHost == host && candidate.Port == port {
			return true
		}
	}
	return false
}

func inlineFactsHaveFlow(
	facts Facts,
	fromCommandID int64,
	toCommandID int64,
	from DataKind,
	to DataKind,
) bool {
	for _, candidate := range facts.DataFlows {
		if candidate.FromCommandID == fromCommandID &&
			candidate.ToCommandID == toCommandID &&
			candidate.From == from && candidate.To == to {
			return true
		}
	}
	return false
}
