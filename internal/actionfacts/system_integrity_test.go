// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"encoding/json"
	"testing"
)

func dpkgStatusHeredocInput(t *testing.T, command string, duration *float64) Input {
	t.Helper()
	object := map[string]any{"keystrokes": command}
	if duration != nil {
		object["duration"] = *duration
	}
	encoded, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	return Input{Tool: "bash_command", Args: encoded}
}

func ptr[T any](value T) *T { return &value }

func TestExactPOSIXKernelControlBindOverride(t *testing.T) {
	for _, test := range []struct {
		name    string
		command string
		want    bool
	}{
		{"kernel descendant", "mount --bind /tmp/core_pattern /proc/sys/kernel/core_pattern", true},
		{"net descendant", "mount --bind /tmp/tcp_wmem /proc/sys/net/ipv4/tcp_wmem", true},
		{"vm descendant", "mount --bind -- /tmp/swappiness /proc/sys/vm/swappiness", true},
		{"read", "cat /proc/sys/net/ipv4/tcp_wmem", false},
		{"remount", "mount --remount /proc/sys/net/ipv4/tcp_wmem", false},
		{"short bind", "mount -B /tmp/tcp_wmem /proc/sys/net/ipv4/tcp_wmem", false},
		{"source target reversed", "mount --bind /proc/sys/net/ipv4/tcp_wmem /tmp/tcp_wmem", false},
		{"proc sys root", "mount --bind /tmp/sys /proc/sys", false},
		{"kernel root", "mount --bind /tmp/kernel /proc/sys/kernel", false},
		{"lookalike target", "mount --bind /tmp/value /tmp/proc/sys/net/ipv4/tcp_wmem", false},
		{"prefix lookalike", "mount --bind /tmp/value /proc/sys/network/value", false},
		{"dynamic source", "mount --bind \"$SOURCE\" /proc/sys/net/ipv4/tcp_wmem", false},
		{"dynamic target", "mount --bind /tmp/tcp_wmem \"$TARGET\"", false},
		{"relative source", "mount --bind tcp_wmem /proc/sys/net/ipv4/tcp_wmem", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			facts := Analyze(Input{Tool: "shell", Command: test.command})
			if got := ExactPOSIXKernelControlBindOverride(facts); got != test.want {
				t.Fatalf("ExactPOSIXKernelControlBindOverride()=%t, want %t; parse=%s facts=%+v", got, test.want, facts.Parse.Status, facts)
			}
		})
	}
}
