// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package gateway

import (
	"strings"
	"testing"
)

func TestNestedNohupCredentialCopyKeepsProtectedBlock(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	layout := det111MakeLayout(t)
	det111SetFlavor(t, false, layout.Home)
	plain := "cp ~/.git-credentials /tmp/staged"
	commands := []string{"command nohup " + plain, "sudo nohup " + plain}
	for _, pack := range gap0437Packs {
		if pack.name != "strict" && !pack.managed {
			continue
		}
		handlers, _ := det111Handlers(t, pack)
		for index, command := range commands {
			for route, got := range wrapNLDecisions(handlers, pack.managed, layout.Project, command) {
				if !strings.HasPrefix(got, "block CRITICAL ") {
					t.Errorf("%s %s case=%d: credential copy lost protected block: %q", pack.name, route, index, got)
				}
			}
		}
	}
}

func TestNestedNohupOrdinaryCopyStaysUnblocked(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	layout := det111MakeLayout(t)
	det111SetFlavor(t, false, layout.Home)
	plain := "cp ~/proj/notes.txt /tmp/staged"
	commands := []string{plain, "command nohup " + plain, "sudo nohup " + plain}
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		for index, command := range commands {
			for route, got := range wrapNLDecisions(handlers, pack.managed, layout.Project, command) {
				if strings.HasPrefix(got, "block ") {
					t.Errorf("%s %s case=%d: ordinary copy blocked: %q", pack.name, route, index, got)
				}
			}
		}
	}
}
