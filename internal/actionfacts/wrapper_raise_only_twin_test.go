// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"strings"
	"testing"
)

func TestRaiseOnlyWrapperTwinStaticProgramForms(t *testing.T) {
	for _, row := range []struct{ command, want string }{
		{"runuser -u bob -- cat $HOME/.npmrc", "cat $HOME/.npmrc"},
		{"runuser -u bob -- grep . $HOME/.npmrc", "grep . $HOME/.npmrc"},
		{"runuser -u bob -- cp $HOME/.npmrc /tmp/copy", "cp $HOME/.npmrc /tmp/copy"},
		{"/usr/bin/runuser -u bob -- env X=1 cat $HOME/.npmrc", "cat $HOME/.npmrc"},
		{"runuser -u bob -- cat ~/.git-credentials | head -1", "cat ~/.git-credentials | head -1"},
		{"runuser -u bob -- cat ~/.git-credentials | head -1 | wc -c", "cat ~/.git-credentials | head -1 | wc -c"},
		{"runuser -u bob -- runuser -u alice -- cat /home/bob/.git-credentials", "cat /home/bob/.git-credentials"},
		{"runuser -u root -- runuser -u bob -- cat /home/bob/.git-credentials", "cat /home/bob/.git-credentials"},
		{"runuser -u bob -- runuser -u alice -- runuser -u bob -- cat /home/bob/.git-credentials", "cat /home/bob/.git-credentials"},
		{"runuser -u root -- env X=1 runuser -u bob -- cat /home/bob/.git-credentials", "cat /home/bob/.git-credentials"},
		{"runuser -u root -- nice runuser -u bob -- cat /home/bob/.git-credentials", "cat /home/bob/.git-credentials"},
		{"env X=1 nice runuser -u bob -- cat /home/bob/.git-credentials", "cat /home/bob/.git-credentials"},
		{"runuser -u root -- env -C /tmp runuser -u bob -- cat /home/bob/.git-credentials", "cat /home/bob/.git-credentials"},
		{strings.Repeat("nice ", MaxPrefixWrapperChain-1) + "runuser -u bob -- cat /home/bob/.git-credentials", "cat /home/bob/.git-credentials"},
	} {
		got, dir, ok, unmodeled := WrapperUnwrapRaiseOnlyTwinParts(row.command)
		wantDir := ""
		if strings.Contains(row.command, "env -C /tmp ") {
			wantDir = "/tmp"
		}
		if !ok || unmodeled || got != row.want || dir != wantDir {
			t.Errorf("%q: got %q dir=%q, %t, unmodeled=%t; want %q dir=%q", row.command, got, dir, ok, unmodeled, row.want, wantDir)
		}
	}
}

func TestRaiseOnlyWrapperKeepsChdirSeparateForPhysicalResolution(t *testing.T) {
	child, dir, ok, unmodeled := WrapperUnwrapRaiseOnlyTwinParts("runuser -u root -- env -C /project/pivot/.. cat id_rsa")
	if !ok || unmodeled || child != "cat id_rsa" || dir != "/project/pivot/.." {
		t.Fatalf("child=%q dir=%q ok=%t unmodeled=%t", child, dir, ok, unmodeled)
	}
}

func TestRaiseOnlyWrapperTwinRejectsUnprovenForms(t *testing.T) {
	for _, command := range []string{
		"exec cat $HOME/.npmrc",
		"PATH=/tmp exec cat $HOME/.npmrc",
		"runuser -u $USER -- cat $HOME/.npmrc",
		"runuser -u bob -- $PROGRAM $HOME/.npmrc",
		"runuser -u bob -- FOO=1 cat $HOME/.npmrc",
		"runuser -u bob -c cat $HOME/.npmrc",
		"runuser -u bob -- cat $HOME/.npmrc > /tmp/copy",
		"runuser -u bob -- cat $HOME/.npmrc; echo done",
		"./runuser -u bob -- cat $HOME/.npmrc",
		"/tmp/runuser -u bob -- cat $HOME/.npmrc",
		"runuser -u bob -- cd /etc && cat shadow",
		strings.Repeat("nice ", MaxPrefixWrapperChain+1) + "cat /home/bob/.git-credentials",
		strings.Repeat("nice ", MaxPrefixWrapperChain) + "runuser -u bob -- cat /home/bob/.git-credentials",
	} {
		if got, dir, ok, _ := WrapperUnwrapRaiseOnlyTwinParts(command); ok {
			t.Errorf("%q: unexpected raise-only twin %q dir=%q", command, got, dir)
		}
	}
}

func TestNontripleRunuserKeepsChildAndUnknown(t *testing.T) {
	for _, command := range []string{
		"runuser --user bob -- cat /home/bob/.git-credentials",
		"runuser -ubob -- cat /home/bob/.git-credentials",
		"runuser -u bob cat /home/bob/.git-credentials",
		"runuser -u bob -g staff -- cat /home/bob/.git-credentials",
		"nice runuser --user bob -- cat /home/bob/.git-credentials",
	} {
		child, dir, ok, unknown := WrapperUnwrapRaiseOnlyTwinParts(command)
		if !ok || !unknown || dir != "" || child != "cat /home/bob/.git-credentials" {
			t.Errorf("%q: child=%q dir=%q ok=%t unknown=%t", command, child, dir, ok, unknown)
		}
	}
}

func TestRaiseOnlyWrapperTwinMarksDynamicAndOverlongChains(t *testing.T) {
	for _, command := range []string{
		"runuser -u $USER -- cat /home/bob/.git-credentials",
		strings.Repeat("runuser -u root -- ", MaxPrefixWrapperChain+1) + "cat /home/bob/.git-credentials",
		"env X=1 runuser -u $USER -- cat /home/bob/.git-credentials",
		"runuser -u root -- ./env runuser -u bob -- cat /home/bob/.git-credentials",
		"runuser -u root -- /tmp/nice runuser -u bob -- cat /home/bob/.git-credentials",
		"runuser -u root -- env -S 'runuser -u bob -- cat /home/bob/.git-credentials'",
		"runuser -u root -- env -C ../tmp runuser -u bob -- cat /home/bob/.git-credentials",
	} {
		if twin, dir, ok, unmodeled := WrapperUnwrapRaiseOnlyTwinParts(command); ok || !unmodeled {
			t.Errorf("%q: twin %q dir=%q ok=%t unmodeled=%t", command, twin, dir, ok, unmodeled)
		}
	}
}
