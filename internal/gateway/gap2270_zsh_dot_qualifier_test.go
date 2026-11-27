// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import "testing"

// TestGAP2270ZshDotQualifierGuestNotWeaker is rel-1-0-10:GAP-2270: in zsh a
// (D) glob qualifier makes the * before it match a leading dot, so a delete
// of *(D) in the home reaches .ssh: the guest reads it as the laptop does
// (dotglob for the home-delete rule), never weaker.
func TestGAP2270ZshDotQualifierGuestNotWeaker(t *testing.T) {
	w := newDotglobGuestWords()
	qual := "*" + "(" + "D" + ")"
	forms := map[string]dotglobGuestRow{
		"zsh-c-and":  {"zsh -c " + w.sq + w.home + " && rm -rf " + qual + w.sq, 0},
		"zsh-c-semi": {"zsh -c " + w.sq + w.home + "; rm -rf " + qual + w.sq, 0},
	}
	benign := map[string]string{
		"zsh-c-build": "zsh -c " + w.sq + "rm -rf ./build/" + qual + w.sq,
	}
	dotglobGuestRows(t, forms, benign)
}
