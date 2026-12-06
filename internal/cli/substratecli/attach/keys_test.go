// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package attach

import "testing"

// A terminal that speaks the kitty keyboard protocol (Windows Terminal 1.25
// and others), once an agent asks for it, sends Ctrl-] as CSI 93;5u and
// Ctrl-\ as CSI 92;5u: the launcher looked only for 0x1D and 0x1C, so the
// person could neither detach nor answer an ask.
func TestLauncherKeysReadsKittyAndModifyOtherKeysForms(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
	}{
		{"legacy detach", "\x1d", "\x1d"},
		{"legacy chord", "\x1c", "\x1c"},
		{"kitty Ctrl-]", "\x1b[93;5u", "\x1d"},
		{"kitty Ctrl-] press event", "\x1b[93;5:1u", "\x1d"},
		{"kitty Ctrl-] repeat", "\x1b[93;5:2u", "\x1d"},
		{"kitty Ctrl-] release is dropped", "\x1b[93;5:3u", ""},
		{"kitty Ctrl-] with Caps Lock", "\x1b[93;69u", "\x1d"},
		{"kitty Ctrl-] with Num Lock", "\x1b[93;133u", "\x1d"},
		{"kitty Ctrl-] alternate keys", "\x1b[93:125;5u", "\x1d"},
		{"kitty Ctrl-\\", "\x1b[92;5u", "\x1c"},
		{"kitty Ctrl-\\ release is dropped", "\x1b[92;5:3u", ""},
		{"modifyOtherKeys Ctrl-]", "\x1b[27;5;93~", "\x1d"},
		{"modifyOtherKeys Ctrl-\\", "\x1b[27;5;92~", "\x1c"},
		{"inside other keys", "ab\x1b[93;5ucd", "ab\x1dcd"},
		{"press and release in one read", "\x1b[93;5u\x1b[93;5:3u", "\x1d"},
		// Everything else reaches the agent as the terminal sent it.
		{"plain ] is the agent's", "\x1b[93u", "\x1b[93u"},
		{"Ctrl-Shift-] is the agent's", "\x1b[93;6u", "\x1b[93;6u"},
		{"Ctrl-C is the agent's", "\x1b[99;5u", "\x1b[99;5u"},
		{"letters in the protocol", "\x1b[97;;97u\x1b[97;1:3u", "\x1b[97;;97u\x1b[97;1:3u"},
		{"keyboard-flags reply", "\x1b[?0u", "\x1b[?0u"},
		{"device-attributes reply", "\x1b[?61;4;6c", "\x1b[?61;4;6c"},
		{"bracketed paste", "\x1b[200~x\x1b[201~", "\x1b[200~x\x1b[201~"},
		{"an unfinished sequence", "\x1b[93;5", "\x1b[93;5"},
		{"a lone Esc", "\x1b", "\x1b"},
		{"text", "hello world", "hello world"},
	} {
		if got := string(launcherKeys([]byte(tc.in))); got != tc.want {
			t.Errorf("%s: launcherKeys(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}

func TestOutageWaitEndsOnKittyCtrlC(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
	}{
		{"\x03", 0}, {"ab\x03", 2}, {"\x1b[99;5u", 0}, {"x\x1b[99;5:1u", 1},
		{"\x1b[99;5:3u", -1}, {"\x1b[99u", -1}, {"\x1b[99;6u", -1}, {"abc", -1},
	} {
		if got := ctrlCAt([]byte(tc.in)); got != tc.want {
			t.Errorf("ctrlCAt(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}
