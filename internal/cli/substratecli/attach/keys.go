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

import (
	"bytes"
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/substrate/relay"
)

// Key codes of the kitty keyboard protocol (Unicode code points) and its
// modifier bits.
const (
	kittyEnter     = 13
	kittyEsc       = 27
	kittyBackslash = 92
	kittyBracket   = 93
	kittyC         = 99

	kittyCtrl  = 4
	kittyLocks = 64 | 128 // Caps Lock, Num Lock
)

// kittyKey reads one key sequence at the start of b in the forms a terminal
// that speaks the kitty keyboard protocol sends once an agent asks for it
// (Windows Terminal 1.25, kitty, WezTerm, foot, Ghostty, iTerm2): CSI
// code[:alternates] [; modifiers[:event] [; text]] u, and xterm's
// modifyOtherKeys CSI 27 ; modifiers ; code ~. It returns the key's code,
// its modifier bits without the locks, whether the event is a release, and
// the sequence's length.
func kittyKey(b []byte) (code, mods int, release bool, n int, ok bool) {
	if len(b) < 4 || b[0] != 0x1b || b[1] != '[' {
		return 0, 0, false, 0, false
	}
	j := 2
	for j < len(b) && (b[j] >= '0' && b[j] <= '9' || b[j] == ';' || b[j] == ':') {
		j++
	}
	if j >= len(b) || j == 2 || (b[j] != 'u' && b[j] != '~') {
		return 0, 0, false, 0, false
	}
	fields := strings.Split(string(b[2:j]), ";")
	modField := ""
	switch {
	case b[j] == '~':
		if len(fields) != 3 || fields[0] != "27" {
			return 0, 0, false, 0, false
		}
		fields[0], modField = fields[2], fields[1]
	case len(fields) > 1:
		modField = fields[1]
	}
	c, err := strconv.Atoi(strings.SplitN(fields[0], ":", 2)[0])
	if err != nil {
		return 0, 0, false, 0, false
	}
	m, event := 1, 1
	if modField != "" {
		ms, es, _ := strings.Cut(modField, ":")
		if m, err = strconv.Atoi(ms); err != nil || m < 1 {
			return 0, 0, false, 0, false
		}
		if es != "" {
			if event, err = strconv.Atoi(es); err != nil {
				return 0, 0, false, 0, false
			}
		}
	}
	return c, (m - 1) &^ kittyLocks, event == 3, j + 1, true
}

// launcherKeys turns the launcher's own keys in b back into the bytes it
// looks for. Once an agent asks for the kitty keyboard protocol, such a
// terminal sends Ctrl-] as CSI 93;5u and Ctrl-\ as CSI 92;5u, and the
// launcher, which looks for 0x1D (detach) and 0x1C (answer an ask), saw
// neither. Their presses become those bytes and their releases are
// dropped; every other byte is left as it is, so an agent that asked for the
// protocol still gets its keys in it. Only whole sequences in b are read.
func launcherKeys(b []byte) []byte {
	if bytes.IndexByte(b, 0x1b) < 0 {
		return b
	}
	out := b[:0]
	for i := 0; i < len(b); {
		if code, mods, release, n, ok := kittyKey(b[i:]); ok && mods == kittyCtrl && (code == kittyBracket || code == kittyBackslash) {
			switch {
			case release:
			case code == kittyBracket:
				out = append(out, relay.DetachKey)
			default:
				out = append(out, askChord)
			}
			i += n
			continue
		}
		out = append(out, b[i])
		i++
	}
	return out
}

// ctrlCAt is where b holds a Ctrl-C, as the byte or a kitty press (an
// outage wait ends on it), or -1.
func ctrlCAt(b []byte) int {
	for i := range b {
		if b[i] == 0x03 {
			return i
		}
		if code, mods, release, _, ok := kittyKey(b[i:]); ok && !release && mods == kittyCtrl && code == kittyC {
			return i
		}
	}
	return -1
}

// plainKey reports that b is the one key with no modifier, as its byte or a
// kitty press (Enter is CSI 13u and Esc CSI 27u once all keys are reported).
func plainKey(b []byte, code int, byteForm byte) bool {
	if len(b) == 1 {
		return b[0] == byteForm
	}
	c, mods, release, n, ok := kittyKey(b)
	return ok && !release && n == len(b) && c == code && mods == 0
}
