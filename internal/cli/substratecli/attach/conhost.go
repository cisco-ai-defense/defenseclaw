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
	"sync/atomic"
	"unicode/utf8"
)

// Console input mode bits (wincon.h), here so the mode rules are tested on
// every platform.
const (
	consoleMouseInput    = 0x0010 // ENABLE_MOUSE_INPUT
	consoleQuickEdit     = 0x0040 // ENABLE_QUICK_EDIT_MODE
	consoleExtendedFlags = 0x0080 // ENABLE_EXTENDED_FLAGS
)

// kittyV is the kitty keyboard protocol's code for the v key.
const kittyV = 118

// ctrlV is the byte a console in VT input mode sends for Ctrl+V.
const ctrlV = 0x16

// conhost is what the launcher does on the classic Windows console window
// (conhost.exe), and only there. In VT input mode (raw mode) conhost turns
// its own Ctrl+V and Shift+Insert paste off and sends Ctrl+V on as the byte
// 0x16, and once the agent turns on mouse tracking, right-click goes to the
// agent instead of conhost's quick-edit paste. Windows Terminal, VS Code and
// ssh (a pseudo console) paste themselves and get none of this.
type conhost struct {
	// quickEdit: the console had quick edit on (mouse select, right-click
	// copy and paste). The agent's mouse tracking requests are then kept from
	// the console, so the mouse stays conhost's, as the person set it up.
	quickEdit bool
	// clipboard reads the clipboard's text (CF_UNICODETEXT).
	clipboard func() (string, bool)
	// bracketed: the agent turned bracketed paste on (CSI ? 2004 h).
	bracketed atomic.Bool
	// ateV: a kitty Ctrl+V press became a paste, so its release is dropped
	// too (the keyboard reader's goroutine only).
	ateV bool
}

// conhostRawMode is the console input mode raw mode uses on conhost: the
// mode x/term's MakeRaw set without mouse input, so the console keeps the
// mouse. Quick edit and the extended flags stay as they were read: with
// ENABLE_EXTENDED_FLAGS set the quick-edit bit is applied as it is (the
// person's setting); without it SetConsoleMode leaves quick edit alone.
func conhostRawMode(mode uint32) uint32 {
	return mode &^ consoleMouseInput
}

// mouseModes are the DEC private modes that make a terminal report the
// mouse (X10, normal, highlight, button-event, any-event tracking) or pick
// how it reports it (UTF-8, SGR, urxvt, SGR pixels).
var mouseModes = map[int]bool{
	9: true, 1000: true, 1001: true, 1002: true, 1003: true,
	1005: true, 1006: true, 1015: true, 1016: true,
}

// output follows the agent's screen (already through safetext.Stream, so
// every escape sequence is whole): it notes bracketed paste on and off and,
// with quick edit on, drops the mouse tracking modes from DECSET, so a
// right-click stays conhost's paste. Everything else passes unchanged.
func (c *conhost) output(b []byte) []byte {
	if c == nil || bytes.IndexByte(b, 0x1b) < 0 {
		return b
	}
	var out []byte
	changed, last := false, 0
	for i := 0; i < len(b); i++ {
		if b[i] != 0x1b || i+1 >= len(b) {
			continue
		}
		if b[i+1] == 'c' { // RIS: every mode back to its default
			c.bracketed.Store(false)
			continue
		}
		if b[i+1] != '[' || i+2 >= len(b) || b[i+2] != '?' {
			continue
		}
		j := i + 3
		for j < len(b) && (b[j] >= '0' && b[j] <= '9' || b[j] == ';') {
			j++
		}
		if j >= len(b) || (b[j] != 'h' && b[j] != 'l') {
			continue
		}
		set := b[j] == 'h'
		parts := strings.Split(string(b[i+3:j]), ";")
		keep := parts[:0]
		for _, p := range parts {
			mode, parseErr := strconv.Atoi(p)
			if parseErr == nil && mode == 2004 {
				c.bracketed.Store(set)
			}
			if parseErr == nil && set && c.quickEdit && mouseModes[mode] {
				continue
			}
			keep = append(keep, p)
		}
		if len(keep) == len(parts) {
			i = j
			continue
		}
		out = append(out, b[last:i]...)
		if len(keep) > 0 {
			out = append(out, "\x1b[?"...)
			out = append(out, strings.Join(keep, ";")...)
			out = append(out, b[j])
		}
		changed, last, i = true, j+1, j
	}
	if !changed {
		return b
	}
	return append(out, b[last:]...)
}

// pasteOff notes bracketed paste off: a connection starts and ends with the
// agent's modes off (modesOff).
func (c *conhost) pasteOff() {
	if c != nil {
		c.bracketed.Store(false)
	}
}

// pasteKeys turns Ctrl+V in a keyboard read into a paste of the
// clipboard's text, as Windows Terminal does: the byte 0x16, or a kitty
// press of Ctrl+V. With no text on the clipboard the key goes on as it
// came (an agent may read Ctrl+V as an image paste).
func (c *conhost) pasteKeys(b []byte) []byte {
	if c == nil || c.clipboard == nil || (bytes.IndexByte(b, ctrlV) < 0 && bytes.IndexByte(b, 0x1b) < 0) {
		return b
	}
	var out []byte
	changed, last := false, 0
	for i := 0; i < len(b); {
		n, press := 0, false
		if b[i] == ctrlV {
			n, press = 1, true
		} else if code, mods, release, m, ok := kittyKey(b[i:]); ok && code == kittyV && mods == kittyCtrl {
			n, press = m, !release
			if release && !c.ateV {
				n = 0
			}
			if release {
				c.ateV = false
			}
		}
		if n == 0 {
			i++
			continue
		}
		var text []byte
		if press {
			if text = c.paste(); text == nil {
				i += n
				continue
			}
			c.ateV = b[i] != ctrlV
		}
		out = append(out, b[last:i]...)
		out = append(out, text...)
		i += n
		changed, last = true, i
	}
	if !changed {
		return b
	}
	return append(out, b[last:]...)
}

// paste is the clipboard's text as the agent gets it, or nil when there is
// none.
func (c *conhost) paste() []byte {
	s, ok := c.clipboard()
	if !ok {
		return nil
	}
	return pasteText(s, c.bracketed.Load())
}

// pasteText is s as a terminal pastes it: line ends as Enter (CR LF and LF
// become CR), and without the controls a paste must not carry (C0 but tab
// and CR, DEL, C1). ESC goes too, so the text cannot end a bracketed paste
// early or send a key sequence, and the launcher's own keys (Ctrl-], Ctrl-\,
// Ctrl-C) cannot come from the clipboard. With bracketed set (the agent
// asked for it) the text is wrapped in CSI 200~ and CSI 201~. Text with
// nothing left is nil.
func pasteText(s string, bracketed bool) []byte {
	s = strings.ReplaceAll(s, "\r\n", "\r")
	body := make([]byte, 0, len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			r = '\r'
		case r == '\t' || r == '\r':
		case r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f:
			continue
		}
		body = utf8.AppendRune(body, r)
	}
	if len(body) == 0 {
		return nil
	}
	if !bracketed {
		return body
	}
	out := make([]byte, 0, len(body)+12)
	out = append(out, "\x1b[200~"...)
	out = append(out, body...)
	return append(out, "\x1b[201~"...)
}
