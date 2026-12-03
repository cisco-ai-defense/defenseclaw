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
	"os"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/substrate/relay"
)

// x/term's MakeRaw on Windows: line, echo and processed input off, VT
// input on.
func makeRawMode(mode uint32) uint32 {
	return mode&^(0x0001|0x0002|0x0004) | 0x0200
}

// On conhost, raw mode leaves mouse input off and quick edit as it was,
// with the extended flags kept so the quick-edit bit is applied as read.
func TestConhostRawModeBits(t *testing.T) {
	for _, tc := range []struct {
		name       string
		before     uint32
		wantRaw    uint32
		quickAfter bool
	}{
		// conhost's default: processed, line, echo, mouse, insert, quick
		// edit, extended flags, auto position.
		{"default", 0x01F7, 0x03E0, true},
		{"quick edit off", 0x01B7, 0x03A0, false},
		{"no mouse input", 0x01E7, 0x03E0, true},
	} {
		raw := makeRawMode(tc.before)
		got := conhostRawMode(raw)
		if got != tc.wantRaw {
			t.Errorf("%s: raw mode %#x, want %#x", tc.name, got, tc.wantRaw)
		}
		if got&consoleMouseInput != 0 {
			t.Errorf("%s: mouse input left on (%#x)", tc.name, got)
		}
		if got&consoleExtendedFlags == 0 {
			t.Errorf("%s: extended flags dropped (%#x): quick edit would not be applied", tc.name, got)
		}
		if (got&consoleQuickEdit != 0) != tc.quickAfter {
			t.Errorf("%s: quick edit %v, want %v as the person had it", tc.name, got&consoleQuickEdit != 0, tc.quickAfter)
		}
	}
	// Without the extended flags SetConsoleMode leaves quick edit alone;
	// they are not added.
	if got := conhostRawMode(makeRawMode(0x0017)); got != 0x0200 {
		t.Errorf("no extended flags: %#x, want 0x200", got)
	}
}

// Off conhost (Windows Terminal, VS Code, ssh, unix terminals) there is no
// conhost handling: the screen and the keys pass unchanged.
func TestNoConhostLeavesScreenAndKeys(t *testing.T) {
	var nilHost *conhost
	out := []byte("\x1b[?1000;1006h\x1b[?2004hhi")
	if got := nilHost.output(append([]byte(nil), out...)); !bytes.Equal(got, out) {
		t.Fatalf("output changed off conhost: %q", got)
	}
	keys := []byte{'a', ctrlV, 'b'}
	if got := nilHost.pasteKeys(append([]byte(nil), keys...)); !bytes.Equal(got, keys) {
		t.Fatalf("keys changed off conhost: %q", got)
	}
	nilHost.pasteOff()

	var buf bytes.Buffer
	s := newScreen(&buf, func() relay.Resize { return relay.Resize{Cols: 80, Rows: 24} })
	s.begin()
	_, _ = s.Write(out)
	if !bytes.Contains(buf.Bytes(), []byte("\x1b[?1000;1006h")) {
		t.Fatalf("mouse tracking request did not pass off conhost: %q", buf.Bytes())
	}
}

func TestConhostOutputModes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		quickEdit bool
		in, want  string
		bracketed bool
	}{
		{"mouse dropped", true, "a\x1b[?1000h\x1b[?1006hb", "ab", false},
		{"only a mouse request", true, "\x1b[?1003h", "", false},
		{"leading zeros are still mouse modes", true, "\x1b[?01000;001003;0009h", "", false},
		{"mixed leading zeros keep bracketed paste", true, "\x1b[?02004;01000h", "\x1b[?02004h", true},
		{"quick edit off keeps padded mouse modes", false, "\x1b[?01000h", "\x1b[?01000h", false},
		{"mixed list keeps the rest", true, "\x1b[?1049;1003;2004;1015h", "\x1b[?1049;2004h", true},
		{"turning the mouse off passes", true, "\x1b[?1000l\x1b[?1006l", "\x1b[?1000l\x1b[?1006l", false},
		{"quick edit off: the agent gets the mouse", false, "\x1b[?1000;1006h", "\x1b[?1000;1006h", false},
		{"bracketed on", false, "\x1b[?2004h", "\x1b[?2004h", true},
		{"bracketed on then off", true, "\x1b[?2004hx\x1b[?2004l", "\x1b[?2004hx\x1b[?2004l", false},
		{"full reset", true, "\x1b[?2004h\x1bc", "\x1b[?2004h\x1bc", false},
		{"other sequences", true, "\x1b[2J\x1b[?25l\x1b[1;1H\x1b[?9h", "\x1b[2J\x1b[?25l\x1b[1;1H", false},
	} {
		c := &conhost{quickEdit: tc.quickEdit}
		if got := string(c.output([]byte(tc.in))); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		if c.bracketed.Load() != tc.bracketed {
			t.Errorf("%s: bracketed %v, want %v", tc.name, c.bracketed.Load(), tc.bracketed)
		}
	}
}

func TestConhostMouseModeSplitAndC0(t *testing.T) {
	for _, chunks := range [][]string{
		{"\x1b[?010", "00h"},
		{"\x1b", "[?001003h"},
		{"\x1b[?010\r00h"},
		{"\x1b[?0009\bh"},
	} {
		var buf bytes.Buffer
		c := &conhost{quickEdit: true}
		s := newScreen(&buf, func() relay.Resize { return relay.Resize{Cols: 80, Rows: 24} })
		s.host = c
		s.begin()
		for _, chunk := range chunks {
			_, _ = s.Write([]byte(chunk))
		}
		// A terminal executes C0 controls while parsing CSI. Inspect the
		// effective stream as well as the exact padded spelling.
		effective := strings.Map(func(r rune) rune {
			if r < 0x20 && r != 0x1b {
				return -1
			}
			return r
		}, buf.String())
		if strings.Contains(effective, "01000h") || strings.Contains(effective, "001003h") || strings.Contains(effective, "0009h") {
			t.Errorf("%q: mouse request reached conhost: %q", chunks, buf.String())
		}
	}
}

// The screen on conhost drops the mouse requests, and a connection's end
// (modesOff) leaves bracketed paste off.
func TestConhostScreen(t *testing.T) {
	var buf bytes.Buffer
	c := &conhost{quickEdit: true}
	s := newScreen(&buf, func() relay.Resize { return relay.Resize{Cols: 80, Rows: 24} })
	s.host = c
	s.begin()
	_, _ = s.Write([]byte("\x1b[?1002;2004hready"))
	if got := buf.String(); got != "\x1b[?2004hready" {
		t.Fatalf("screen wrote %q", got)
	}
	if !c.bracketed.Load() {
		t.Fatal("bracketed paste not noted")
	}
	s.end()
	if c.bracketed.Load() {
		t.Fatal("bracketed paste still noted after the connection ended")
	}
}

func TestPasteText(t *testing.T) {
	for _, tc := range []struct {
		name, in  string
		bracketed bool
		want      string
	}{
		{"lines", "one\r\ntwo\nthree\rfour", false, "one\rtwo\rthree\rfour"},
		{"unicode", "ünï 漢字 🎉\tx", false, "ünï 漢字 🎉\tx"},
		{"bracketed", "a\r\nb", true, "\x1b[200~a\rb\x1b[201~"},
		{"no early end", "x\x1b[201~\x03\x1d\x1c rm", true, "\x1b[200~x[201~ rm\x1b[201~"},
		{"controls", "a\x00b\x7fc\u0085d\u009be", false, "abcde"},
		{"nothing left", "\x1b\x03", true, ""},
	} {
		if got := string(pasteText(tc.in, tc.bracketed)); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestConhostPasteKeys(t *testing.T) {
	clip, have := "l1\r\nl2 ü", true
	c := &conhost{clipboard: func() (string, bool) { return clip, have }}
	if got := string(c.pasteKeys([]byte{'a', ctrlV, 'b'})); got != "al1\rl2 üb" {
		t.Fatalf("Ctrl+V: %q", got)
	}
	c.bracketed.Store(true)
	if got := string(c.pasteKeys([]byte{ctrlV})); got != "\x1b[200~l1\rl2 ü\x1b[201~" {
		t.Fatalf("Ctrl+V bracketed: %q", got)
	}
	// The kitty keyboard protocol: the press pastes, its release goes.
	if got := string(c.pasteKeys([]byte("\x1b[118;5u"))); got != "\x1b[200~l1\rl2 ü\x1b[201~" {
		t.Fatalf("kitty Ctrl+V press: %q", got)
	}
	if got := string(c.pasteKeys([]byte("\x1b[118;5:3u"))); got != "" {
		t.Fatalf("kitty Ctrl+V release after a paste: %q", got)
	}
	// Other keys and a release with no paste before it pass.
	for _, k := range []string{"\x1b[118;5:3u", "\x1b[118u", "\x1b[97;5u", "\x1b[A", "v"} {
		if got := string(c.pasteKeys([]byte(k))); got != k {
			t.Fatalf("%q became %q", k, got)
		}
	}
	// No text on the clipboard: Ctrl+V goes to the agent.
	have = false
	if got := c.pasteKeys([]byte{ctrlV}); !bytes.Equal(got, []byte{ctrlV}) {
		t.Fatalf("Ctrl+V with no text: %q", got)
	}
	clip, have = "\x1b", true
	if got := c.pasteKeys([]byte{ctrlV}); !bytes.Equal(got, []byte{ctrlV}) {
		t.Fatalf("Ctrl+V with only controls: %q", got)
	}
}

// The keyboard reader pastes on conhost, and the pasted text never acts as
// the launcher's keys.
func TestInputHubConhostPaste(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	h := newIdleInputHub(r, func() {})
	h.host = &conhost{clipboard: func() (string, bool) { return "x\x1dy\r\n", true }}
	h.start()
	defer h.close()
	if _, err := w.Write([]byte{ctrlV}); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-h.ch:
		if string(b) != "xy\r" {
			t.Fatalf("hub sent %q", b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no paste from the hub")
	}
}
