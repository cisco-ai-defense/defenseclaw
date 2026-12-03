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
	"io"
	"os"
	"sync"

	"golang.org/x/term"

	"github.com/defenseclaw/defenseclaw/internal/substrate/relay"
)

// fdOf returns f's descriptor (a handle on Windows) without File.Fd, which
// would switch a pollable file to blocking mode and break its deadlines.
func fdOf(f *os.File) (int, bool) {
	if f == nil {
		return 0, false
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return 0, false
	}
	var fd uintptr
	if rc.Control(func(x uintptr) { fd = x }) != nil {
		return 0, false
	}
	return int(fd), true
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fd, ok := fdOf(f)
	return ok && term.IsTerminal(fd)
}

// terminal owns the keyboard's mode. Nothing changes unless In is a
// terminal.
type terminal struct {
	in     *os.File
	out    *os.File
	inFd   int
	sizeFd int
	tty    bool
	sizeOK bool

	mu        sync.Mutex
	state     *term.State
	vtRestore func()
	// held: raw mode stays on until close (hold).
	held bool
	// host is the conhost handling (nil on any other terminal).
	host *conhost
}

func newTerminal(in *os.File, out io.Writer) *terminal {
	t := &terminal{in: in}
	if fd, ok := fdOf(in); ok && term.IsTerminal(fd) {
		t.tty, t.inFd, t.sizeFd, t.sizeOK = true, fd, fd, true
		t.host = detectConhost(fd)
	}
	if f, ok := out.(*os.File); ok {
		if fd, ok := fdOf(f); ok && term.IsTerminal(fd) {
			// The console size comes from the output handle on Windows.
			t.out, t.sizeFd, t.sizeOK = f, fd, true
		}
	}
	return t
}

// openKeyboard takes the keyboard for an attachment: VT sequences on a
// Windows console, and its reader. Where a pending read keeps the mode it
// started in (rawForLife, Windows), the reader starts only once the console
// is raw (startReading), so its first read is never a line read.
func openKeyboard(in *os.File, out io.Writer) (*terminal, *inputHub) {
	t := newTerminal(in, out)
	t.enableVT()
	h := newIdleInputHub(in, t.guard)
	h.host = t.host
	if !rawForLife {
		h.start()
	}
	return t, h
}

// startReading switches the keyboard to raw mode for a connection and makes
// sure its reader runs.
func (t *terminal) startReading(h *inputHub) error {
	if err := t.raw(); err != nil {
		return err
	}
	h.start()
	return nil
}

// enableVT turns on VT sequences on a Windows console (a no-op elsewhere).
func (t *terminal) enableVT() {
	t.mu.Lock()
	defer t.mu.Unlock()
	var in *os.File
	if t.tty {
		in = t.in
	}
	if in != nil || t.out != nil {
		t.vtRestore = enableVT(in, t.out)
	}
}

func (t *terminal) raw() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.tty || t.state != nil {
		return nil
	}
	st, err := term.MakeRaw(t.inFd)
	if err != nil {
		return err
	}
	t.state = st
	if t.host != nil {
		conhostRaw(t.inFd)
	}
	return nil
}

// hold keeps raw mode on until close where rawForLife is set (Windows),
// from the first connection the relay greeted on. A console read that
// starts in line mode stays a line read after the mode changes: it echoes
// the keys and holds them, Ctrl-] too, until Enter. Between connections the
// outage reader takes Ctrl-] and Ctrl-C; before the first one the console
// keeps its own Ctrl-C, so a wait for room can still be stopped.
func (t *terminal) hold() {
	if !rawForLife {
		return
	}
	t.mu.Lock()
	t.held = t.state != nil
	t.mu.Unlock()
}

func (t *terminal) restore() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.held {
		return
	}
	if t.state != nil {
		_ = term.Restore(t.inFd, t.state)
		t.state = nil
	}
}

func (t *terminal) close() {
	t.mu.Lock()
	t.held = false
	t.mu.Unlock()
	t.restore()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.vtRestore != nil {
		t.vtRestore()
		t.vtRestore = nil
	}
}

// guard is deferred by every goroutine of this package: a panic restores
// the terminal before it continues.
func (t *terminal) guard() {
	if r := recover(); r != nil {
		t.close()
		panic(r)
	}
}

func (t *terminal) size() (relay.Resize, bool) {
	if !t.sizeOK {
		return relay.Resize{}, false
	}
	c, r, err := term.GetSize(t.sizeFd)
	if err != nil || c <= 0 || r <= 0 {
		return relay.Resize{}, false
	}
	return relay.Resize{Cols: uint16(min(c, 1000)), Rows: uint16(min(r, 1000))}, true
}
