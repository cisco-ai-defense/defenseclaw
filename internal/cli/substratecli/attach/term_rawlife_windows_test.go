// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package attach

import (
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type consoleKeyRecord struct {
	EventType uint16
	_         uint16
	KeyDown   int32
	Repeat    uint16
	VK        uint16
	Scan      uint16
	Char      uint16
	Ctrl      uint32
}

// typeKey puts one key press and release of c into the console input.
func typeKey(in windows.Handle, c rune) error {
	recs := []consoleKeyRecord{
		{EventType: 1, KeyDown: 1, Repeat: 1, Char: uint16(c)},
		{EventType: 1, KeyDown: 0, Repeat: 1, Char: uint16(c)},
	}
	var n uint32
	r, _, err := windows.NewLazySystemDLL("kernel32.dll").NewProc("WriteConsoleInputW").Call(
		uintptr(in), uintptr(unsafe.Pointer(&recs[0])), uintptr(len(recs)), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return err
	}
	return nil
}

// A console read keeps the mode it started in. The keyboard's reader used
// to start in line mode, before the connection switched the console to raw:
// that read echoed every key and held it, Ctrl-] too, until Enter, so
// nothing typed reached the agent (it looked like dropped keys). The test
// runs a copy of itself on its own console: the old order ("line-first":
// reader, then raw) never sees a key without Enter; openKeyboard and
// startReading see it at once, a connection's restore leaves the held mode
// alone, and close puts the console's input mode back.
func TestWindowsKeyboardReaderStartsInRawMode(t *testing.T) {
	if mode := os.Getenv("DC_TEST_RAWLIFE_HELPER"); mode != "" {
		os.Exit(rawLifeHelper(mode))
	}
	for _, tc := range []struct {
		mode string
		want int
	}{{"line-first", 7}, {"open", 0}} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsKeyboardReaderStartsInRawMode$", "-test.count=1")
		cmd.Env = append(os.Environ(), "DC_TEST_RAWLIFE_HELPER="+tc.mode)
		cmd.SysProcAttr = &windows.SysProcAttr{CreationFlags: windows.CREATE_NEW_CONSOLE}
		code := 0
		if err := cmd.Run(); err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("%s: start the copy: %v", tc.mode, err)
			}
			code = exit.ExitCode()
		}
		if code != tc.want {
			t.Fatalf("%s: the copy exited %d, want %d (3 no console, 4 setup, 7 no key without Enter, 8 mode not restored)", tc.mode, code, tc.want)
		}
	}
}

func rawLifeHelper(mode string) int {
	in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return 3
	}
	out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		return 3
	}
	h := windows.Handle(in.Fd())
	var before uint32
	if windows.GetConsoleMode(h, &before) != nil {
		return 3
	}
	var term *terminal
	var hub *inputHub
	switch mode {
	case "line-first":
		term = newTerminal(in, out)
		term.enableVT()
		// The reader starts before raw mode, as it did before openKeyboard.
		hub = newIdleInputHub(in, term.guard)
		hub.start()
		time.Sleep(300 * time.Millisecond)
		if term.raw() != nil {
			return 4
		}
	default:
		// As newAttacher and once do: the keyboard, then raw mode and the
		// reader for the connection, then the relay greeting (hold).
		term, hub = openKeyboard(in, out)
		time.Sleep(300 * time.Millisecond) // catch a reader started before raw mode
		if term.startReading(hub) != nil {
			return 4
		}
		term.hold()
		time.Sleep(300 * time.Millisecond)
	}
	if typeKey(h, 'a') != nil {
		return 4
	}
	select {
	case b := <-hub.ch:
		if string(b) != "a" {
			return 7
		}
	case <-time.After(3 * time.Second):
		return 7
	}
	term.restore() // a connection's end: the mode stays raw while held
	term.close()
	var after uint32
	if windows.GetConsoleMode(h, &after) != nil || after != before {
		return 8
	}
	return 0
}
