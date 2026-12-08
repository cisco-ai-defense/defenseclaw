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
	"io"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procEmptyClipboard     = user32DLL.NewProc("EmptyClipboard")
	procSetClipboardData   = user32DLL.NewProc("SetClipboardData")
	procGlobalAlloc        = kernel32DLL.NewProc("GlobalAlloc")
	procWriteConsoleInputW = kernel32DLL.NewProc("WriteConsoleInputW")
)

const conhostHelperEnv = "DC_TEST_CONHOST_HELPER"

// Exit codes of the helper copy.
var conhostHelperExits = map[int]string{
	3: "no console", 4: "setup", 5: "console host detected wrong",
	6: "raw mode bits wrong", 7: "Ctrl+V did not paste", 8: "mode not restored",
	9: "could not set the clipboard", 10: "classic conhost not available",
}

// The console modes per host. On a conhost window (a new console) raw mode
// has mouse input off and quick edit as it was (on and off), Ctrl+V pastes
// the clipboard (plain, then bracketed once the agent asked), and close
// puts the console's mode back. Without the conhost handling (the launcher
// before it, the "base" controls) raw mode keeps mouse input and conhost
// hands Ctrl+V to the reader as the byte 0x16: nothing is pasted. In a
// pseudo console (what Windows Terminal, VS Code and ssh give a program)
// nothing is conhost's: raw mode is x/term's MakeRaw exactly, as before.
func TestWindowsConsoleModesPerHost(t *testing.T) {
	if mode := os.Getenv(conhostHelperEnv); mode != "" {
		os.Exit(conhostHelper(mode))
	}
	unavailable := 0
	for _, tc := range []struct {
		mode string
		want int
	}{{"quickedit-on", 0}, {"quickedit-off", 0}, {"paste", 0}, {"base-mouse", 6}, {"base-paste", 7}} {
		mode := tc.mode
		cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsConsoleModesPerHost$", "-test.count=1")
		cmd.Env = append(os.Environ(), conhostHelperEnv+"="+mode)
		cmd.SysProcAttr = &windows.SysProcAttr{CreationFlags: windows.CREATE_NEW_CONSOLE}
		code := 0
		if err := cmd.Run(); err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("%s: start the copy: %v", mode, err)
			}
			code = exit.ExitCode()
		}
		if code == 10 {
			unavailable++
			continue
		}
		if code != tc.want {
			t.Errorf("conhost %s: the copy exited %d (%s), want %d", mode, code, conhostHelperExits[code], tc.want)
		}
	}
	code, err := runInPseudoConsole(append(os.Environ(), conhostHelperEnv+"=pty"),
		os.Args[0], "-test.run=^TestWindowsConsoleModesPerHost$", "-test.count=1")
	if err != nil {
		t.Fatalf("pseudo console: %v", err)
	}
	if code != 0 {
		t.Errorf("pseudo console: the copy exited %d (%s)", code, conhostHelperExits[code])
	}
	if unavailable > 0 && unavailable < 5 {
		t.Errorf("classic conhost availability changed across modes: %d of 5 unavailable", unavailable)
	}
	if unavailable == 5 && !t.Failed() {
		t.Skip("classic conhost window unavailable on this runner; pseudo console case passed")
	}
}

// A positive, non-classic window class means the runner supplied a pseudo
// console despite CREATE_NEW_CONSOLE. This intentionally does not call the
// product's consoleIsConhost detector: a broken detector must fail the test.
func independentlyNonClassicConsole() bool {
	hwnd, _, _ := procGetConsoleWindow.Call()
	if hwnd == 0 {
		return false
	}
	var buf [64]uint16
	n, err := windows.GetClassName(windows.HWND(hwnd), &buf[0], int32(len(buf)))
	return err == nil && n > 0 && windows.UTF16ToString(buf[:n]) != "ConsoleWindowClass"
}

func conhostHelper(mode string) int {
	in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return 3
	}
	out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		return 3
	}
	h := windows.Handle(in.Fd())
	if mode != "pty" && independentlyNonClassicConsole() {
		return 10
	}
	switch mode {
	case "quickedit-on", "paste", "base-mouse", "base-paste":
		_ = windows.SetConsoleMode(h, 0x01F7)
	case "quickedit-off":
		_ = windows.SetConsoleMode(h, 0x01B7)
	}
	var before uint32
	if windows.GetConsoleMode(h, &before) != nil {
		return 3
	}
	term, hub := openKeyboard(in, out)
	if (term.host != nil) != (mode != "pty") {
		return 5
	}
	if mode == "base-mouse" || mode == "base-paste" {
		term.host, hub.host = nil, nil
	}
	if term.startReading(hub) != nil {
		return 4
	}
	term.hold()
	var raw uint32
	if windows.GetConsoleMode(h, &raw) != nil {
		return 4
	}
	want := makeRawMode(before)
	if mode != "pty" && mode != "base-paste" {
		want = conhostRawMode(want)
		if raw&consoleMouseInput != 0 || raw&consoleQuickEdit != before&consoleQuickEdit ||
			term.host.quickEdit != (before&consoleQuickEdit != 0) {
			return 6
		}
	}
	if raw != want && mode != "base-paste" {
		return 6
	}
	if mode == "paste" || mode == "base-paste" {
		if code := conhostPasteCheck(h, term, hub); code != 0 {
			return code
		}
	}
	term.restore()
	term.close()
	var after uint32
	if windows.GetConsoleMode(h, &after) != nil || after != before {
		return 8
	}
	return 0
}

// conhostPasteCheck puts multi-line unicode text on the clipboard and
// presses Ctrl+V on the console: the reader sends the text, as typed lines
// (CR), then wrapped once the agent turned bracketed paste on.
func conhostPasteCheck(h windows.Handle, term *terminal, hub *inputHub) int {
	if setClipboardText("first line\r\nzweite Zeile ü\r\n漢字 🎉\tend") != nil {
		return 9
	}
	const body = "first line\rzweite Zeile ü\r漢字 🎉\tend"
	for _, want := range []string{body, "\x1b[200~" + body + "\x1b[201~"} {
		if want != body {
			if term.host == nil {
				return 7
			}
			term.host.bracketed.Store(true)
		}
		if pressCtrlV(h) != nil {
			return 4
		}
		select {
		case b := <-hub.ch:
			if string(b) != want {
				return 7
			}
		case <-time.After(3 * time.Second):
			return 7
		}
	}
	return 0
}

// pressCtrlV puts a Ctrl+V press and release into the console input as the
// keyboard does.
func pressCtrlV(in windows.Handle) error {
	recs := []consoleKeyRecord{
		{EventType: 1, KeyDown: 1, Repeat: 1, VK: 'V', Scan: 0x2f, Char: ctrlV, Ctrl: 0x0008},
		{EventType: 1, KeyDown: 0, Repeat: 1, VK: 'V', Scan: 0x2f, Char: ctrlV, Ctrl: 0x0008},
	}
	var n uint32
	if r, _, err := procWriteConsoleInputW.Call(uintptr(in), uintptr(unsafe.Pointer(&recs[0])), uintptr(len(recs)), uintptr(unsafe.Pointer(&n))); r == 0 {
		return err
	}
	return nil
}

func setClipboardText(s string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hwnd, _, _ := procGetConsoleWindow.Call()
	var opened bool
	var err error
	for range 20 {
		var r uintptr
		if r, _, err = procOpenClipboard.Call(hwnd); r != 0 {
			opened = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !opened {
		return err
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()
	u := append(utf16.Encode([]rune(s)), 0)
	mem, _, err := procGlobalAlloc.Call(0x0002, uintptr(len(u)*2)) // GMEM_MOVEABLE
	if mem == 0 {
		return err
	}
	p, _, err := procGlobalLock.Call(mem)
	if p == 0 {
		return err
	}
	copy(unsafe.Slice((*uint16)(unsafe.Add(unsafe.Pointer(nil), p)), len(u)), u)
	procGlobalUnlock.Call(mem)
	if r, _, err := procSetClipboardData.Call(cfUnicodeText, mem); r == 0 {
		return err
	}
	return nil
}

// runInPseudoConsole runs a program in a new pseudo console (as Windows
// Terminal does) and returns its exit code.
func runInPseudoConsole(env []string, args ...string) (int, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return 0, err
	}
	defer inW.Close()
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		return 0, err
	}
	defer outR.Close()
	var pc windows.Handle
	err = windows.CreatePseudoConsole(windows.Coord{X: 80, Y: 25}, windows.Handle(inR.Fd()), windows.Handle(outW.Fd()), 0, &pc)
	inR.Close()
	outW.Close()
	if err != nil {
		return 0, err
	}
	go func() { _, _ = io.Copy(io.Discard, outR) }()
	defer windows.ClosePseudoConsole(pc)

	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return 0, err
	}
	defer attrs.Delete()
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, unsafe.Add(unsafe.Pointer(nil), uintptr(pc)), unsafe.Sizeof(pc)); err != nil {
		return 0, err
	}
	si := &windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(*si))
	// No inherited standard handles: the program gets the pseudo console's.
	si.Flags = windows.STARTF_USESTDHANDLES
	cmdline, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	if err != nil {
		return 0, err
	}
	var block []uint16
	for _, kv := range env {
		block = append(block, utf16.Encode([]rune(kv))...)
		block = append(block, 0)
	}
	block = append(block, 0)
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, cmdline, nil, nil, false,
		windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT,
		&block[0], nil, &si.StartupInfo, &pi); err != nil {
		return 0, err
	}
	defer windows.CloseHandle(pi.Process)
	defer windows.CloseHandle(pi.Thread)
	if ev, err := windows.WaitForSingleObject(pi.Process, 60_000); err != nil || ev != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(pi.Process, 1)
		return 0, errors.New("the program in the pseudo console did not end")
	}
	var code uint32
	if err := windows.GetExitCodeProcess(pi.Process, &code); err != nil {
		return 0, err
	}
	return int(code), nil
}
