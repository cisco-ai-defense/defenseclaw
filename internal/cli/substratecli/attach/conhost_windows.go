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
	"runtime"
	"slices"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32DLL            = windows.NewLazySystemDLL("kernel32.dll")
	user32DLL              = windows.NewLazySystemDLL("user32.dll")
	procGetConsoleWindow   = kernel32DLL.NewProc("GetConsoleWindow")
	procGlobalLock         = kernel32DLL.NewProc("GlobalLock")
	procGlobalUnlock       = kernel32DLL.NewProc("GlobalUnlock")
	procGlobalSize         = kernel32DLL.NewProc("GlobalSize")
	procOpenClipboard      = user32DLL.NewProc("OpenClipboard")
	procCloseClipboard     = user32DLL.NewProc("CloseClipboard")
	procGetClipboardData   = user32DLL.NewProc("GetClipboardData")
	procIsClipboardFmtAvai = user32DLL.NewProc("IsClipboardFormatAvailable")
)

const cfUnicodeText = 13

// conhostClass is the window class of the classic console window. A pseudo
// console (Windows Terminal, VS Code, ssh, Windows 11 handing a console to
// Windows Terminal) answers GetConsoleWindow with a PseudoConsoleWindow.
const conhostClass = "ConsoleWindowClass"

// consoleIsConhost reports that this process's console is a conhost window.
func consoleIsConhost() bool {
	hwnd, _, _ := procGetConsoleWindow.Call()
	if hwnd == 0 {
		return false
	}
	var buf [64]uint16
	n, err := windows.GetClassName(windows.HWND(hwnd), &buf[0], int32(len(buf)))
	return err == nil && n > 0 && windows.UTF16ToString(buf[:n]) == conhostClass
}

// detectConhost is the conhost handling for the keyboard on fd, or nil when
// the console is not a conhost window.
func detectConhost(fd int) *conhost {
	if !consoleIsConhost() {
		return nil
	}
	var mode uint32
	if windows.GetConsoleMode(windows.Handle(fd), &mode) != nil {
		return nil
	}
	return &conhost{quickEdit: mode&consoleQuickEdit != 0, clipboard: readClipboard}
}

// conhostRaw applies conhostRawMode to the console input on fd, after raw
// mode is set. The console mode saved before raw mode (term.State) puts
// mouse input back.
func conhostRaw(fd int) {
	h := windows.Handle(fd)
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return
	}
	if m := conhostRawMode(mode); m != mode {
		_ = windows.SetConsoleMode(h, m)
	}
}

// readClipboard returns the clipboard's text. Another program may hold the
// clipboard for a moment, so opening it is tried a few times.
func readClipboard() (string, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, _ := procIsClipboardFmtAvai.Call(cfUnicodeText); r == 0 {
		return "", false
	}
	opened := false
	for range 10 {
		if r, _, _ := procOpenClipboard.Call(0); r != 0 {
			opened = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !opened {
		return "", false
	}
	defer procCloseClipboard.Call()
	h, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return "", false
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		return "", false
	}
	defer procGlobalUnlock.Call(h)
	size, _, _ := procGlobalSize.Call(h)
	u := unsafe.Slice((*uint16)(unsafe.Add(unsafe.Pointer(nil), p)), size/2)
	if i := slices.Index(u, 0); i >= 0 {
		u = u[:i]
	}
	return string(utf16.Decode(u)), true
}
