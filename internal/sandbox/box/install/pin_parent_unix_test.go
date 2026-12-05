//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestPinnedBinaryChecksMemberThroughLinkedParent(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "box"), []byte("wrong release"), 0o700); err != nil {
		t.Fatal(err)
	}
	linkedDir := filepath.Join(root, "linked")
	if err := os.Symlink(realDir, linkedDir); err != nil {
		t.Fatal(err)
	}
	var pin *PinFailure
	if err := PinnedBinary(filepath.Join(linkedDir, "box"), "linux", "amd64", "box"); !errors.As(err, &pin) {
		t.Fatalf("a linked parent should reach the member and still reject its wrong hash: %v", err)
	}
}

func TestPinnedBinaryRefusesFIFOParentWithoutWaiting(t *testing.T) {
	root := t.TempDir()
	pipe := filepath.Join(root, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- PinnedBinary(filepath.Join(pipe, "box"), "linux", "amd64", "box") }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO parent was accepted")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("a FIFO parent stalled the pin check")
	}
}

func TestPinnedBinaryRefusesLinkedFIFOParentWithoutWaiting(t *testing.T) {
	root := t.TempDir()
	pipe := filepath.Join(root, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(pipe, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- PinnedBinary(filepath.Join(root, "linked", "box"), "linux", "amd64", "box") }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a linked FIFO parent was accepted")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("a linked FIFO parent stalled the pin check")
	}
}

func TestPinnedBinaryDoesNotFollowMemberLink(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "real"), []byte("wrong release"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(root, "box")); err != nil {
		t.Fatal(err)
	}
	var pin *PinFailure
	err := PinnedBinary(filepath.Join(root, "box"), "linux", "amd64", "box")
	if err == nil || errors.As(err, &pin) {
		t.Fatalf("member link was followed to the target hash: %v", err)
	}
}

func TestVerifyPinnedSetRefusesLinkedInstalledAncestor(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	installed := filepath.Join(realDir, "installed")
	if err := os.MkdirAll(installed, 0o700); err != nil {
		t.Fatal(err)
	}
	_, pins, err := pinsFor("linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	for name := range pins.Files {
		if err := os.WriteFile(filepath.Join(installed, name), []byte("fixture"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(realDir, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	called := false
	verify := func(string, string, string, string) error { called = true; return nil }
	if err := VerifyPinnedSet(filepath.Join(root, "linked", "installed"), "linux", "amd64", verify); err == nil || called {
		t.Fatalf("linked installed ancestor was accepted or hashed: err=%v called=%t", err, called)
	}
}
