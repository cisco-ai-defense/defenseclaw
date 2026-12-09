// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package enterprisehooks

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/defenseclaw/defenseclaw/internal/safefile/sharedfiletest"
)

// The managed policy writer uses classic FileRenameInfo replacement. On some
// filter stacks a POSIX-semantics rename is accepted but exposes a missing
// name during replacement. A reader opening the adapter named by hooks.json
// must always find the old or new file.
func TestWindowsManagedPolicyWriterNeverLeavesTheFileMissing(t *testing.T) {
	requireGAP633Elevated(t) // a standard user is refused the managed policy folder (rel-1-0-10 GAP-1519)
	paths := withWindowsCursorStandaloneSeamsForTest(t)
	path := paths.Adapter
	if err := writeWindowsManagedFile(path, []byte("version 0\r\n"), true); err != nil {
		t.Fatal(err)
	}
	var reads, missing atomic.Int64
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 2 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, exists, err := sharedfiletest.ReadShared(path); err == nil {
					reads.Add(1)
					if !exists {
						missing.Add(1)
					}
				}
			}
		}()
	}
	const writes = 400
	var writeErr error
	for i := 1; i <= writes && writeErr == nil; i++ {
		writeErr = writeWindowsManagedFile(path, []byte(fmt.Sprintf("version %d\r\n", i)), true)
	}
	close(stop)
	readers.Wait()
	if writeErr != nil {
		t.Fatalf("%v\n%s", writeErr, managedPolicyWriterRunnerHints(filepath.Dir(path), runSystemTool))
	}
	if missing.Load() != 0 {
		t.Fatalf("a reader found %s missing %d times in %d reads while it was replaced %d times\n%s",
			path, missing.Load(), reads.Load(), writes,
			managedPolicyWriterRunnerHints(filepath.Dir(path), runSystemTool))
	}
	if reads.Load() == 0 {
		t.Fatal("fixture: the readers never read the file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("version %d\r\n", writes); string(data) != want {
		t.Fatalf("file = %q, want %q", data, want)
	}
}

// A content-stable managed file keeps its file identity while another process
// has a delete-capable handle open. A changed body still publishes a new file.
func TestWindowsManagedPolicyWriterKeepsMatchingContentWithSharedDeleteHandle(t *testing.T) {
	requireGAP633Elevated(t) // a standard user is refused the managed policy folder (rel-1-0-10 GAP-1519)
	paths := withWindowsCursorStandaloneSeamsForTest(t)
	path := paths.Adapter
	initial := []byte("same body\r\n")
	if err := writeWindowsManagedFile(path, initial, true); err != nil {
		t.Fatal(err)
	}
	before := managedPolicyTestFileID(t, path)
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.DELETE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	if err := writeWindowsManagedFile(path, initial, true); err != nil {
		t.Fatal(err)
	}
	after := managedPolicyTestFileID(t, path)
	if before != after {
		t.Fatal("matching managed content was replaced")
	}
}

type managedPolicyFileID struct {
	volume, high, low uint32
}

func managedPolicyTestFileID(t *testing.T, path string) managedPolicyFileID {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		t.Fatal(err)
	}
	return managedPolicyFileID{info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow}
}

func TestWindowsManagedPolicyWriterPublishesChangedContent(t *testing.T) {
	requireGAP633Elevated(t) // a standard user is refused the managed policy folder (rel-1-0-10 GAP-1519)
	paths := withWindowsCursorStandaloneSeamsForTest(t)
	path := paths.Adapter
	if err := writeWindowsManagedFile(path, []byte("old\r\n"), true); err != nil {
		t.Fatal(err)
	}
	before := managedPolicyTestFileID(t, path)
	if err := writeWindowsManagedFile(path, []byte("new\r\n"), true); err != nil {
		t.Fatal(err)
	}
	after := managedPolicyTestFileID(t, path)
	if before == after {
		t.Fatal("changed managed content kept the old file identity")
	}
	body, err := os.ReadFile(path)
	if err != nil || string(body) != "new\r\n" {
		t.Fatalf("published body = %q, err %v", body, err)
	}
}
