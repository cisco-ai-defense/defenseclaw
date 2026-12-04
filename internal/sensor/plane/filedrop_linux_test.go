// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package plane

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type fileAccessHalfFixture struct{ *fakeHalf }

func (fileAccessHalfFixture) Coverage() Coverage { return Coverage{FileDropAccess: true} }

func TestLinuxFileDropModes(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		mask uint64
		want FileAccess
	}{
		{unix.FAN_OPEN, ""},
		{unix.FAN_CLOSE_WRITE, ""},
		{unix.FAN_ACCESS | unix.FAN_OPEN, FileAccessRead},
		{unix.FAN_MODIFY | unix.FAN_CLOSE_WRITE, FileAccessWrite},
		{unix.FAN_ACCESS | unix.FAN_MODIFY, ""},
	} {
		if got := linuxAccessMode(test.mask); got != test.want {
			t.Fatalf("mode for %#x = %q, want %q", test.mask, got, test.want)
		}
	}
}

func TestLinuxFileDropPIDFDRecord(t *testing.T) {
	t.Parallel()
	frame := make([]byte, 32)
	frame[4] = unix.FANOTIFY_METADATA_VERSION
	binary.NativeEndian.PutUint16(frame[6:8], 24)
	frame[24] = unix.FAN_EVENT_INFO_TYPE_PIDFD
	binary.NativeEndian.PutUint16(frame[26:28], 8)
	binary.NativeEndian.PutUint32(frame[28:32], 42)
	if fd := fanotifyPIDFD(frame); fd != 42 {
		t.Fatalf("PIDFD = %d, want 42", fd)
	}
	if fd := fanotifyPIDFD(frame[:31]); fd >= 0 {
		t.Fatalf("truncated PIDFD record returned %d", fd)
	}
	binary.NativeEndian.PutUint32(frame[28:32], ^uint32(0))
	if fd := fanotifyPIDFD(frame); fd >= 0 {
		t.Fatalf("no PIDFD returned %d", fd)
	}
}

func TestLinuxFileDropPinsRegularFileAndActor(t *testing.T) {
	t.Parallel()
	file, err := os.CreateTemp(t.TempDir(), "regular")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	pid := os.Getpid()
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Skipf("pidfd unavailable: %v", err)
	}
	defer unix.Close(pidfd)
	at := time.Now()
	event := linuxFileAccess(int(file.Fd()), pidfd, pid, file.Name(), unix.FAN_ACCESS, at)
	if event.Kind != KindFileAccess || event.FileAccess != FileAccessRead ||
		event.FileAccessEvidence != FileAccessEvidenceKernelIO || event.UID == nil ||
		*event.UID != os.Geteuid() || event.FileDevice == 0 || event.FileInode == 0 ||
		event.StartNS == 0 || event.NativeStartTicks == 0 || !event.At.Equal(at) {
		t.Fatalf("regular file read = %+v", event)
	}
	directory, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if event := linuxFileAccess(int(directory.Fd()), pidfd, pid, directory.Name(), unix.FAN_ACCESS, at); event.FileAccess != "" {
		t.Fatalf("directory produced file access evidence: %+v", event)
	}
}

func TestLinuxFileDropRejectsBroadAndSymlinkTempRoots(t *testing.T) {
	t.Parallel()
	root, err := os.MkdirTemp("/tmp", "dc-file-drop-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	nested := filepath.Join(root, "nested")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := root + "-alias"
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(alias) })
	for _, path := range []string{
		"/tmp", "/var/tmp", nested, root + "/", root + "/*", alias,
		"/run/user/0/private", "/run/user/01000/private", "/run/user/4294967295/private",
		"/run/user/1000/private/nested", "/run/user/1000",
	} {
		if fd, _, err := openLinuxFileDropRoot(path); err == nil {
			_ = unix.Close(fd)
			t.Errorf("accepted unsafe temp root %q", path)
		}
	}
	if os.Geteuid() == 0 {
		if fd, _, err := openLinuxFileDropRoot(root); err == nil {
			_ = unix.Close(fd)
			t.Error("accepted a root-owned directory")
		}
	}

	source := &linuxSource{}
	source.SetFileDropRoots([]string{root})
	source.startTempFanotify()
	if source.tempFanotifyLive.Load() || source.tempFileDropLimitation() != "" {
		t.Fatal("a configured directory enabled supplemental capture without opt-in")
	}
}

func TestLinuxFileDropPinsPrivateTempRootAndFile(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged account for a user-owned temp fixture")
	}
	root, err := os.MkdirTemp("/tmp", "dc-file-drop-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	rootFD, mark, err := openLinuxFileDropRoot(root)
	if err == unix.ENOSYS {
		t.Skip("openat2 is unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(rootFD)
	source := &linuxSource{tempFileDropMarks: map[string]linuxFileDropRoot{root: mark}}
	path := filepath.Join(root, "fixture.txt")
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(path, &stat); err != nil {
		t.Fatal(err)
	}
	uid, other := os.Geteuid(), os.Geteuid()+1
	event := Event{Path: path, UID: &uid, FileDevice: int64(stat.Dev), FileInode: stat.Ino}
	if !source.matchesLinuxTempEvidence(event) {
		t.Fatal("rejected a matching private root, file and owner")
	}
	wrongOwner := event
	wrongOwner.UID = &other
	if source.matchesLinuxTempEvidence(wrongOwner) {
		t.Fatal("accepted an actor with a different owner")
	}
	if err := os.Chmod(root, 0o750); err != nil {
		t.Fatal(err)
	}
	if source.matchesLinuxTempEvidence(event) {
		t.Fatal("accepted a root that became group-accessible")
	}
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	previous := filepath.Join(root, "previous.txt")
	if err := os.Rename(path, previous); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(previous, path); err != nil {
		t.Fatal(err)
	}
	if source.matchesLinuxTempEvidence(event) {
		t.Fatal("followed a symlink replacing the observed file")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if source.matchesLinuxTempEvidence(event) {
		t.Fatal("accepted another inode at the observed path")
	}
}

func TestLinuxFileDropBypassesTetragonOpenDeduplication(t *testing.T) {
	t.Parallel()
	source := NewTetragonSource(nil, TetragonOptions{}).(*tetragonSource)
	feed := newFakeFeed(Backend{Kind: BackendTetragon})
	defer feed.Close()
	source.feed = feed
	source.observeSince = time.Now()
	half := newFakeHalf()
	half.events <- Event{Kind: KindFileAccess, PID: 42, FileAccess: FileAccessRead, FileDevice: 1, FileInode: 4}
	_ = half.Close()
	source.forwardNative(half, SourceFanotify)
	select {
	case event := <-source.Events():
		if event.Kind != KindFileAccess || event.Source != SourceFanotify || event.FileInode != 4 {
			t.Fatalf("native evidence changed: %+v", event)
		}
	default:
		t.Fatal("native evidence was held for open deduplication")
	}
}

func TestLinuxFileDropRetainsFanotifyAlongsideTetragon(t *testing.T) {
	t.Parallel()
	source := NewTetragonSource(nil, TetragonOptions{OwnObservePolicy: func(string) bool { return true }}).(*tetragonSource)
	now := time.Now()
	source.feed = newFakeFeed(Backend{Policies: []BackendPolicy{{Name: "fixture-observe", State: "enabled"}}})
	defer source.feed.Close()
	source.fileSince, source.observeSince = now.Add(-2*handoffWindow), now.Add(-2*handoffWindow)
	files := fileAccessHalfFixture{newFakeHalf()}
	defer files.Close()
	source.files = files
	source.evaluateHandoff(context.Background(), now)
	if !source.Coverage().FileDropAccess || source.handed || source.files != files {
		t.Fatal("healthy Tetragon open telemetry displaced native file-access evidence")
	}
}
