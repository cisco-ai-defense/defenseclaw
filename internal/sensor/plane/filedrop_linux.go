// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package plane

import (
	"encoding/binary"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

const maxLinuxFileDropRoots = 32
const linuxFileDropTempBase = "/tmp"
const linuxFileDropRuntimeBase = "/run/user"

type linuxFileDropRoot struct {
	uid    uint32
	device uint64
	inode  uint64
}

func copyLinuxFileDropRoots(roots []string) []string {
	return append([]string(nil), roots[:min(len(roots), maxLinuxFileDropRoots)]...)
}

func (s *linuxSource) startTempFanotify() {
	if !s.fileDropRequested || len(s.fileDropRoots) == 0 {
		return
	}
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK|unix.FAN_REPORT_PIDFD, unix.O_RDONLY)
	if err != nil {
		return
	}
	marks := make(map[string]linuxFileDropRoot, len(s.fileDropRoots))
	for _, path := range s.fileDropRoots {
		if _, marked := marks[path]; marked {
			continue
		}
		rootFD, root, err := openLinuxFileDropRoot(path)
		if err != nil {
			continue
		}
		// This group sees data operations on immediate children only, and
		// emits only KindFileAccess, independently of Plane C's usual marks.
		markErr := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_ONLYDIR,
			unix.FAN_ACCESS|unix.FAN_MODIFY|unix.FAN_EVENT_ON_CHILD, rootFD, "")
		_ = unix.Close(rootFD)
		if markErr == nil {
			marks[path] = root
		}
	}
	if len(marks) == 0 {
		_ = unix.Close(fd)
		return
	}
	s.tempFileDropMarks = marks
	s.tempFanotifyFD = fd
	s.tempFanotifyLive.Store(true)
}

func (s *linuxSource) tempFileDropLimitation() string {
	if !s.fileDropRequested || len(s.fileDropRoots) == 0 {
		return ""
	}
	if !s.tempFanotifyLive.Load() {
		return "scoped file-drop fanotify is unavailable for configured private temp directories"
	}
	if len(s.tempFileDropMarks) < len(s.fileDropRoots) {
		return "scoped file-drop fanotify could not safely mark all configured private temp directories"
	}
	return ""
}

// openLinuxFileDropRoot accepts a pre-existing private, user-owned immediate
// child of the system temp directory or a user's private runtime directory.
// Neither symlinks nor child mounts can redirect the privileged mark. The
// caller closes the returned FD.
func openLinuxFileDropRoot(path string) (int, linuxFileDropRoot, error) {
	if filepath.Clean(path) != path || strings.ContainsAny(path, "*?[]\x00") {
		return -1, linuxFileDropRoot{}, unix.EINVAL
	}
	parent, owner, err := openLinuxFileDropParent(filepath.Dir(path))
	if err != nil {
		return -1, linuxFileDropRoot{}, err
	}
	defer unix.Close(parent)
	fd, err := unix.Openat2(parent, filepath.Base(path), &unix.OpenHow{
		// fanotify_mark cannot mark an O_PATH descriptor.
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return -1, linuxFileDropRoot{}, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = unix.Close(fd)
		return -1, linuxFileDropRoot{}, err
	}
	if stat.Uid == 0 || stat.Mode&0o077 != 0 || (owner != 0 && stat.Uid != owner) {
		_ = unix.Close(fd)
		return -1, linuxFileDropRoot{}, unix.EPERM
	}
	return fd, linuxFileDropRoot{uid: stat.Uid, device: uint64(stat.Dev), inode: stat.Ino}, nil
}

func openLinuxFileDropParent(path string) (int, uint32, error) {
	anchor, owner := linuxFileDropTempBase, uint32(0)
	if path != linuxFileDropTempBase {
		component := filepath.Base(path)
		uid, err := strconv.ParseUint(component, 10, 32)
		if filepath.Dir(path) != linuxFileDropRuntimeBase || err != nil || uid == 0 || uid == uint64(^uint32(0)) ||
			strconv.FormatUint(uid, 10) != component {
			return -1, 0, unix.EINVAL
		}
		anchor, owner = linuxFileDropRuntimeBase, uint32(uid)
	}
	const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC
	fd, err := unix.Openat2(unix.AT_FDCWD, anchor, &unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return -1, 0, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = unix.Close(fd)
		return -1, 0, err
	}
	// /tmp may be shared and writable if the sticky bit isolates owners.
	// The runtime hierarchy must instead be controlled by the system.
	if stat.Uid != 0 || stat.Mode&0o022 != 0 && (owner != 0 || stat.Mode&unix.S_ISVTX == 0) {
		_ = unix.Close(fd)
		return -1, 0, unix.EPERM
	}
	if owner == 0 {
		return fd, owner, nil
	}
	defer unix.Close(fd)
	// systemd can mount a per-user tmpfs at the UID directory itself.
	// Only the subsequent user-controlled child is forbidden to cross
	// mounts, so that a genuine OS-assigned runtime directory still works.
	runtime, err := unix.Openat2(fd, filepath.Base(path), &unix.OpenHow{
		Flags: flags, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return -1, 0, err
	}
	if err := unix.Fstat(runtime, &stat); err != nil {
		_ = unix.Close(runtime)
		return -1, 0, err
	}
	if stat.Uid != owner || stat.Mode&0o077 != 0 {
		_ = unix.Close(runtime)
		return -1, 0, unix.EPERM
	}
	return runtime, owner, nil
}

func (s *linuxSource) matchesLinuxTempEvidence(event Event) bool {
	path := filepath.Dir(event.Path)
	expected, marked := s.tempFileDropMarks[path]
	if !marked || event.UID == nil || int(expected.uid) != *event.UID {
		return false
	}
	rootFD, current, err := openLinuxFileDropRoot(path)
	if err != nil {
		return false
	}
	defer unix.Close(rootFD)
	if current != expected {
		return false
	}
	// The directory mark follows an inode across renames. Bind the reported
	// path to its current regular file via metadata only, and drop a moved,
	// replaced, symlinked, or deleted target that no longer proves the scope.
	fd, err := unix.Openat2(rootFD, filepath.Base(event.Path), &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	var file unix.Stat_t
	return unix.Fstat(fd, &file) == nil && file.Mode&unix.S_IFMT == unix.S_IFREG &&
		int64(file.Dev) == event.FileDevice && file.Ino == event.FileInode
}

// The optional PIDFD information record points to the process that produced
// the event. A numeric PID alone can already refer to another process by
// the time the notification is read.
func fanotifyPIDFD(frame []byte) int {
	const metadataSize = 24
	const infoHeaderSize = 4
	const pidfdSize = 8
	if len(frame) < metadataSize || frame[4] != unix.FANOTIFY_METADATA_VERSION {
		return -1
	}
	offset := int(binary.NativeEndian.Uint16(frame[6:8]))
	if offset < metadataSize || offset > len(frame) {
		return -1
	}
	for offset+infoHeaderSize <= len(frame) {
		info := frame[offset:]
		length := int(binary.NativeEndian.Uint16(info[2:4]))
		if length < infoHeaderSize || length > len(info) {
			return -1
		}
		if info[0] == unix.FAN_EVENT_INFO_TYPE_PIDFD && length == pidfdSize {
			return int(int32(binary.NativeEndian.Uint32(info[4:8])))
		}
		offset += length
	}
	return -1
}

func linuxAccessMode(mask uint64) FileAccess {
	// Notifications can merge. If both occurred on one object for one
	// process, neither occurred in a known order. An ordinary open and a
	// close of a writable descriptor do not establish an access or write.
	switch mask & (unix.FAN_ACCESS | unix.FAN_MODIFY) {
	case unix.FAN_ACCESS:
		return FileAccessRead
	case unix.FAN_MODIFY:
		return FileAccessWrite
	default:
		return ""
	}
}

func linuxFileAccess(fd, pidfd, pid int, path string, mask uint64, received time.Time) Event {
	mode := linuxAccessMode(mask)
	if mode == "" {
		return Event{}
	}
	var file unix.Stat_t
	if err := unix.Fstat(fd, &file); err != nil || file.Mode&unix.S_IFMT != unix.S_IFREG || file.Dev == 0 || file.Ino == 0 {
		return Event{}
	}
	born, ticks := procprobe.FileAccessProcessBirth(pid)
	uid, _ := procprobe.OwnerOfPID(pid)
	// A pidfd becomes readable at exit. If the actor is still live after
	// the reads, procfs could not have exposed an unrelated holder of PID.
	ready, err := unix.Poll([]unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}, 0)
	if err != nil || ready != 0 || born.IsZero() || ticks == 0 || uid == nil {
		return Event{}
	}
	return Event{Kind: KindFileAccess, PID: pid, Path: path, At: received, StartNS: born.UnixNano(),
		UID: uid, FileAccess: mode, FileAccessEvidence: FileAccessEvidenceKernelIO,
		FileDevice: int64(file.Dev), FileInode: file.Ino, NativeStartTicks: ticks, Source: SourceFanotify}
}
