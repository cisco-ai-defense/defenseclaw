// Copyright 2026 Cisco Systems, Inc. and its affiliates
// Copyright (c) 2026 Mike Storm. All rights reserved.
//
// Derived from ShadowClaw -- Universal Shadow AI Detector, by Mike Storm,
// Distinguished Engineer, CCIE Security 13847. Reimplemented in Go and
// absorbed into the DefenseClaw gateway; see NOTICE for the modifications.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package plane

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

// cn_proc protocol constants. These are the netlink connector's ABI and are
// not exported by golang.org/x/sys.
const (
	cnIdxProc = 1
	cnValProc = 1

	procCNMcastListen = 1

	procEventNone = 0x00000000
	procEventFork = 0x00000001
	procEventExec = 0x00000002
	procEventUID  = 0x00000004
	procEventGID  = 0x00000040
	procEventExit = 0x80000000
)

// cnMsg header sizes, in bytes, for the packed netlink payload.
const (
	// procReceiveBuffer is the cn_proc socket's receive buffer.
	procReceiveBuffer = 4 << 20

	nlMsgHdrLen  = 16
	cnMsgHdrLen  = 20
	procEventHdr = 16
)

// linuxSource is Plane C on Linux: cn_proc for process events, fanotify for
// file events.
//
// The two halves are started independently and either can fail alone. cn_proc
// needs CAP_NET_ADMIN in the initial user namespace to join the process
// connector's multicast group; fanotify needs CAP_SYS_ADMIN. A process that
// holds only one of them gets that half with the other honestly reported
// absent, which is strictly better than losing the whole plane to one missing
// capability.
type linuxSource struct {
	buffer *Buffer
	// recv reads one cn_proc datagram; tests replace it.
	recv func(fd int, buffer []byte) (int, error)
	// procOverflows counts cn_proc receive-buffer overflows (ENOBUFS): the
	// kernel dropped process events this source never saw.
	procOverflows atomic.Int64
	// stopped is closed by Close; it ends the loops no descriptor unblocks.
	stopped chan struct{}

	procFD            int
	fanotifyFD        int
	fileDropRequested bool
	fanotifyFileDrop  bool
	fanotifyLive      atomic.Bool
	fileDropRoots     []string
	tempFanotifyFD    int
	tempFanotifyLive  atomic.Bool
	tempFileDropMarks map[string]linuxFileDropRoot

	coverage Coverage
	mu       sync.Mutex
	closed   bool
	wg       sync.WaitGroup

	// Only these narrow directories are marked; wildcard homes are expanded
	// again while the source runs so a newly created session can be watched.
	homeDirs    []string
	markedRoots map[string]struct{}
	markRoot    func(int, credentialRoot) bool
}

// NewSource returns the Linux Plane C source.
func NewSource(homeDirs []string) Source {
	return &linuxSource{buffer: NewBuffer(), homeDirs: append([]string(nil), homeDirs...)}
}

func (s *linuxSource) EnableFileDropAccess() { s.fileDropRequested = true }

func (s *linuxSource) SetFileDropRoots(roots []string) {
	s.fileDropRoots = copyLinuxFileDropRoots(roots)
}

// credentialRoot is one location fanotify marks. A root below a user's home
// sits in a path that user controls, so it is opened with
// openHomeCredentialRoot; a system root is root-owned and marked by path.
type credentialRoot struct {
	// home is the enrolled home the root belongs to; empty for system roots.
	home string
	path string
}

// homeCredentialSuffixes are the home-relative directories worth watching.
var homeCredentialSuffixes = []string{
	".aws", ".ssh", ".config/gcloud", ".kube", ".docker",
	".claude", ".codex", ".cursor", ".openclaw",
}

// credentialRoots are the directories worth watching for credential access and
// agent-config persistence. Chosen narrowly on purpose: fanotify has no path
// filter, so every additional root is delivered events the classifier then has
// to discard.
func credentialRoots(homeDirs []string) []credentialRoot {
	homes := expandHomes(homeDirs)
	roots := make([]credentialRoot, 0, len(homes)*len(homeCredentialSuffixes)+2)
	for _, home := range homes {
		home = strings.TrimSpace(home)
		if home == "" {
			continue
		}
		home = filepath.Clean(home)
		for _, suffix := range homeCredentialSuffixes {
			roots = append(roots, credentialRoot{home: home, path: filepath.Join(home, suffix)})
		}
	}
	return append(roots, credentialRoot{path: "/etc/shadow"}, credentialRoot{path: "/etc/sudoers.d"})
}

// ExpandHomes is homeDirs with each dynamic pattern (/sessions/*) expanded to
// the home directories it matches now: the homes the Cowork VM helper's
// discovery read covers (cowork-1-0-8 GAP-0008), the same ones Plane C
// watches.
func ExpandHomes(homeDirs []string) []string { return expandHomes(homeDirs) }

// expandHomes is homeDirs with each dynamic pattern (/sessions/*) expanded to
// the home directories it matches now.
func expandHomes(homeDirs []string) []string {
	homes := make([]string, 0, len(homeDirs))
	seen := make(map[string]struct{}, len(homeDirs))
	for _, entry := range homeDirs {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.ContainsAny(entry, "*?[]") {
			if !dynamicHomePattern(entry) {
				continue
			}
			matches, err := filepath.Glob(entry)
			if err != nil {
				continue
			}
			for _, match := range matches {
				if len(homes) >= 4096 {
					break
				}
				if info, err := os.Lstat(match); err == nil && info.IsDir() {
					if _, exists := seen[match]; !exists {
						homes = append(homes, match)
						seen[match] = struct{}{}
					}
				}
			}
			continue
		}
		entry = filepath.Clean(entry)
		if _, exists := seen[entry]; !exists {
			homes = append(homes, entry)
			seen[entry] = struct{}{}
		}
	}
	return homes
}

func dynamicHomePattern(home string) bool {
	return strings.HasSuffix(home, "/*") && filepath.IsAbs(home) &&
		filepath.Clean(strings.TrimSuffix(home, "/*")) != "/" &&
		!strings.ContainsAny(strings.TrimSuffix(home, "/*"), "*?[]")
}

// openHomeCredentialRoot opens a credential directory below a user's home so
// it can be marked through the descriptor.
//
// The home's owner controls every path component below the home. Marking by
// path follows symbolic links, so ~/.kube -> /etc would have the privileged
// helper watch a system directory for every process on the host and flood
// the shared event buffer, evicting other users' events. A link that stays
// inside the same home (a dotfile manager's layout) is still honored: the
// root is resolved once, must land strictly inside the resolved home, and is
// then opened one component at a time with O_NOFOLLOW, so a link swapped in
// after the check fails the open instead of being followed. The caller owns
// the returned descriptor.
func openHomeCredentialRoot(home, root string) (int, error) {
	resolvedHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		return -1, fmt.Errorf("resolve home %s: %w", home, err)
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return -1, fmt.Errorf("resolve credential root %s: %w", root, err)
	}
	rel, err := filepath.Rel(resolvedHome, resolved)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
		return -1, fmt.Errorf("credential root %s resolves to %s, outside its home %s", root, resolved, resolvedHome)
	}
	fd, err := unix.Open(resolvedHome, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open home %s: %w", resolvedHome, err)
	}
	components := strings.Split(rel, "/")
	for i, component := range components {
		flags := unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if i == len(components)-1 {
			// fanotify_mark resolves a descriptor with fdget, which refuses
			// O_PATH descriptors, so the last component is really opened.
			flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
		}
		next, openErr := unix.Openat(fd, component, flags, 0)
		_ = unix.Close(fd)
		if openErr != nil {
			return -1, fmt.Errorf("open credential root %s at %q: %w", root, component, openErr)
		}
		fd = next
	}
	return fd, nil
}

func (s *linuxSource) Events() <-chan Event { return s.buffer.Events() }
func (s *linuxSource) Coverage() Coverage {
	coverage := s.coverage
	coverage.FileDropAccess = s.tempFanotifyLive.Load() || s.fanotifyFileDrop && s.fanotifyLive.Load()
	if limitation := s.tempFileDropLimitation(); limitation != "" {
		coverage.Limitations = append(append([]string(nil), coverage.Limitations...), limitation)
	}
	return WithBufferDrops(WithKernelOverflows(coverage, s.kernelOverflows()), s.bufferDropped(), SensorEventBuffer)
}

// kernelOverflows is how many times the cn_proc receive buffer overflowed
// (ENOBUFS): the kernel dropped process events this source never saw.
func (s *linuxSource) kernelOverflows() int64 { return s.procOverflows.Load() }

// bufferDropped is how many events this source's own buffer dropped under
// back-pressure, after the kernel delivered them (GAP-0071).
func (s *linuxSource) bufferDropped() int64 {
	if s.buffer == nil {
		return 0
	}
	return s.buffer.Dropped()
}

func (s *linuxSource) Start(ctx context.Context) error {
	procErr := s.startProcessConnector()
	fanErr := s.startFanotify()
	s.startTempFanotify()

	if procErr != nil && fanErr != nil && !s.tempFanotifyLive.Load() {
		// Neither half came up. That is a real failure rather than degraded
		// coverage, and the caller needs both reasons to fix it.
		return fmt.Errorf("plane: linux plane C unavailable: cn_proc: %v; fanotify: %v", procErr, fanErr)
	}

	coverage := Coverage{}
	switch {
	case procErr == nil && fanErr == nil:
		coverage.Mechanism = "netlink process connector (cn_proc) + fanotify"
		coverage.Kinds = []Kind{KindExec, KindExit, KindFileRead, KindFileWrite, KindPrivilege}
	case procErr == nil:
		coverage.Mechanism = "netlink process connector (cn_proc) only"
		coverage.Kinds = []Kind{KindExec, KindExit, KindPrivilege}
		coverage.MissingKinds = []Kind{KindFileRead, KindFileWrite}
		coverage.Limitations = []string{
			"file events need fanotify, which needs CAP_SYS_ADMIN: " + fanErr.Error(),
		}
	case fanErr == nil:
		coverage.Mechanism = "fanotify only"
		coverage.Kinds = []Kind{KindFileRead, KindFileWrite}
		coverage.MissingKinds = []Kind{KindExec, KindExit, KindPrivilege}
		coverage.Limitations = []string{
			"process events need the netlink connector: " + procErr.Error(),
		}
	default:
		coverage.Mechanism = "fanotify (scoped file-drop access only)"
		coverage.MissingKinds = []Kind{KindExec, KindExit, KindPrivilege, KindFileRead, KindFileWrite}
		coverage.Limitations = []string{
			"process events need the netlink connector: " + procErr.Error(),
			"ordinary file events need fanotify credential marks: " + fanErr.Error(),
		}
	}
	s.coverage = coverage

	s.stopped = make(chan struct{})
	if procErr == nil {
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.readProcessConnector(ctx) }()
		if !clientImages.off.Load() {
			s.wg.Add(1)
			go func() { defer s.wg.Done(); s.prewarm(ctx) }()
		}
	}
	s.startFanotifyReaders(ctx)
	if fanErr == nil {
		for _, home := range s.homeDirs {
			if dynamicHomePattern(home) {
				s.wg.Add(1)
				go func() { defer s.wg.Done(); s.refreshHomeRoots(ctx) }()
				break
			}
		}
	}
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	return nil
}

func (s *linuxSource) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	if s.stopped != nil {
		close(s.stopped)
	}
	procFD, fanFD, tempFD := s.procFD, s.fanotifyFD, s.tempFanotifyFD
	s.procFD, s.fanotifyFD, s.tempFanotifyFD = -1, -1, -1
	s.mu.Unlock()

	// Closing the descriptors is what unblocks the readers.
	if procFD > 0 {
		_ = unix.Close(procFD)
	}
	if fanFD > 0 {
		_ = unix.Close(fanFD)
	}
	s.wg.Wait()
	// The temp reader polls with a short deadline and observes closed. Keep
	// its descriptor open until it exits so a concurrent helper subscription
	// cannot reuse the descriptor while this reader is still in a syscall.
	if tempFD >= 0 && len(s.tempFileDropMarks) > 0 {
		_ = unix.Close(tempFD)
	}
	s.buffer.Close()
	return nil
}

// startProcessConnector opens the cn_proc netlink socket and subscribes.
func (s *linuxSource) startProcessConnector() error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_CONNECTOR)
	if err != nil {
		return fmt.Errorf("socket: %w", err)
	}
	// Pid 0 lets the kernel assign the port. The sensor helper opens one
	// source per gateway subscription in one process, and a second bind to
	// the process id failed with "address already in use", leaving a
	// reconnected gateway on fanotify alone (GAP-1418).
	if err := unix.Bind(fd, &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK, Groups: cnIdxProc,
	}); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("bind: %w", err)
	}
	// A burst of execs outruns the default receive buffer. The forced size
	// needs CAP_NET_ADMIN, which the sensor helper units keep for this;
	// without it SO_RCVBUF is capped by net.core.rmem_max.
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, procReceiveBuffer) != nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, procReceiveBuffer)
	}
	if err := unix.Sendto(fd, listenMessage(), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("subscribe: %w", err)
	}
	s.procFD = fd
	return nil
}

// listenMessage builds the PROC_CN_MCAST_LISTEN request.
func listenMessage() []byte {
	const payload = cnMsgHdrLen + 4
	message := make([]byte, nlMsgHdrLen+payload)
	binary.LittleEndian.PutUint32(message[0:], uint32(len(message))) // nlmsg_len
	binary.LittleEndian.PutUint16(message[4:], unix.NLMSG_DONE)      // nlmsg_type
	binary.LittleEndian.PutUint16(message[6:], 0)                    // nlmsg_flags
	binary.LittleEndian.PutUint32(message[8:], 0)                    // nlmsg_seq
	binary.LittleEndian.PutUint32(message[12:], uint32(os.Getpid())) // nlmsg_pid

	body := message[nlMsgHdrLen:]
	binary.LittleEndian.PutUint32(body[0:], cnIdxProc) // cb_id.idx
	binary.LittleEndian.PutUint32(body[4:], cnValProc) // cb_id.val
	binary.LittleEndian.PutUint32(body[8:], 0)         // seq
	binary.LittleEndian.PutUint32(body[12:], 0)        // ack
	binary.LittleEndian.PutUint16(body[16:], 4)        // len
	binary.LittleEndian.PutUint16(body[18:], 0)        // flags
	binary.LittleEndian.PutUint32(body[20:], procCNMcastListen)
	return message
}

func (s *linuxSource) readProcessConnector(ctx context.Context) {
	buffer := make([]byte, 8192)
	for {
		if ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		fd := s.procFD
		s.mu.Unlock()
		if fd <= 0 {
			return
		}
		recv := s.recv
		if recv == nil {
			recv = func(fd int, buffer []byte) (int, error) {
				read, _, err := unix.Recvfrom(fd, buffer, 0)
				return read, err
			}
		}
		read, err := recv(fd, buffer)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			if err == unix.ENOBUFS {
				// The kernel dropped events while the buffer was full. That is
				// loss to report, not the end of the stream.
				s.procOverflows.Add(1)
				continue
			}
			// EBADF is the ordinary shutdown path: Close() closed the socket
			// out from under this read.
			return
		}
		s.decodeProcessMessages(buffer[:read])
	}
}

// decodeProcessMessages walks the netlink messages in one datagram.
func (s *linuxSource) decodeProcessMessages(data []byte) {
	for len(data) >= nlMsgHdrLen {
		length := int(binary.LittleEndian.Uint32(data[0:]))
		if length < nlMsgHdrLen || length > len(data) {
			return
		}
		body := data[nlMsgHdrLen:length]
		if len(body) >= cnMsgHdrLen+procEventHdr {
			s.decodeProcessEvent(body[cnMsgHdrLen:])
		}
		// Netlink messages are 4-byte aligned.
		aligned := (length + 3) &^ 3
		if aligned >= len(data) {
			return
		}
		data = data[aligned:]
	}
}

// decodeProcessEvent decodes one proc_event.
//
// The layout is: what(u32) cpu(u32) timestamp_ns(u64) then a union. Only the
// members this sensor uses are read; every other `what` is skipped rather than
// guessed at.
func (s *linuxSource) decodeProcessEvent(body []byte) {
	if len(body) < procEventHdr {
		return
	}
	what := binary.LittleEndian.Uint32(body[0:])
	union := body[procEventHdr:]
	now := time.Now()

	switch what {
	case procEventNone:
		return
	case procEventExec:
		// exec_proc_event: process_pid(u32) process_tgid(u32)
		if len(union) < 8 {
			return
		}
		pid := int(binary.LittleEndian.Uint32(union[0:]))
		s.pushProcess(KindExec, pid, now, false)
	case procEventFork:
		// fork_proc_event: parent_pid parent_tgid child_pid child_tgid
		if len(union) < 16 {
			return
		}
		child := int(binary.LittleEndian.Uint32(union[8:]))
		s.pushProcess(KindExec, child, now, true)
	case procEventExit:
		if len(union) < 8 {
			return
		}
		pid := int(binary.LittleEndian.Uint32(union[0:]))
		s.buffer.Push(Event{Kind: KindExit, PID: pid, At: now})
	case procEventUID, procEventGID:
		// id_proc_event: process_pid process_tgid r{ruid|rgid} e{euid|egid}
		if len(union) < 16 {
			return
		}
		pid := int(binary.LittleEndian.Uint32(union[0:]))
		effective := binary.LittleEndian.Uint32(union[12:])
		kind, label := "uid", "euid"
		if what == procEventGID {
			kind, label = "gid", "egid"
		}
		event := s.describe(pid)
		event.Kind = KindPrivilege
		event.At = now
		event.Detail = fmt.Sprintf("%s change: %s=%d", kind, label, effective)
		s.buffer.Push(event)
	}
}

// pushProcess enriches a bare pid from /proc and queues it.
//
// The read races the process: a short-lived `cat` can exit before this runs.
// A partially-read event is still worth delivering -- the pid and the exec
// itself are the lineage fact -- so missing fields are left zero rather than
// dropping the event.
//
// The /proc reads race an exec too. A fork is delivered as an exec of the
// child, which still runs its parent's image with its parent's command line
// until it execs; if it execs while it is described, its command line and its
// image would come from different programs. So a Claude-layout image is opened
// before the command line is read -- the open pins the image -- and the read
// counts only if /proc/<pid>/exe still names that image afterwards; otherwise
// it is retried. Only such a snapshot carries the image identity, so a
// command line is never paired with an image it did not run under
// (R108-COWORK-3). A process that never reads stable keeps no command line.
func (s *linuxSource) pushProcess(kind Kind, pid int, at time.Time, fromFork bool) {
	var (
		event    Event
		image    imageKey
		pinned   *os.File
		version  string
		identity bool
		execed   bool
		vanished bool
	)
	for attempt := 0; attempt < 3; attempt++ {
		if pinned != nil {
			pinned.Close()
			pinned = nil
		}
		var path string
		var live bool
		path, image, live = procImage(pid)
		version = ""
		if live && kind == KindExec {
			if version = claudeImageVersion(path); version != "" {
				pinned = pinProcImage(pid, image)
			}
		}
		if procSnapshotHook != nil {
			procSnapshotHook("pinned")
		}
		event = s.describe(pid)
		if procSnapshotHook != nil {
			procSnapshotHook("described")
		}
		afterPath, afterImage, afterLive := procImage(pid)
		// A process that exited keeps what was read (a short-lived cat is
		// still worth its command line); one that now runs another image is
		// read again.
		execed = live && afterLive && (afterPath != path || afterImage != image)
		if !execed {
			identity = live && afterLive && version != "" && pinned != nil
			vanished = live && !afterLive
			break
		}
	}
	event.Kind = kind
	event.At = at
	event.Fork = fromFork
	if execed {
		// The process kept exec-ing while it was read, so its command line
		// may be another program's. Its new image has an exec event of its
		// own; this one keeps the lineage facts only.
		event.Cmdline = ""
	}
	if vanished && version != "" {
		// A client-layout process gone before the read was checked cannot be
		// identified. A fork of the client that ran a quick tool command (ls,
		// cat) and exited still carries the client's command line, which its
		// parent's own exec already carries with the identity; classifying
		// that copy reported the client as an MCP server (cowork-1-0-8
		// VERIFY-row3-r2), so a fork keeps the lineage facts only. An exec
		// event's command line is that program's own and is kept, classified
		// as any unidentified exec is.
		if fromFork {
			event.Cmdline = ""
		}
		version = ""
	}
	var delivery *digestDelivery
	if identity {
		// A fork's digest is never waited for (its exec has an event of its
		// own), so it takes no waiter: read, or failed while hashing.
		var follow func(string, bool)
		if !fromFork {
			delivery = newDigestDelivery(s.pushUnlessClosed, pid, at)
			delivery.version, follow = version, delivery.follow
		}
		event.ImageVersion = version
		event.ImageSHA256, event.ImageDigestState = clientImages.digestOf(
			pinned, image, eventAccount(event), follow)
		pinned = nil
	} else if version != "" && !execed {
		event.ImageVersion, event.ImageDigestState = version, DigestFailed
	}
	if pinned != nil {
		pinned.Close()
	}
	s.buffer.Push(event)
	if delivery != nil {
		delivery.execSent()
	}
}

// pushUnlessClosed delivers an event from outside the readers (an image
// digest read after its exec went out); nothing once the source is closed.
func (s *linuxSource) pushUnlessClosed(event Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.buffer.Push(event)
	}
}

// procSnapshotHook runs between the steps of pushProcess's snapshot; tests
// set it to exec a process mid-read.
var procSnapshotHook func(stage string)

func (s *linuxSource) describe(pid int) Event {
	event := Event{PID: pid}
	base := filepath.Join("/proc", strconv.Itoa(pid))
	if raw, err := os.ReadFile(filepath.Join(base, "stat")); err == nil {
		if open, closeIdx := bytes.IndexByte(raw, '('), bytes.LastIndexByte(raw, ')'); open >= 0 && closeIdx > open {
			event.Name = string(raw[open+1 : closeIdx])
			if fields := strings.Fields(string(raw[closeIdx+1:])); len(fields) > 1 {
				event.PPID, _ = strconv.Atoi(fields[1])
			}
		}
	}
	if raw, err := os.ReadFile(filepath.Join(base, "cmdline")); err == nil && len(raw) > 0 {
		parts := bytes.Split(bytes.TrimRight(raw, "\x00"), []byte{0})
		words := make([]string, 0, len(parts))
		for _, part := range parts {
			if len(part) > 0 {
				words = append(words, string(part))
			}
		}
		event.Cmdline = strings.Join(words, " ")
	}
	event.ResponsiblePID = event.PPID
	// The account that owns the process, while it still exists: a session
	// that exits before the next poll is otherwise unattributed (GAP-1389).
	event.UID, event.User = procprobe.OwnerOfPID(pid)
	return event
}

// startFanotify opens a notification-class fanotify group and marks the
// credential roots.
func (s *linuxSource) startFanotify() error {
	if s.fileDropRequested {
		if err := s.openFanotify(unix.FAN_REPORT_PIDFD); err == nil {
			return nil
		}
	}
	return s.openFanotify(0)
}

func (s *linuxSource) openFanotify(flags uint) error {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK|flags, unix.O_RDONLY)
	if err != nil {
		return fmt.Errorf("fanotify_init: %w", err)
	}
	s.fanotifyFileDrop = flags&unix.FAN_REPORT_PIDFD != 0
	marked := s.markCredentialRoots(fd)
	if marked == 0 {
		_ = unix.Close(fd)
		s.fanotifyFileDrop = false
		return fmt.Errorf("no credential root could be marked")
	}
	s.fanotifyFD = fd
	s.fanotifyLive.Store(true)
	return nil
}

func (s *linuxSource) markCredentialRoots(fd int) int {
	if s.markedRoots == nil {
		s.markedRoots = make(map[string]struct{})
	}
	mark := s.markRoot
	if mark == nil {
		mark = markLinuxCredentialRoot
		if s.fanotifyFileDrop {
			mark = func(fd int, root credentialRoot) bool {
				return markLinuxCredentialRootWithMask(fd, root, linuxCredentialMask|unix.FAN_ACCESS)
			}
		}
	}
	marked := 0
	for _, root := range credentialRoots(s.homeDirs) {
		if _, exists := s.markedRoots[root.path]; exists {
			continue
		}
		if mark(fd, root) {
			s.markedRoots[root.path] = struct{}{}
			marked++
		}
	}
	return marked
}

const linuxCredentialMask = unix.FAN_OPEN | unix.FAN_MODIFY | unix.FAN_CLOSE_WRITE | unix.FAN_EVENT_ON_CHILD

func markLinuxCredentialRoot(fd int, root credentialRoot) bool {
	return markLinuxCredentialRootWithMask(fd, root, linuxCredentialMask)
}

func markLinuxCredentialRootWithMask(fd int, root credentialRoot, mask uint64) bool {
	if root.home != "" {
		// A root in a user's home is marked through a descriptor that
		// was opened without following links.
		rootFD, openErr := openHomeCredentialRoot(root.home, root.path)
		if openErr != nil {
			return false
		}
		markErr := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_ONLYDIR, mask, rootFD, "")
		_ = unix.Close(rootFD)
		return markErr == nil
	}
	if _, statErr := os.Stat(root.path); statErr != nil {
		return false
	}
	if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD, mask, unix.AT_FDCWD, root.path); err != nil {
		return false
	}
	return true
}

func (s *linuxSource) refreshHomeRoots(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.mu.Lock()
			fd, closed := s.fanotifyFD, s.closed
			s.mu.Unlock()
			if closed || fd <= 0 {
				return
			}
			s.markCredentialRoots(fd)
		}
	}
}

func (s *linuxSource) startFanotifyReaders(ctx context.Context) {
	if s.fanotifyLive.Load() {
		s.wg.Add(1)
		go func() { defer s.wg.Done(); defer s.fanotifyLive.Store(false); s.readFanotify(ctx, false) }()
	}
	if s.tempFanotifyLive.Load() {
		s.wg.Add(1)
		go func() { defer s.wg.Done(); defer s.tempFanotifyLive.Store(false); s.readFanotify(ctx, true) }()
	}
}

func (s *linuxSource) readFanotify(ctx context.Context, temp bool) {
	buffer := make([]byte, 8192)
	for {
		if ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		fd := s.fanotifyFD
		if temp {
			fd = s.tempFanotifyFD
		}
		s.mu.Unlock()
		if fd < 0 || (!temp && fd == 0) {
			return
		}
		read, err := unix.Read(fd, buffer)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				// Non-blocking group with nothing pending. Poll rather than
				// spin, so an idle host costs nothing.
				if !s.waitReadable(ctx, fd) {
					return
				}
				continue
			}
			return
		}
		s.decodeFanotify(buffer[:read], temp)
	}
}

// waitReadable blocks until the group has data, the context ends, or the
// descriptor closes. Returns false when the reader should stop.
func (s *linuxSource) waitReadable(ctx context.Context, fd int) bool {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		if ctx.Err() != nil {
			return false
		}
		s.mu.Lock()
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return false
		}
		count, err := unix.Poll(fds, 500)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return false
		}
		if count > 0 {
			return true
		}
	}
}

// decodeFanotify walks the fanotify_event_metadata records in one read.
func (s *linuxSource) decodeFanotify(data []byte, temp bool) {
	const metadataLen = 24 // sizeof(struct fanotify_event_metadata)
	// A notification has no occurrence timestamp. Sharing receipt time
	// within a read prevents us from inventing order within that batch.
	now := time.Now()
	for len(data) >= metadataLen {
		length := int(binary.LittleEndian.Uint32(data[0:]))
		if length < metadataLen || length > len(data) {
			return
		}
		mask := binary.LittleEndian.Uint64(data[8:])
		fd := int32(binary.LittleEndian.Uint32(data[16:]))
		pid := int(binary.LittleEndian.Uint32(data[20:]))

		pidfd := -1
		if s.fanotifyFileDrop || temp {
			pidfd = fanotifyPIDFD(data[:length])
		}
		if fd >= 0 {
			path := resolveFD(int(fd))
			var proof Event
			if path != "" && pid > 0 && pid != os.Getpid() && pidfd >= 0 {
				proof = linuxFileAccess(int(fd), pidfd, pid, path, mask, now)
			}
			// The descriptor must be closed even when the path is unresolvable,
			// or the group leaks one per event and eventually stops delivering.
			_ = unix.Close(int(fd))
			if proof.FileAccess != "" && (!temp || s.matchesLinuxTempEvidence(proof)) {
				s.buffer.Push(proof)
			}
			if !temp && path != "" && pid != os.Getpid() && (mask&linuxCredentialMask != 0 || !s.fanotifyFileDrop) {
				kind := KindFileRead
				if mask&(unix.FAN_MODIFY|unix.FAN_CLOSE_WRITE) != 0 {
					kind = KindFileWrite
				}
				event := s.describe(pid)
				event.Kind = kind
				event.Path = path
				event.At = now
				s.buffer.Push(event)
			}
		}
		if pidfd >= 0 {
			_ = unix.Close(pidfd)
		}
		data = data[length:]
	}
}

func resolveFD(fd int) string {
	link, err := os.Readlink(filepath.Join("/proc/self/fd", strconv.Itoa(fd)))
	if err != nil {
		return ""
	}
	return link
}
