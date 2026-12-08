// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package fsres

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// ErrShareUnanswered is returned when a network share path is refused (remote
// host) or a local share probe does not answer within the bounded wait.
var ErrShareUnanswered = errors.New("fsres: network share did not answer in time")

const (
	shareProbeLimit  = 64
	shareDeadAfter   = 2 * time.Second
	shareQuietFor    = 60 * time.Second
	shareAnsweredFor = 30 * time.Second
)

var (
	// shareAnswerWait bounds how long a local share probe is waited on before
	// failing closed as unanswered. Injectable in tests.
	shareAnswerWait = 750 * time.Millisecond

	// shareRootOf returns the network share volume root for path ("" for local
	// paths). Injectable in tests so POSIX hosts can exercise the share gate.
	shareRootOf = defaultShareRoot

	// shareOfThisMachineFn reports whether a share root names this machine.
	// Remote shares are never contacted (GAP-1074). Injectable in tests.
	shareOfThisMachineFn = shareOfThisMachine

	// probeShareFn probes a local share root. Injectable in tests.
	probeShareFn = func(root string) {
		_, _ = os.Stat(root)
	}
)

type shareProbe struct {
	started time.Time
	took    time.Duration
	done    chan struct{}
}

var shareProbes = struct {
	mu     sync.Mutex
	probes map[string]*shareProbe
}{}

func defaultShareRoot(p string) string {
	if runtime.GOOS != "windows" {
		return ""
	}
	root, _ := windowsShareRoot(p)
	return root
}

// checkShareGate guards a filesystem read against blocking SMB connects.
// Remote shares are never probed and fail closed immediately; loopback/local
// shares are probed once in the background and waited on for at most
// shareAnswerWait.
func checkShareGate(p string) bool {
	root := shareRootOf(p)
	if root == "" {
		return false
	}
	if !shareOfThisMachineFn(root) {
		return true
	}
	return askLocalShare(root)
}

func askLocalShare(root string) bool {
	key := strings.ToLower(filepath.ToSlash(root))
	now := time.Now()

	shareProbes.mu.Lock()
	probe := shareProbes.probes[key]
	if probe != nil {
		select {
		case <-probe.done:
			finished := probe.started.Add(probe.took)
			dead := probe.took > shareDeadAfter
			switch {
			case dead && now.Sub(finished) < shareQuietFor:
				shareProbes.mu.Unlock()
				return true
			case !dead && now.Sub(finished) < shareAnsweredFor:
				shareProbes.mu.Unlock()
				return false
			}
			probe = nil
		default:
		}
	}
	if probe == nil {
		if shareProbes.probes == nil {
			shareProbes.probes = make(map[string]*shareProbe)
		}
		if len(shareProbes.probes) >= shareProbeLimit && !evictCompletedProbesLocked() {
			shareProbes.mu.Unlock()
			return true
		}
		probe = &shareProbe{started: now, done: make(chan struct{})}
		shareProbes.probes[key] = probe
		ask := probeShareFn
		go func(pr *shareProbe) {
			ask(root + string(filepath.Separator))
			pr.took = time.Since(pr.started)
			close(pr.done)
		}(probe)
	}
	shareProbes.mu.Unlock()

	wait := shareAnswerWait - time.Since(probe.started)
	if wait <= 0 {
		select {
		case <-probe.done:
			return probe.took > shareDeadAfter
		default:
			return true
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-probe.done:
		return probe.took > shareDeadAfter
	case <-timer.C:
		return true
	}
}

func evictCompletedProbesLocked() bool {
	evicted := false
	for k, p := range shareProbes.probes {
		select {
		case <-p.done:
			delete(shareProbes.probes, k)
			evicted = true
		default:
		}
	}
	return evicted
}

// Lstat performs a share-bounded os.Lstat. Remote or timed-out network shares
// return a *fs.PathError wrapping ErrShareUnanswered without blocking.
func Lstat(name string) (os.FileInfo, error) {
	info, _, err := gatedLstat(name)
	return info, err
}

func gatedLstat(name string) (os.FileInfo, bool, error) {
	if checkShareGate(name) {
		return nil, true, &fs.PathError{Op: "lstat", Path: name, Err: ErrShareUnanswered}
	}
	info, err := os.Lstat(name)
	return info, false, err
}

func gatedStat(name string) (os.FileInfo, bool, error) {
	if checkShareGate(name) {
		return nil, true, &fs.PathError{Op: "stat", Path: name, Err: ErrShareUnanswered}
	}
	info, err := os.Stat(name)
	return info, false, err
}

func gatedReadlink(name string) (string, bool, error) {
	if checkShareGate(name) {
		return "", true, &fs.PathError{Op: "readlink", Path: name, Err: ErrShareUnanswered}
	}
	target, err := os.Readlink(name)
	return target, false, err
}

// windowsShareRoot parses every Windows network-share spelling (UNC, WebDAV,
// \\?\UNC, \\.\UNC, \??\UNC, Global\UNC, GLOBALROOT\Device\Mup,
// LanmanRedirector, WebDavRedirector) into (shareRoot, server). Pure text logic
// so tests on any OS verify Windows share spellings.
func windowsShareRoot(p string) (root, server string) {
	if len(p) < 2 || !winSlash(p[0]) {
		return "", ""
	}
	if len(p) >= 4 && p[1] == '?' && p[2] == '?' && winSlash(p[3]) {
		return windowsDeviceShare(p, 4)
	}
	if !winSlash(p[1]) {
		return "", ""
	}
	if len(p) >= 3 && (p[2] == '?' || p[2] == '.') && (len(p) == 3 || winSlash(p[3])) {
		return windowsDeviceShare(p, 4)
	}
	return windowsUNCShare(p, 2)
}

func windowsDeviceShare(p string, i int) (root, server string) {
	const (
		dosDevices = iota
		objectRoot
	)
	space := dosDevices
	for i < len(p) {
		var elem string
		elem, i = winPathElem(p, i)
		switch space {
		case dosDevices:
			switch {
			case strings.EqualFold(elem, "UNC"):
				return windowsUNCShare(p, i)
			case strings.EqualFold(elem, "Global"):
			case strings.EqualFold(elem, "GLOBALROOT"):
				space = objectRoot
			default:
				return "", ""
			}
		case objectRoot:
			switch {
			case strings.EqualFold(elem, "??"), strings.EqualFold(elem, "GLOBAL??"), strings.EqualFold(elem, "DosDevices"):
				space = dosDevices
			case strings.EqualFold(elem, "Device"):
				device, next := winPathElem(p, i)
				if !winNetworkRedirector(device) {
					return "", ""
				}
				i = next
				for {
					part, after := winPathElem(p, i)
					if !strings.HasPrefix(part, ";") {
						break
					}
					i = after
				}
				return windowsUNCShare(p, i)
			default:
				return "", ""
			}
		}
	}
	return "", ""
}

func winNetworkRedirector(device string) bool {
	return strings.EqualFold(device, "Mup") ||
		strings.EqualFold(device, "LanmanRedirector") ||
		strings.EqualFold(device, "WebDavRedirector")
}

func windowsUNCShare(p string, i int) (root, server string) {
	for i < len(p) && winSlash(p[i]) {
		i++
	}
	server, next := winPathElem(p, i)
	if server == "" {
		return "", ""
	}
	end := i + len(server)
	for next < len(p) && winSlash(p[next]) {
		next++
	}
	if share, _ := winPathElem(p, next); share != "" {
		end = next + len(share)
	}
	return p[:end], server
}

func winPathElem(p string, i int) (elem string, next int) {
	j := i
	for j < len(p) && !winSlash(p[j]) {
		j++
	}
	if j < len(p) {
		return p[i:j], j + 1
	}
	return p[i:j], j
}

func winSlash(c byte) bool { return c == '\\' || c == '/' }

var localHostNames = sync.OnceValue(func() []string {
	name, err := os.Hostname()
	if err != nil {
		return nil
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" {
		return nil
	}
	short, _, _ := strings.Cut(name, ".")
	if short != "" && short != name {
		return []string{name, short}
	}
	return []string{name}
})

func shareOfThisMachine(root string) bool {
	_, server := windowsShareRoot(root)
	host, _, _ := strings.Cut(server, "@")
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	switch host {
	case "localhost", "localhost.localdomain", "--1.ipv6-literal.net", "0--1.ipv6-literal.net":
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback()
	}
	return host != "" && slices.Contains(localHostNames(), host)
}
