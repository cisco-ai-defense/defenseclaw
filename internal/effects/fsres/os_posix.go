// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package fsres

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

const maxLinkDepth = 40

// OSResolver follows symlinks on the local POSIX filesystem using bounded,
// share-gated reads. It supports non-existent leaves (for write/redirect
// targets), fails closed on step-ups across missing or dangling components,
// interprets /proc/self/cwd using the event CWD rather than the gateway's own
// CWD, and caps symlink traversals at maxLinkDepth (40).
type osLstatEntry struct {
	info       os.FileInfo
	unanswered bool
	err        error
}

type osReadlinkEntry struct {
	target     string
	unanswered bool
	err        error
}

type OSResolver struct {
	cwd       string
	mu        sync.RWMutex
	lstatC    map[string]osLstatEntry
	readlinkC map[string]osReadlinkEntry
}

// withComponentCache returns an isolated OSResolver clone owning fresh
// per-call component caches so NewMemo never mutates a shared base resolver.
func (o *OSResolver) withComponentCache() Resolver {
	return &OSResolver{
		cwd:       o.cwd,
		lstatC:    make(map[string]osLstatEntry),
		readlinkC: make(map[string]osReadlinkEntry),
	}
}

func (o *OSResolver) cachedLstat(name string) (os.FileInfo, bool, error) {
	o.mu.RLock()
	if o.lstatC != nil {
		if e, ok := o.lstatC[name]; ok {
			o.mu.RUnlock()
			return e.info, e.unanswered, e.err
		}
	}
	o.mu.RUnlock()
	info, unans, err := gatedLstat(name)
	o.mu.Lock()
	if o.lstatC != nil {
		o.lstatC[name] = osLstatEntry{info: info, unanswered: unans, err: err}
	}
	o.mu.Unlock()
	return info, unans, err
}

func (o *OSResolver) cachedReadlink(name string) (string, bool, error) {
	o.mu.RLock()
	if o.readlinkC != nil {
		if e, ok := o.readlinkC[name]; ok {
			o.mu.RUnlock()
			return e.target, e.unanswered, e.err
		}
	}
	o.mu.RUnlock()
	target, unans, err := gatedReadlink(name)
	o.mu.Lock()
	if o.readlinkC != nil {
		o.readlinkC[name] = osReadlinkEntry{target: target, unanswered: unans, err: err}
	}
	o.mu.Unlock()
	return target, unans, err
}

// NewOS returns a share-bounded OS resolver for the local host. cwd is the
// event's working directory used to expand /proc/self/cwd aliases (empty means
// /proc/self/cwd cannot be resolved and fails closed).
func NewOS(cwd string) *OSResolver {
	return &OSResolver{cwd: cwd}
}

// OS is an alias for NewOS returning the Resolver interface.
func OS(cwd string) Resolver {
	return NewOS(cwd)
}

// Lstat implements Lstatter using the share-bounded filesystem reader.
func (o *OSResolver) Lstat(path string) (os.FileInfo, error) {
	return Lstat(path)
}

// ExpandShortPath implements ShortPathExpander. POSIX hosts have no 8.3 short
// names.
func (o *OSResolver) ExpandShortPath(string) (string, bool) {
	return "", false
}

// Resolve implements Resolver for POSIX paths on a POSIX host. Windows paths
// name no file on this filesystem and return LinkNone without reading disk.
func (o *OSResolver) Resolve(p string, flavor effects.Flavor) Resolution {
	if flavor == effects.FlavorWindows {
		return Resolution{Link: effects.LinkNone, Exists: Unknown, IsDir: Unknown, IsSymlink: Unknown}
	}
	if p == "" || !strings.HasPrefix(p, "/") {
		return Resolution{Link: effects.LinkUnresolved, Exists: Unknown, IsDir: Unknown, IsSymlink: Unknown}
	}

	// Interpret /proc/self/cwd using the event CWD, never the gateway process's
	// own working directory. Walk any suffix before cleaning ".." so directory
	// links keep their physical meaning.
	if p == "/proc/self/cwd" || strings.HasPrefix(p, "/proc/self/cwd/") {
		return o.resolveProcSelfCWD(p)
	}

	linksUsed := 0
	resolved, followed, unanswered, ok := o.walkPosix("", p, &linksUsed)
	isSym := o.observeIsSymlink(p)
	if !ok {
		return Resolution{
			Link:       effects.LinkUnresolved,
			Exists:     Unknown,
			IsDir:      Unknown,
			IsSymlink:  isSym,
			Unanswered: unanswered,
		}
	}

	exists, isDir, statUnanswered := o.observeResolvedTarget(resolved)
	if statUnanswered {
		return Resolution{
			Link:       effects.LinkUnresolved,
			Exists:     Unknown,
			IsDir:      Unknown,
			IsSymlink:  isSym,
			Unanswered: true,
		}
	}

	res := Resolution{
		Link:      effects.LinkNone,
		Exists:    exists,
		IsDir:     isDir,
		IsSymlink: isSym,
	}
	if followed {
		res.Link = effects.LinkFollowed
		res.Physical = resolved
	} else if resolved != p {
		res.Physical = resolved
	}
	return res
}

func (o *OSResolver) resolveProcSelfCWD(p string) Resolution {
	if o.cwd == "" || !strings.HasPrefix(o.cwd, "/") {
		return Resolution{Link: effects.LinkUnresolved, Exists: Unknown, IsDir: Unknown, IsSymlink: Unknown}
	}
	linksUsed := 0
	physicalCWD, _, unanswered, ok := o.walkPosix("", o.cwd, &linksUsed)
	if !ok {
		return Resolution{
			Link:       effects.LinkUnresolved,
			Exists:     Unknown,
			IsDir:      Unknown,
			IsSymlink:  Unknown,
			Unanswered: unanswered,
		}
	}
	if p == "/proc/self/cwd" {
		exists, isDir, statUnanswered := o.observeResolvedTarget(physicalCWD)
		if statUnanswered {
			return Resolution{Link: effects.LinkUnresolved, Unanswered: true}
		}
		return Resolution{
			Physical:  physicalCWD,
			Link:      effects.LinkFollowed,
			Exists:    exists,
			IsDir:     isDir,
			IsSymlink: Yes,
		}
	}
	suffix := strings.TrimPrefix(p, "/proc/self/cwd/")
	combined := strings.TrimRight(physicalCWD, "/") + "/" + suffix
	linksUsed = 0
	resolved, _, unanswered, ok := o.walkPosix("", combined, &linksUsed)
	if !ok {
		return Resolution{
			Link:       effects.LinkUnresolved,
			Exists:     Unknown,
			IsDir:      Unknown,
			IsSymlink:  o.observeIsSymlink(combined),
			Unanswered: unanswered,
		}
	}
	exists, isDir, statUnanswered := o.observeResolvedTarget(resolved)
	if statUnanswered {
		return Resolution{Link: effects.LinkUnresolved, Unanswered: true}
	}
	return Resolution{
		Physical:  resolved,
		Link:      effects.LinkFollowed,
		Exists:    exists,
		IsDir:     isDir,
		IsSymlink: o.observeIsSymlink(combined),
	}
}

// walkPosix walks p component-by-component from base (or "/" when p is
// absolute), following symlinks up to maxLinkDepth. Missing components are
// allowed at the end (write/redirect targets), but stepping up ("..") across
// any missing or dangling component fails closed.
func (o *OSResolver) walkPosix(base, p string, linksUsed *int) (resolved string, followed, unanswered, ok bool) {
	current := base
	if strings.HasPrefix(p, "/") {
		current = "/"
	} else if !strings.HasPrefix(base, "/") {
		return "", false, false, false
	}

	// crossed[i] records whether the i-th pushed component after base did not
	// exist when walked. A ".." over a missing component fails closed because
	// the component could be created as a symlink before command execution.
	var crossed []bool
	parts := strings.Split(p, "/")
	for _, part := range parts {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(crossed) > 0 {
				if crossed[len(crossed)-1] {
					return "", followed, false, false
				}
				crossed = crossed[:len(crossed)-1]
			}
			current = filepath.Dir(current)
		default:
			candidate := filepath.Join(current, part)
			info, gateUnanswered, err := o.cachedLstat(candidate)
			if gateUnanswered {
				return "", followed, true, false
			}
			if err != nil && !os.IsNotExist(err) && !errors.Is(err, syscall.ENOTDIR) {
				return "", followed, false, false
			}
			missing := os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR)
			if err == nil && info.Mode()&os.ModeSymlink != 0 {
				// Process-relative /proc/<pid>/cwd links depend on the opening
				// process, not the gateway.
				if isProcCWDLink(candidate) {
					return "", followed, false, false
				}
				if *linksUsed >= maxLinkDepth {
					return "", followed, false, false
				}
				target, rlUnanswered, err := o.cachedReadlink(candidate)
				if rlUnanswered {
					return "", followed, true, false
				}
				if err != nil {
					return "", followed, false, false
				}
				*linksUsed++
				followed = true
				next, _, subUnanswered, subOK := o.walkPosix(current, target, linksUsed)
				if !subOK {
					return "", followed, subUnanswered, false
				}
				current = next
				_, targetUnanswered, err := o.cachedLstat(current)
				if targetUnanswered {
					return "", followed, true, false
				}
				if err != nil && !os.IsNotExist(err) {
					return "", followed, false, false
				}
				crossed = append(crossed, os.IsNotExist(err))
			} else {
				current = candidate
				crossed = append(crossed, missing)
			}
		}
	}
	return filepath.Clean(current), followed, false, true
}

func (o *OSResolver) observeIsSymlink(p string) Tri {
	info, unanswered, err := o.cachedLstat(p)
	if unanswered {
		return Unknown
	}
	if err != nil {
		if os.IsNotExist(err) {
			return No
		}
		return Unknown
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return Yes
	}
	return No
}

func (o *OSResolver) observeResolvedTarget(resolved string) (exists, isDir Tri, unanswered bool) {
	info, gateUnanswered, err := o.cachedLstat(resolved)
	if gateUnanswered {
		return Unknown, Unknown, true
	}
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) {
			return No, No, false
		}
		return Unknown, Unknown, false
	}
	if info.IsDir() {
		return Yes, Yes, false
	}
	return Yes, No, false
}

// isProcCWDLink reports /proc/self/cwd and /proc/<pid>/cwd paths whose target
// depends on the opening process rather than the gateway.
func isProcCWDLink(p string) bool {
	if !strings.HasPrefix(p, "/proc/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(p, "/proc/"), "/")
	if len(parts) < 2 || parts[1] != "cwd" {
		return false
	}
	if parts[0] == "self" {
		return true
	}
	if parts[0] == "" {
		return false
	}
	for _, ch := range parts[0] {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}
