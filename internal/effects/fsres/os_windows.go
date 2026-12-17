// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package fsres

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"github.com/defenseclaw/defenseclaw/internal/workcount"
)

const maxLinkDepth = 63

// OSResolver follows symlinks, junctions, mount points and 8.3 short names on
// the local Windows filesystem using share-gated reads.
type OSResolver struct {
	cwd string
}

// NewOS returns a share-bounded OS resolver for the local Windows host.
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

// Resolve implements Resolver for Windows paths on a Windows host. POSIX paths
// name no file on this filesystem and return LinkNone without reading disk.
func (o *OSResolver) Resolve(p string, flavor effects.Flavor) Resolution {
	if flavor != effects.FlavorWindows {
		return Resolution{Link: effects.LinkNone, Exists: Unknown, IsDir: Unknown, IsSymlink: Unknown}
	}
	if p == "" {
		return Resolution{Link: effects.LinkUnresolved, Exists: Unknown, IsDir: Unknown, IsSymlink: Unknown}
	}
	if res, ok := resolveBenignVirtualPOSIXWindows(p); ok {
		return res
	}
	winP := normalizeWindowsLocalDevicePrefix(strings.ReplaceAll(p, "/", `\`))
	if len(winP) == 2 && winP[1] == ':' && ((winP[0] >= 'a' && winP[0] <= 'z') || (winP[0] >= 'A' && winP[0] <= 'Z')) {
		winP += `\`
	}
	if !filepath.IsAbs(winP) {
		return Resolution{Link: effects.LinkUnresolved, Exists: Unknown, IsDir: Unknown, IsSymlink: Unknown}
	}
	if checkShareGate(winP) || gateWindowsLinksUnanswered(winP) {
		return Resolution{Link: effects.LinkUnresolved, Exists: Unknown, IsDir: Unknown, IsSymlink: Unknown, Unanswered: true}
	}

	isSym, symUnanswered := observeWindowsReparse(winP)
	if symUnanswered {
		return Resolution{Link: effects.LinkUnresolved, Exists: Unknown, IsDir: Unknown, IsSymlink: Unknown, Unanswered: true}
	}

	linksUsed := 0
	resolved, exists, followed, unanswered, ok := resolveWindowsPath(winP, &linksUsed)
	if !ok {
		return Resolution{
			Link:       effects.LinkUnresolved,
			Exists:     Unknown,
			IsDir:      Unknown,
			IsSymlink:  isSym,
			Unanswered: unanswered,
		}
	}

	// Gate the resolved target as well in case a local junction pointed to a
	// remote UNC share.
	if checkShareGate(resolved) {
		return Resolution{
			Link:       effects.LinkUnresolved,
			Exists:     Unknown,
			IsDir:      Unknown,
			IsSymlink:  isSym,
			Unanswered: true,
		}
	}

	if strings.Contains(resolved, "~") {
		if expanded, expandedOK := o.ExpandShortPath(resolved); expandedOK {
			if !strings.EqualFold(expanded, resolved) {
				followed = true
			}
			resolved = expanded
		}
	}

	isDir := No
	if exists == Yes {
		info, statUnanswered, err := gatedStat(resolved)
		if statUnanswered {
			return Resolution{Link: effects.LinkUnresolved, IsSymlink: isSym, Unanswered: true}
		}
		if err != nil {
			if os.IsNotExist(err) {
				exists = No
				isDir = No
			} else {
				exists = Unknown
				isDir = Unknown
			}
		} else if info.IsDir() {
			isDir = Yes
		}
	}

	res := Resolution{
		Link:      effects.LinkNone,
		Exists:    exists,
		IsDir:     isDir,
		IsSymlink: isSym,
	}
	cleanIn := filepath.Clean(winP)
	if followed || !strings.EqualFold(resolved, cleanIn) {
		res.Link = effects.LinkFollowed
		res.Physical = resolved
	} else if resolved != p {
		res.Physical = resolved
	}
	return res
}

func resolveWindowsPath(winP string, linksUsed *int) (resolved string, exists Tri, followed, unanswered, ok bool) {
	// If the path contains ".." components, walk component-wise so ".." after a
	// junction/symlink ascends from the physical target and ".." after a missing
	// component fails closed.
	if hasDotDotWindows(winP) {
		return walkWindowsDotDot(winP, linksUsed)
	}

	if checkShareGate(winP) || gateWindowsLinksUnanswered(winP) {
		return "", Unknown, false, true, false
	}
	final, err := winpath.EvalLinks(winP)
	if err == nil {
		cleanFinal := filepath.Clean(final)
		return cleanFinal, Yes, !strings.EqualFold(cleanFinal, filepath.Clean(winP)), false, true
	}
	if !isWindowsMissingOrInvalidLeafErr(err) {
		// Check whether a dangling symlink at winP itself caused the error.
		if isDangling, target, gateUnanswered := readDanglingSymlinkWindows(winP); gateUnanswered {
			return "", Unknown, false, true, false
		} else if isDangling {
			if *linksUsed >= maxLinkDepth {
				return "", Unknown, false, false, false
			}
			*linksUsed++
			next := target
			if !filepath.IsAbs(next) {
				next = filepath.Join(filepath.Dir(winP), next)
			}
			r, ex, _, u, rok := resolveWindowsPath(next, linksUsed)
			return r, ex, true, u, rok
		}
		return "", Unknown, false, false, false
	}

	// Non-existent leaf (or missing intermediate suffix): walk up to the deepest
	// existing ancestor, resolve it through winpath.EvalLinks, and reattach the
	// missing suffix.
	var tail []string
	cur := filepath.Clean(winP)
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", Unknown, false, false, false
		}
		if checkShareGate(cur) {
			return "", Unknown, false, true, false
		}
		if isDangling, target, gateUnanswered := readDanglingSymlinkWindows(cur); gateUnanswered {
			return "", Unknown, false, true, false
		} else if isDangling {
			if *linksUsed >= maxLinkDepth {
				return "", Unknown, false, false, false
			}
			*linksUsed++
			next := target
			if !filepath.IsAbs(next) {
				next = filepath.Join(parent, next)
			}
			for i := len(tail) - 1; i >= 0; i-- {
				next = filepath.Join(next, tail[i])
			}
			r, ex, _, u, rok := resolveWindowsPath(next, linksUsed)
			return r, ex, true, u, rok
		}

		tail = append(tail, filepath.Base(cur))
		cur = parent

		if checkShareGate(cur) {
			return "", Unknown, false, true, false
		}
		anc, ancErr := winpath.EvalLinks(cur)
		if ancErr == nil {
			out := filepath.Clean(anc)
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			cleanOut := filepath.Clean(out)
			return cleanOut, No, !strings.EqualFold(filepath.Clean(anc), filepath.Clean(cur)), false, true
		}
		if !isWindowsMissingOrInvalidLeafErr(ancErr) {
			return "", Unknown, false, false, false
		}
	}
}

func walkWindowsDotDot(winP string, linksUsed *int) (resolved string, exists Tri, followed, unanswered, ok bool) {
	vol := filepath.VolumeName(winP)
	current := vol + `\`
	rest := strings.TrimPrefix(winP, vol)
	parts := strings.Split(filepath.ToSlash(rest), "/")
	type dotDotStep struct {
		missing      bool
		parentExists bool
	}
	var crossed []dotDotStep
	for _, part := range parts {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(crossed) > 0 {
				last := crossed[len(crossed)-1]
				if last.missing && !last.parentExists {
					return "", Unknown, followed, false, false
				}
				crossed = crossed[:len(crossed)-1]
			}
			current = filepath.Dir(current)
		default:
			candidate := filepath.Join(current, part)
			if checkShareGate(candidate) {
				return "", Unknown, followed, true, false
			}
			final, err := winpath.EvalLinks(candidate)
			if err == nil {
				cleanFinal := filepath.Clean(final)
				if !strings.EqualFold(cleanFinal, filepath.Clean(candidate)) {
					followed = true
				}
				current = cleanFinal
				crossed = append(crossed, dotDotStep{})
				continue
			}
			if isWindowsMissingOrInvalidLeafErr(err) {
				if isDangling, target, gateUnanswered := readDanglingSymlinkWindows(candidate); gateUnanswered {
					return "", Unknown, followed, true, false
				} else if isDangling {
					if *linksUsed >= maxLinkDepth {
						return "", Unknown, followed, false, false
					}
					*linksUsed++
					followed = true
					next := target
					if !filepath.IsAbs(next) {
						next = filepath.Join(current, next)
					}
					r, ex, _, u, rok := resolveWindowsPath(next, linksUsed)
					if !rok {
						return "", Unknown, followed, u, false
					}
					current = r
					parentOK := false
					if ex != Yes {
						if parent := filepath.Dir(r); parent != "" && parent != r && !checkShareGate(parent) {
							if _, perr := winpath.EvalLinks(parent); perr == nil {
								parentOK = true
							}
						}
					}
					crossed = append(crossed, dotDotStep{missing: ex != Yes, parentExists: parentOK})
					continue
				}
				current = candidate
				crossed = append(crossed, dotDotStep{missing: true})
				continue
			}
			return "", Unknown, followed, false, false
		}
	}
	cleanOut := filepath.Clean(current)
	ex := Yes
	if len(crossed) > 0 && crossed[len(crossed)-1].missing {
		ex = No
	}
	return cleanOut, ex, followed, false, true
}

func hasDotDotWindows(p string) bool {
	for _, seg := range strings.Split(filepath.ToSlash(p), "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func observeWindowsReparse(p string) (Tri, bool) {
	info, unanswered, err := gatedLstat(p)
	if unanswered {
		return Unknown, true
	}
	if err != nil {
		if os.IsNotExist(err) {
			return No, false
		}
		return Unknown, false
	}
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return Yes, false
	}
	return No, false
}

func readDanglingSymlinkWindows(p string) (bool, string, bool) {
	info, unanswered, err := gatedLstat(p)
	if unanswered {
		return false, "", true
	}
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return false, "", false
	}
	target, rlUnanswered, err := gatedReadlink(p)
	if rlUnanswered {
		return false, "", true
	}
	if err != nil {
		return false, "", false
	}
	return true, normalizeWindowsLocalDevicePrefix(strings.ReplaceAll(target, "/", `\`)), false
}

func resolveBenignVirtualPOSIXWindows(p string) (Resolution, bool) {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, `\*?[~`) {
		return Resolution{}, false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return Resolution{}, false
		}
	}
	clean := path.Clean(p)
	if clean == "/dev/null" || clean == "/dev/zero" {
		return Resolution{Link: effects.LinkNone, Exists: Yes, IsDir: No, IsSymlink: No, Physical: clean}, true
	}
	if clean == "/" {
		return Resolution{}, false
	}
	rest := clean[1:]
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		rest = rest[:slash]
	}
	// Exclude MSYS single-letter drive mounts (/c, /t/...)
	if len(rest) == 1 && ((rest[0] >= 'a' && rest[0] <= 'z') || (rest[0] >= 'A' && rest[0] <= 'Z')) {
		return Resolution{}, false
	}
	switch strings.ToLower(rest) {
	case "etc", "home", "users", "root", "proc", "var", "sys", "dev", "usr",
		"lib", "bin", "sbin", "opt", "library", "private", "applications", "system",
		"mnt", "cygdrive", "wsl", "host":
		return Resolution{}, false
	}
	return Resolution{Link: effects.LinkNone, Exists: No, IsDir: No, IsSymlink: No, Physical: clean}, true
}

func normalizeWindowsLocalDevicePrefix(winP string) string {
	for _, uncPre := range []string{`\\?\UNC\`, `\\.\UNC\`} {
		if len(winP) > len(uncPre) && strings.EqualFold(winP[:len(uncPre)], uncPre) {
			winP = `\\` + winP[len(uncPre):]
			break
		}
	}
	for _, pre := range []string{`\\?\`, `\\.\`} {
		if len(winP) >= len(pre)+3 && strings.HasPrefix(winP, pre) {
			rest := winP[len(pre):]
			c := rest[0]
			if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) && rest[1] == ':' && rest[2] == '\\' {
				return rest
			}
		}
	}
	// Normalize ONLY explicit loopback admin shares (\\localhost\<X>$\... and \\127.0.0.1\<X>$\...)
	// to local drive paths <X>:\...; remote UNC shares stay unchanged for checkShareGate.
	for _, hostPre := range []string{`\\localhost\`, `\\127.0.0.1\`} {
		if len(winP) >= len(hostPre)+2 && strings.EqualFold(winP[:len(hostPre)], hostPre) {
			rest := winP[len(hostPre):]
			c := rest[0]
			if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) && rest[1] == '$' && (len(rest) == 2 || rest[2] == '\\') {
				if len(rest) == 2 {
					return string(c) + `:\`
				}
				return string(c) + ":" + rest[2:]
			}
		}
	}
	return winP
}

func isWindowsMissingOrInvalidLeafErr(err error) bool {
	return errors.Is(err, fs.ErrNotExist) ||
		errors.Is(err, windows.ERROR_INVALID_NAME) ||
		errors.Is(err, windows.ERROR_BAD_PATHNAME)
}

// ExpandShortPath implements ShortPathExpander on Windows, expanding existing
// 8.3 short components through GetLongPathName (falling back to component-wise
// FindFirstFile across junctions/reparse points), gated by checkShareGate.
func (o *OSResolver) ExpandShortPath(value string) (string, bool) {
	full := strings.ReplaceAll(value, "/", `\`)
	if full == "" || !filepath.IsAbs(full) {
		return "", false
	}
	for prefix := full; ; {
		if checkShareGate(prefix) {
			return "", false
		}
		long, err := expandLongPathWindows(prefix)
		if err == nil {
			suffix := strings.TrimPrefix(full[len(prefix):], `\`)
			if strings.Contains(suffix, "~") {
				return "", false
			}
			return filepath.Clean(filepath.Join(long, suffix)), true
		}
		parent := filepath.Dir(prefix)
		if parent == prefix || parent == "." {
			return "", false
		}
		prefix = parent
	}
}

func expandLongPathWindows(prefix string) (string, error) {
	// First try component-wise FindFirstFile expansion when crossing reparse
	// points, or direct GetLongPathName otherwise.
	name, err := windows.UTF16PtrFromString(prefix)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(name, &buf[0], uint32(len(buf)))
	if err == nil && n > 0 && n < uint32(len(buf)) {
		return windows.UTF16ToString(buf[:n]), nil
	}
	return expandComponentsWindows(prefix)
}

func expandComponentsWindows(p string) (string, error) {
	vol := filepath.VolumeName(p)
	if vol == "" {
		return "", fs.ErrInvalid
	}
	rest := strings.TrimPrefix(strings.TrimPrefix(p, vol), `\`)
	if rest == "" {
		return vol + `\`, nil
	}
	cur := vol + `\`
	for _, seg := range strings.Split(rest, `\`) {
		if seg == "" {
			continue
		}
		cand := filepath.Join(cur, seg)
		if checkShareGate(cand) {
			return "", ErrShareUnanswered
		}
		if strings.Contains(seg, "~") {
			u16, err := windows.UTF16PtrFromString(cand)
			if err != nil {
				return "", err
			}
			var fd windows.Win32finddata
			h, err := windows.FindFirstFile(u16, &fd)
			if err != nil {
				return "", err
			}
			windows.FindClose(h)
			longSeg := windows.UTF16ToString(fd.FileName[:])
			if longSeg == "" || strings.Contains(longSeg, "~") {
				return "", fs.ErrNotExist
			}
			cur = filepath.Join(cur, longSeg)
		} else {
			cur = cand
		}
	}
	return cur, nil
}

func gatedStat(name string) (os.FileInfo, bool, error) {
	if checkShareGate(name) {
		return nil, true, &fs.PathError{Op: "stat", Path: name, Err: ErrShareUnanswered}
	}
	workcount.Add(workcount.WordLookup)
	info, err := os.Stat(name)
	return info, false, err
}

// gateWindowsLinksUnanswered walks winP component by component using
// non-following lstat and readlink calls so any local symlink or junction whose
// destination reaches a remote or unanswered network share is refused before
// observeWindowsReparse or winpath.EvalLinks opens the path (GAP-1074).
func gateWindowsLinksUnanswered(winP string) bool {
	cur := filepath.Clean(winP)
	for hops := 0; ; {
		if checkShareGate(cur) {
			return true
		}
		vol := filepath.VolumeName(cur)
		if vol == "" {
			return false
		}
		rest := strings.TrimPrefix(strings.TrimPrefix(cur, vol), `\`)
		if rest == "" {
			return false
		}
		segs := strings.Split(rest, `\`)
		prefix := vol + `\`
		restarted := false
		for i, seg := range segs {
			if seg == "" || seg == "." {
				continue
			}
			cand := filepath.Join(prefix, seg)
			if checkShareGate(cand) {
				return true
			}
			info, unanswered, err := gatedLstat(cand)
			if unanswered {
				return true
			}
			if err != nil {
				return false
			}
			isReparse := info.Mode()&os.ModeSymlink != 0
			if !isReparse {
				if sys, ok := info.Sys().(*syscall.Win32FileAttributeData); ok && sys != nil {
					isReparse = sys.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
				}
			}
			if isReparse {
				if hops >= maxLinkDepth {
					return true
				}
				hops++
				target, readUnanswered, rerr := gatedReadlink(cand)
				if readUnanswered {
					return true
				}
				if rerr != nil {
					prefix = cand
					continue
				}
				target = strings.ReplaceAll(target, "/", `\`)
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(cand), target)
				}
				if checkShareGate(target) {
					return true
				}
				rem := segs[i+1:]
				if len(rem) > 0 {
					cur = filepath.Clean(filepath.Join(append([]string{target}, rem...)...))
				} else {
					cur = filepath.Clean(target)
				}
				restarted = true
				break
			}
			prefix = cand
		}
		if !restarted {
			return false
		}
	}
}
