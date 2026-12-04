// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ResolveWriteTargetPastMissingStepUps places an absolute raw spelling whose
// dot-dot steps leave a directory that does not exist (sub/../notes.txt with
// no sub). A file tool or an apply_patch header creates the directories on the
// way of the file it writes, so a missing directory becomes a plain directory
// and its dot-dot is the directory above it: the file is the cleaned name.
// Each "missing/.." pair is removed and the rest is walked as ResolveWriteTarget
// walks it, so a dot-dot that leaves an existing directory (a link among them)
// keeps its physical meaning, and a cleaned name that is a protected file is
// still found by the caller. changed is false when no pair was removed, and
// the caller keeps the answer of the raw walk.
func ResolveWriteTargetPastMissingStepUps(path string) (resolved string, ok, changed bool) {
	if !filepath.IsAbs(path) {
		return "", false, false
	}
	volume := filepath.VolumeName(path)
	separator := string(filepath.Separator)
	join := func(parts []string) string { return volume + separator + strings.Join(parts, separator) }
	var kept []string
	for _, part := range strings.Split(filepath.ToSlash(strings.TrimPrefix(path, volume)), "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			if n := len(kept); n > 0 && kept[n-1] != ".." {
				if _, err := pathLstat(join(kept)); os.IsNotExist(err) {
					kept, changed = kept[:n-1], true
					continue
				}
			}
		}
		kept = append(kept, part)
	}
	if !changed {
		return "", false, false
	}
	resolved, ok = ResolveWriteTarget(join(kept))
	return resolved, ok, true
}

// ResolveWriteTargetPastDanglingStepUp places one raw link/.. step when the
// link names a missing directory. If that directory later existed, the kernel
// would step up from the link target, not from the link's own directory. The
// caller must still check both returned paths against its protected sets.
// Every other component must resolve now; a second dot-dot or missing step is
// left unresolved.
func ResolveWriteTargetPastDanglingStepUp(path string) (resolved, linkTarget string, ok bool) {
	if !filepath.IsAbs(path) {
		return "", "", false
	}
	volume := filepath.VolumeName(path)
	parts := strings.Split(filepath.ToSlash(strings.TrimPrefix(path, volume)), "/")
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", "", false
		}
		if i+1 >= len(parts) || parts[i+1] != ".." {
			continue
		}
		if i+2 >= len(parts) {
			return "", "", false
		}
		for _, suffix := range parts[i+2:] {
			if suffix == "" || suffix == "." || suffix == ".." {
				return "", "", false
			}
		}
		prefix := volume + string(filepath.Separator) + strings.Join(parts[:i], string(filepath.Separator))
		physicalPrefix, prefixOK := ResolveWriteTarget(prefix)
		if !prefixOK {
			return "", "", false
		}
		link := filepath.Join(physicalPrefix, part)
		info, err := pathLstat(link)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			return "", "", false
		}
		text, err := pathReadlink(link)
		if err != nil || text == "" {
			return "", "", false
		}
		seenName := false
		for _, component := range strings.Split(filepath.ToSlash(text), "/") {
			if component == "." || component == ".." &&
				(runtime.GOOS != "windows" || filepath.IsAbs(text) || seenName) {
				return "", "", false
			}
			if component != "" && component != ".." {
				seenName = true
			}
		}
		if filepath.IsAbs(text) {
			linkTarget = filepath.Clean(text)
		} else {
			linkTarget = filepath.Join(physicalPrefix, text)
		}
		if _, err := pathLstat(linkTarget); !os.IsNotExist(err) {
			return "", "", false
		}
		parent, parentOK := ResolveWriteTarget(filepath.Dir(linkTarget))
		if !parentOK {
			return "", "", false
		}
		linkTarget = filepath.Join(parent, filepath.Base(linkTarget))
		candidate := filepath.Join(parent, filepath.Join(parts[i+2:]...))
		resolved, ok = ResolveWriteTarget(candidate)
		return resolved, linkTarget, ok
	}
	return "", "", false
}
