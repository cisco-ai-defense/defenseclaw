// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"
)

// xargsCarryMaxNames bounds the names xargsWordsMayReachProtected reads from
// one command; a command with more carries the per-user decision.
const xargsCarryMaxNames = 256

// xargsCarryMaxFlag bounds the option word whose attached values are read
// (-tNAME, -CNAME); a longer option word carries the per-user decision.
const xargsCarryMaxFlag = 64

// xargsCarryFolderChanges are the programs that change the folder later
// names are read below, and xargsCarrySystemFolders the folders of a home
// that hold agent and system settings without a dot. Each is one spec string
// (the GAP-0749 sweep reads every word literal of the package).
var (
	xargsCarryFolderChanges = sync.OnceValue(func() []string { return strings.Fields("cd pushd popd chdir") })
	xargsCarrySystemFolders = sync.OnceValue(func() []string { return strings.Fields("Library AppData") })
)

// xargsCarryReach is what one name of a fixed-text xargs command can reach.
type xargsCarryReach int

const (
	xargsCarryNone   xargsCarryReach = iota // no protected file through this name
	xargsCarryMay                           // the name may reach a protected file
	xargsCarryFolder                        // a plain folder: later names may be read below it
)

// xargsWordsMayReachProtected reports a fixed-text xargs command whose
// per-user decision may find a protected target a managed gateway cannot
// place from its text (rel-1-0-10:GAP-1317). The per-user decision finds a
// protected target only through a name that resolves to a protected file:
// an absolute, ~ or .. name, a dot name, a link on the way, or a file of
// more than one link (the keys file linked into the project). A command
// whose words are all plain names of plain files below a plain folder that
// holds no protected file has an empty per-user decision, so it keeps the
// fast path of a fixed-text call; anything this reading cannot place
// (Windows, a word that is not static, a change of folder, too many names,
// a read that fails) carries the decision, as every xargs call did.
func xargsWordsMayReachProtected(file *syntax.File, cwd, home string) bool {
	if runtime.GOOS == "windows" || actionWindowsHome(home) || !xargsCarryPlainFolder(cwd, home) {
		return true
	}
	var names []string
	may := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if may {
			return false
		}
		word, ok := node.(*syntax.Word)
		if !ok {
			return true
		}
		value, static := StaticWord(word, home)
		if !static {
			may = true
			return false
		}
		names, may = xargsCarryNames(names, value)
		return false
	})
	if may {
		return true
	}
	var folders []string
	for _, name := range names {
		switch xargsCarryNameReach(cwd, name) {
		case xargsCarryMay:
			return true
		case xargsCarryFolder:
			folders = append(folders, filepath.Join(cwd, name))
		}
	}
	// A folder named in the command may be the folder of a later name
	// (env -C, tar -C, git -C, a -c body that changes folder): each name is
	// read below each such folder too.
	for _, folder := range folders {
		for _, name := range names {
			if xargsCarryNameReach(folder, name) == xargsCarryMay {
				return true
			}
		}
	}
	return false
}

// xargsCarryNames appends to names the names a static word value may stand
// for: the value, each field of it (a heredoc or a -c body holds many), the
// parts of a field around = : , @ (of=NAME, --target-directory=NAME), and the
// values an option word may carry attached (-tNAME). more reports past
// xargsCarryMaxNames or xargsCarryMaxFlag.
func xargsCarryNames(names []string, value string) (_ []string, more bool) {
	names = append(names, value)
	for _, field := range strings.FieldsFunc(value, xargsCarryFieldBreak) {
		if field != value {
			names = append(names, field)
		}
		if strings.ContainsFunc(field, xargsCarryPartBreak) {
			names = append(names, strings.FieldsFunc(field, xargsCarryPartBreak)...)
		}
		if strings.HasPrefix(field, "-") {
			if len(field) > xargsCarryMaxFlag {
				return names, true
			}
			for start := 1; start < len(field); start++ {
				names = append(names, field[start:])
			}
		}
		if len(names) > xargsCarryMaxNames {
			return names, true
		}
	}
	return names, len(names) > xargsCarryMaxNames
}

func xargsCarryFieldBreak(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', '\v', '\f', ';', '|', '&', '<', '>', '(', ')', '\'', '"', '`':
		return true
	}
	return false
}

func xargsCarryPartBreak(r rune) bool {
	return r == '=' || r == ':' || r == ',' || r == '@'
}

// xargsCarryNameReach reads one name below the plain folder base.
func xargsCarryNameReach(base, name string) xargsCarryReach {
	switch {
	case name == "" || name == "." || name == os.DevNull:
		return xargsCarryNone
	case slices.Contains(xargsCarryFolderChanges(), name):
		// The folder changes: later names are read below a folder this
		// reading does not follow.
		return xargsCarryMay
	}
	if strings.HasPrefix(name, "~") || filepath.IsAbs(name) {
		return xargsCarryMay
	}
	parts := strings.Split(name, "/")
	for _, part := range parts {
		if part == ".." || (len(part) > 1 && part[0] == '.') {
			return xargsCarryMay
		}
	}
	path := base
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		path = filepath.Join(path, part)
		info, err := pathLstat(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return xargsCarryNone
			}
			return xargsCarryMay
		}
		mode := info.Mode()
		if mode&fs.ModeSymlink != 0 {
			return xargsCarryMay
		}
		if !mode.IsDir() {
			// A file of more than one link may be a protected file; nothing
			// is below a file that is not a folder.
			if mode.IsRegular() && linkCount(path, info) > 1 {
				return xargsCarryMay
			}
			return xargsCarryNone
		}
	}
	if path != base {
		return xargsCarryFolder
	}
	return xargsCarryNone
}

// xargsCarryPlainFolder reports a working folder below which a plain name
// reaches no protected file: an absolute clean folder of no link and no dot
// component, below the home and not in a dot or system folder of it
// (Library, AppData), that holds no protected key file and is not within the
// folder of one.
func xargsCarryPlainFolder(cwd, home string) bool {
	if home == "" || !filepath.IsAbs(cwd) || filepath.Clean(cwd) != cwd || !filepath.IsAbs(home) {
		return false
	}
	home = filepath.Clean(home)
	relative, err := filepath.Rel(home, cwd)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return false
	}
	if first, _, _ := strings.Cut(relative, string(filepath.Separator)); slices.Contains(xargsCarrySystemFolders(), first) {
		return false
	}
	for _, protected := range newProtectedFiles(home) {
		folder := filepath.Dir(protected.path)
		if pathWithin(cwd, folder) || pathWithin(folder, cwd) {
			return false
		}
	}
	path := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(cwd, path), string(filepath.Separator)) {
		if part == "" || part[0] == '.' {
			return false
		}
		path = filepath.Join(path, part)
		info, err := pathLstat(path)
		if err != nil || info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
			return false
		}
	}
	return true
}

// pathWithin reports a path that is folder or below it.
func pathWithin(path, folder string) bool {
	return path == folder || strings.HasPrefix(path, strings.TrimSuffix(folder, string(filepath.Separator))+string(filepath.Separator))
}
