// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"path"
	"strconv"
	"strings"
)

// tildeAccountParityAlias resolves caller-supplied Accounts entries
// case-insensitively and AD/sssd short-login aliases (user before @domain
// when Login is user@domain), without colliding with numeric directory-stack
// tildes (~0, ~1).
func tildeAccountParityAlias(name, rest string, o Options) (string, bool) {
	if name == "" || isAllASCIIDigits(name) {
		return "", false
	}
	home := o.loginHome
	if home == "" {
		home = o.Home
	}
	if o.Login != "" && home != "" && (strings.HasPrefix(home, "/") || windowsShapedHome(home)) {
		if at := strings.IndexByte(o.Login, 64); at > 0 {
			short := o.Login[:at]
			if short != "" && !isAllASCIIDigits(short) && strings.EqualFold(name, short) {
				return strings.TrimRight(home, `/\`) + rest, true
			}
		}
	}
	for k, h := range o.Accounts {
		if strings.EqualFold(k, name) && (strings.HasPrefix(h, "/") || windowsShapedHome(h)) {
			return strings.TrimRight(h, `/\`) + rest, true
		}
	}
	return "", false
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 48 || s[i] > 57 {
			return false
		}
	}
	return true
}

// trackDirStackUpdate updates the walker POSIX directory stack (dirStack) and
// previous working directory (oldPWD) for cd, pushd, popd, and dirs -c.
func (w *walker) trackDirStackUpdate(program string, args []Word, prevCWD, nextCWD string) {
	if !w.o.TrackDirStack || (w.o.flavor() == FlavorWindows && w.curDialect != DialectPOSIX) {
		return
	}
	if prevCWD == "" && len(w.dirStack) > 0 {
		prevCWD = w.dirStack[0]
	}
	switch program {
	case "cd":
		if nextCWD != "" {
			if prevCWD != "" {
				w.oldPWD = prevCWD
			}
			if len(w.dirStack) == 0 {
				w.dirStack = []string{nextCWD}
			} else {
				w.dirStack = append([]string{nextCWD}, w.dirStack[1:]...)
			}
		}
	case "pushd":
		if nextCWD != "" {
			if len(w.dirStack) == 0 {
				// Preserve slot for the starting directory even if unknown ("")
				// so negative indices (~-1) count from the real stack bottom.
				w.dirStack = []string{prevCWD}
			}
			if prevCWD != "" {
				w.oldPWD = prevCWD
			}
			w.dirStack = append([]string{nextCWD}, w.dirStack...)
		}
	case "popd":
		if len(w.dirStack) > 1 {
			w.oldPWD = w.dirStack[0]
			w.dirStack = append([]string(nil), w.dirStack[1:]...)
		}
	}
}

// applyDirsBuiltin handles the bash/zsh `dirs` builtin (`dirs -c` clears all
// directory-stack entries except the current directory; `dirs -v` prints only).
func (w *walker) applyDirsBuiltin(program string, args []Word, dialect Dialect) bool {
	if !w.o.TrackDirStack || dialect != DialectPOSIX || program != "dirs" {
		return false
	}
	clear := false
	for _, a := range args {
		if a.Static && strings.HasPrefix(a.Value, "-") && !strings.HasPrefix(a.Value, "--") && strings.ContainsRune(a.Value[1:], 99) {
			clear = true
		}
	}
	if clear {
		top := w.curCWD
		if top == "" && len(w.dirStack) > 0 {
			top = w.dirStack[0]
		}
		if top != "" {
			w.dirStack = []string{top}
		} else {
			w.dirStack = nil
		}
	}
	return true
}

// tildeDirStack expands bash/zsh directory-stack tildes (~N, ~+N, ~-N, ~-)
// using the walker directory stack and OLDPWD when TrackDirStack is enabled.
func (w *walker) tildeDirStack(lit, name, rest string) (string, bool, bool) {
	if !w.o.TrackDirStack || (w.o.flavor() == FlavorWindows && w.curDialect != DialectPOSIX) || name == "" {
		return "", false, false
	}
	if w.o.flavor() == FlavorWindows && isAllASCIIDigits(name) {
		if _, ok := w.o.Accounts[name]; ok {
			return "", false, false
		}
	}
	if name == "-" {
		if w.oldPWD != "" {
			return strings.TrimRight(w.oldPWD, "/") + rest, true, true
		}
		if old := w.env["OLDPWD"]; old != "" && strings.HasPrefix(old, "/") {
			return strings.TrimRight(old, "/") + rest, true, true
		}
		return "", true, false
	}
	fromEnd := false
	digits := ""
	switch {
	case isAllASCIIDigits(name):
		digits = name
	case len(name) > 1 && name[0] == 43 && isAllASCIIDigits(name[1:]):
		digits = name[1:]
	case len(name) > 1 && name[0] == 45 && isAllASCIIDigits(name[1:]):
		fromEnd = true
		digits = name[1:]
	default:
		return "", false, false
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n < 0 {
		return "./" + lit, true, true
	}
	stack := w.dirStack
	if len(stack) == 0 && w.curCWD != "" {
		stack = []string{w.curCWD}
	}
	idx := n
	if fromEnd {
		idx = len(stack) - 1 - n
	}
	if idx < 0 || idx >= len(stack) {
		return "./" + lit, true, true
	}
	if stack[idx] == "" {
		return "", true, false
	}
	return strings.TrimRight(stack[idx], "/") + rest, true, true
}

// placeParentCD resolves `cd ..` safely when TrackDirStack is enabled and the
// current working directory is a clean POSIX absolute path that is not a symlink.
func placeParentCD(dir, base string, o Options) (string, bool) {
	if !o.TrackDirStack || o.flavor() != FlavorPOSIX {
		return "", false
	}
	if dir != ".." && !strings.HasPrefix(dir, "../") {
		return "", false
	}
	if base == "" || !strings.HasPrefix(base, "/") {
		return "", false
	}
	clean := path.Clean(base)
	if o.LinkNameIsSymlink != nil && o.LinkNameIsSymlink(clean) {
		return "", false
	}
	parent := path.Dir(clean)
	if dir == ".." {
		return parent, true
	}
	rest := strings.TrimPrefix(dir, "../")
	if rest == "" || strings.Contains(rest, "..") {
		return "", false
	}
	target := path.Clean(path.Join(parent, rest))
	if o.LinkNameIsSymlink != nil && o.LinkNameIsSymlink(target) {
		return "", false
	}
	return target, true
}

// isElidableDynamicWord reports an unquoted dynamic POSIX word (such as
// `$(true)`, backticks, or `$EMPTY`) that can expand to zero words at runtime.
func isElidableDynamicWord(wd Word) bool {
	if wd.Static || wd.Quoted || wd.Value != "" || wd.Tail != "" {
		return false
	}
	for _, seg := range wd.Segs {
		if seg.Lit != "" {
			return false
		}
	}
	return true
}

// stripElidableSourcesDest normalizes positional operands for PosSourcesDest
// (cp, mv, install) when TrackDirStack is enabled and unquoted dynamic words
// that may expand to zero words appear in trailing or intermediate positions
// (GAP-2477). Quoted dynamic words (e.g. `"$(true)"`) and words with static
// tails (e.g. `$(mktemp -d)/`) are never elided.
func stripElidableSourcesDest(ps []Word, destDir string, track bool) []Word {
	if !track || destDir != "" || len(ps) < 2 {
		return ps
	}
	end := len(ps)
	for end >= 2 && isElidableDynamicWord(ps[end-1]) {
		end--
	}
	trimmed := ps[:end]
	if len(trimmed) < 2 {
		return ps
	}
	// Also drop unquoted elidable dynamic words among sources when the
	// destination is static and at least one other source remains, so
	// `cp a.txt $(true) dst` writes to `dst` directly rather than treating
	// `dst` as a directory with an unknown dynamic source.
	if trimmed[len(trimmed)-1].Static && len(trimmed) > 2 {
		var kept []Word
		for _, w := range trimmed[:len(trimmed)-1] {
			if !isElidableDynamicWord(w) {
				kept = append(kept, w)
			}
		}
		if len(kept) > 0 {
			kept = append(kept, trimmed[len(trimmed)-1])
			return kept
		}
	}
	return trimmed
}

// linkOperandsParity resolves multi-source `ln src1 src2... dir` and
// `ln src existingDir` when TrackDirStack is enabled so landing paths inside
// existing protected directories (e.g. `ln -sf /tmp/config.yaml ~/.defenseclaw`)
// are emitted accurately.
func (w *walker) linkOperandsParity(ps []Word, mk func(Word, Role) operand, noDeref bool) ([]operand, bool) {
	if !w.o.TrackDirStack || len(ps) < 2 {
		return nil, false
	}
	if len(ps) > 2 {
		dest := ps[len(ps)-1]
		var out []operand
		for _, src := range ps[:len(ps)-1] {
			out = append(out, mk(src, RoleLinkTarget))
			if dest.Static && src.Static {
				landing := Word{Value: joinDir(dest.Value, baseName2(src.Value)), Static: true}
				out = append(out, mk(landing, RoleLink))
			}
		}
		if !dest.Static {
			out = append(out, mk(dest, RoleLink))
		}
		return out, true
	}
	// len(ps) == 2: check if ps[1] is an existing directory on disk (without trailing slash).
	// -n/-h/--no-dereference stops ln from descending into a symlink to a directory,
	// but POSIX ln still descends into an existing real directory (not a symlink).
	if ps[0].Static && ps[1].Static && !looksDir(ps[1]) && w.o.LinkNameIsDir != nil {
		if placed, ok, _ := placePath(ps[1].Value, w.opts()); ok && w.o.LinkNameIsDir(placed) {
			isSym := w.o.LinkNameIsSymlink != nil && w.o.LinkNameIsSymlink(placed)
			if noDeref && isSym {
				return nil, false
			}
			out := []operand{mk(ps[0], RoleLinkTarget)}
			if w.o.LinkNameIsSymlink == nil || isSym {
				lo := mk(ps[1], RoleLink)
				lo.destMaybeDir = true
				out = append(out, lo)
			}
			landing := Word{Value: joinDir(ps[1].Value, baseName2(ps[0].Value)), Static: true}
			out = append(out, mk(landing, RoleLink))
			return out, true
		}
	}
	return nil, false
}

// parityWrapperLookup provides TrackDirStack-gated wrapper unwrapping (e.g.
// `busybox ln ...`) without altering the audited static wrapperTable.
func parityWrapperLookup(name string, rest []Word) (Wrapper, bool) {
	if name == "busybox" && len(rest) > 0 && rest[0].Static && !strings.HasPrefix(rest[0].Value, "-") {
		return Wrapper{kind: wrapPlain}, true
	}
	if name == "caffeinate" && len(rest) > 0 {
		return Wrapper{kind: wrapPlain, shorts: "dimsu", valued: []string{"-t", "-w"}}, true
	}
	return Wrapper{}, false
}

// parityFlagLookup provides TrackDirStack-gated recognition for audited GNU/BSD
// flags (`ln -h`, `ln --no-target-directory`, `ln --target-directory`, and
// `sed --follow-symlinks` / unambiguous `--fo` prefix) without modifying
// program_table.go.
func parityFlagLookup(p Program, fname string, dialect Dialect) (Flag, bool) {
	if len(p.Names) == 0 {
		return Flag{}, false
	}
	if p.Names[0] == "git" && (dialect == DialectPOSIX || dialect == DialectPowerShell) {
		switch fname {
		case "--allow-empty", "--allow-empty-message", "--amend", "--no-edit", "--signoff", "-s", "-a":
			return Flag{}, true
		}
	}
	if dialect != DialectPOSIX {
		return Flag{}, false
	}
	switch p.Names[0] {
	case "cp", "gcp":
		switch fname {
		case "-Z":
			return Flag{}, true
		case "--context":
			return Flag{Optional: true}, true
		}
	case "ln":
		switch fname {
		case "-h", "--no-target-directory":
			return Flag{}, true
		case "--target-directory":
			return Flag{Value: true, Role: RoleLink}, true
		}
	case "sed":
		if strings.HasPrefix(fname, "--fo") && strings.HasPrefix("--follow-symlinks", fname) {
			return Flag{}, true
		}
	case "rsync":
		switch fname {
		case "-T", "--temp-dir", "--link-dest", "--filter", "--compare-dest", "--copy-dest", "--partial-dir":
			return Flag{Value: true, Role: RoleIgnore}, true
		case "--delay-updates", "--delete", "--delete-before", "--delete-during", "--delete-after", "--delete-excluded", "--progress":
			return Flag{}, true
		}
	case "unzip":
		if fname == "-d" {
			return Flag{Value: true, Role: RoleWrite, Subtree: true}, true
		}
	case "bash", "sh", "zsh", "dash", "ksh":
		switch fname {
		case "--norc", "--noprofile", "--login", "--posix", "--verbose", "--debugger", "--noediting", "--restricted",
			"-e", "-u", "-x", "-n", "+n", "+e", "+u", "+x", "-v", "-f", "-a", "-m", "-b", "-h", "-B", "-H", "-P":
			return Flag{}, true
		case "-o", "+o", "-O", "+O", "--rcfile", "--init-file":
			return Flag{Value: true, Role: RoleIgnore}, true
		}
	case "xxd":
		if strings.HasPrefix(fname, "-skip") || strings.HasPrefix(fname, "-length") ||
			strings.HasPrefix(fname, "-cols") || strings.HasPrefix(fname, "-name") {
			return Flag{Value: true, Role: RoleIgnore}, true
		}
	case "git":
		switch fname {
		case "--allow-empty", "--allow-empty-message", "--amend", "--no-edit", "--signoff", "-s", "-a":
			return Flag{}, true
		}
	case "find":
		switch fname {
		case "-D":
			return Flag{Value: true, Role: RoleIgnore}, true
		case "-f":
			return Flag{Value: true, Role: RoleRead}, true
		case "-O0", "-O1", "-O2", "-O3", "-x", "-E", "-s", "-X", "-d":
			return Flag{}, true
		}
	}
	return Flag{}, false
}

// parityProgramAlias maps audited GNU-prefixed POSIX tool names (such as gsed)
// to their canonical program table entry when TrackDirStack is enabled.
func parityProgramAlias(program string, dialect Dialect) string {
	if dialect == DialectPOSIX {
		if program == "gsed" {
			return "sed"
		}
		if isVersionedPerlProgram(program) {
			return "perl"
		}
		if isVersionedPythonProgram(program) {
			return "python3"
		}
	}
	return ""
}

func isVersionedPythonProgram(program string) bool {
	var rest string
	switch {
	case program == "python2":
		return true
	case strings.HasPrefix(program, "python3."):
		rest = program[len("python3."):]
	case strings.HasPrefix(program, "python2."):
		rest = program[len("python2."):]
	default:
		return false
	}
	if rest == "" {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

func xargsReplacePlaceholder(prefix []Word) string {
	for i := 0; i < len(prefix); i++ {
		if !prefix[i].Static {
			continue
		}
		v := prefix[i].Value
		if v == "-I" || v == "--replace" {
			if i+1 < len(prefix) && prefix[i+1].Static && prefix[i+1].Value != "" {
				return prefix[i+1].Value
			}
			return "{}"
		}
		if strings.HasPrefix(v, "-I") && len(v) > 2 {
			return v[2:]
		}
		if strings.HasPrefix(v, "--replace=") {
			val := v[len("--replace="):]
			if val == "" {
				return "{}"
			}
			return val
		}
	}
	return ""
}

func isVersionedPerlProgram(program string) bool {
	if !strings.HasPrefix(program, "perl5") || len(program) <= 5 {
		return false
	}
	for i := 5; i < len(program); i++ {
		c := program[i]
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}
