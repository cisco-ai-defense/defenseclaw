// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// This file resolves and cleans paths under an explicit Flavor, with no use of
// path/filepath (which follows the build OS) and no filesystem access. Windows
// rules therefore run identically on Linux, as table tests.

// placePath turns a path operand spelling into a lexically resolved absolute
// path and reports whether it is statically known. It never follows links.
// ok=false carries the reason the target cannot be placed.
func placePath(spelling string, o Options) (abs string, ok bool, reason ReasonCode) {
	if o.flavor() == FlavorWindows {
		spelling = localWindowsURIPath(spelling)
	}
	if spelling == "" {
		return "", false, ReasonDynamicExpansion
	}
	if o.flavor() != FlavorWindows && o.Dialect == DialectPowerShell {
		return placePowerShellPOSIX(spelling, o)
	}
	// A path is KNOWN only in canonical form for its dialect; any other spelling
	// is unknown so it never produces a different KNOWN key (review R3-7). A
	// spelling the system maps to one name by text alone is placed to that
	// name, the KNOWN key of the plain spelling (DET111 D3,
	// rel-1-0-10:GAP-2407, GAP-2410).
	if r := canonicalIssue(spelling, o); r != "" {
		return "", false, r
	}
	if o.flavor() == FlavorWindows {
		local, _, _ := windowsLocalRoot(spelling, o)
		return placeWindows(local, o)
	}
	return placePOSIX(spelling, o)
}

// placeTarget places one path spelling on e's target, as every surface does
// (shell operand and redirect, native file tool, patch header, MCP argument,
// opaque code path): the placed path, or the reason it cannot be placed and,
// for a spelling that is not canonical, its lexical candidate, which the
// classifier's step-up proof and link walk read (rel-1-0-10:GAP-2407: the
// file tool and patch surfaces dropped it, so a .. spelling the shell route
// placed stayed unplaced there). It reports whether the path was placed.
func placeTarget(e *Effect, spelling string, o Options) bool {
	abs, ok, reason := placePath(spelling, o)
	if ok {
		e.Target.Path = abs
		return true
	}
	if reason == ReasonNonCanonicalPath {
		e.Target.Lexical = cap4k(lexicalCandidate(spelling, o))
	}
	e.addReason(reason, ScopeTarget)
	return false
}

// placePowerShellPOSIX places a path a PowerShell script names on Linux or
// macOS (GAP-1142, GAP-1255). PowerShell, not the kernel, turns the spelling
// into the path it opens: its FileSystem provider takes \ as a separator on
// every platform and a leading ~ as the home, and it resolves . and .. by
// name against the location, as .NET's Path.GetFullPath does under every
// file API. So a .. is a lexical step here, not the physical one a POSIX
// shell's open takes after a link, and ../x, ~\x and a\..\x are placed like
// their written-out paths. A provider-qualified spelling (FileSystem::), a
// PowerShell drive (Env:, HKCU:, Temp:) or a UNC is not a placed file path.
func placePowerShellPOSIX(spelling string, o Options) (string, bool, ReasonCode) {
	s := strings.ReplaceAll(spelling, `\`, "/")
	if strings.HasPrefix(s, "//") || strings.Contains(s, "::") {
		return "", false, ReasonNonCanonicalPath
	}
	if i := strings.IndexByte(s, ':'); i > 0 && !strings.Contains(s[:i], "/") {
		return "", false, ReasonNonCanonicalPath
	}
	return placePOSIX(s, o)
}

// canonicalIssue reports a non-canonical path spelling that must not be placed
// to a KNOWN key (review R3-7): one with no canonical form by text alone.
//
// Windows: 8.3 short names (settleWindowsShortName reads them), a share of
// another machine, a device or volume path that names no drive, PowerShell
// provider prefixes and non-FileSystem drives, cmd %~/%N/%% tokens, a named
// stream, and an extended-length (\\?\) path that Win32 would have to
// normalize. Placed, as Win32 and NTFS open them (winpath.OpenedName, the
// rule the path facts read too): the \\?\ and \\.\ prefix of a drive path,
// the admin share of this machine, trailing dots and spaces, the default
// stream ::$DATA and a folder's index alias (rel-1-0-10:GAP-2410).
//
// POSIX: a .. after a component that might be a symlink must not be lexically
// collapsed until the resolver follows the links (review N4-4; the step-up
// proof does, effectrules.plainStepUpProof). A repeated slash and a . segment
// name the same file whatever the links are, so they are placed
// (rel-1-0-10:GAP-2407).
func canonicalIssue(s string, o Options) ReasonCode {
	if o.flavor() == FlavorWindows {
		local, verbatim, ok := windowsLocalRoot(s, o)
		if !ok {
			return ReasonNonCanonicalPath // another machine's share, a device or volume path
		}
		w := strings.ReplaceAll(local, "/", `\`)
		switch {
		case verbatim && strings.Contains(s[4:], "/"): // no separator under \\?\
			return ReasonNonCanonicalPath
		case strings.Contains(w, "%"): // %VAR% left unexpanded, %~dp0, %1, %%P%%
			return ReasonNonCanonicalPath
		case hasShortNameSegment(w):
			return ReasonNonCanonicalPath
		}
		// a non-FileSystem PowerShell drive (Env:, HKLM:, Variable:, Cert:)
		if i := strings.IndexByte(s, ':'); i > 1 {
			drive := strings.ToLower(s[:i])
			switch drive {
			case "env", "hklm", "hkcu", "variable", "cert", "function", "alias", "wsman":
				return ReasonNonCanonicalPath
			}
		}
		if windowsNamesIssue(w, verbatim) {
			return ReasonNonCanonicalPath
		}
		if windowsPOSIXStepUpCrossesSymlink(local, o) {
			return ReasonNonCanonicalPath
		}
		return ""
	}
	if s == ".." || strings.HasPrefix(s, "../") || strings.HasSuffix(s, "/..") || strings.Contains(s, "/../") {
		return ReasonNonCanonicalPath
	}
	return ""
}

// windowsLocalRoot is a Windows spelling with a prefix that names a local
// drive by text rewritten to the drive path: \\?\C:\x (verbatim: Win32 does
// not normalize the rest) and \\.\C:\x, and the admin share of this machine
// (\\localhost\c$\x, a loopback address, the machine name in
// Options.HostName, also behind \\?\UNC\ and \\.\UNC\) as C:\x. ok is false
// for any other share, device or volume path, which names no local drive by
// text (rel-1-0-10:GAP-1074: never read it from the hook); a spelling with
// no such prefix comes back as written.
func windowsLocalRoot(s string, o Options) (local string, verbatim, ok bool) {
	w := strings.ReplaceAll(s, "/", `\`)
	if !strings.HasPrefix(w, `\\`) {
		return s, false, true
	}
	verbatim = strings.HasPrefix(s, `\\?\`)
	rest := w[2:]
	if len(rest) >= 2 && (rest[0] == '?' || rest[0] == '.') && rest[1] == '\\' {
		rest = rest[2:]
		// A drive path needs its root: a bare \\.\C: or \\?\C: opens the volume
		// device, not the drive's folder (CHK-FX12-CANON).
		if len(rest) >= 3 && isDriveLetter(rest[0]) && rest[1] == ':' && rest[2] == '\\' {
			if verbatim {
				return s[4:], true, true // keep the caller's separators: / is no separator here
			}
			return rest, false, true
		}
		if len(rest) < 4 || !strings.EqualFold(rest[:4], `UNC\`) {
			return "", verbatim, false
		}
		rest = rest[4:]
	}
	parts := strings.SplitN(rest, `\`, 3)
	if len(parts) < 2 || len(parts[1]) != 2 || parts[1][1] != '$' || !isDriveLetter(parts[1][0]) ||
		!winpath.LocalHost(parts[0], o.hostName) {
		return "", verbatim, false
	}
	local = parts[1][:1] + `:\`
	if len(parts) == 3 {
		local += parts[2]
	}
	return local, verbatim, true
}

// windowsNamesIssue reports a name of a Windows path (backslash spelling, its
// local root already rewritten) with no canonical form by text: a named
// stream, a colon outside the drive spec, a name Win32 leaves with a trailing
// dot or space that it does not keep as a name of its own, and in a verbatim
// path an empty, . or .. name or a name Win32 would trim (there it is a
// file of its own).
func windowsNamesIssue(w string, verbatim bool) bool {
	body := w
	if len(body) >= 2 && isDriveLetter(body[0]) && body[1] == ':' {
		body = body[2:]
	}
	names := strings.Split(body, `\`)
	last := len(names) - 1
	for i, name := range names {
		if name == "" || name == "." || name == ".." {
			if verbatim && (name != "" || i != 0 && i != last) {
				return true
			}
			continue
		}
		opened := winpath.OpenedName(name, i == last, verbatim, false)
		if strings.IndexByte(opened, ':') >= 0 {
			return true // a named stream or a provider path
		}
		if verbatim && opened != winpath.TrimmedName(opened, i == last) {
			return true // a trailing dot or space is part of the name here
		}
		if trimmed := strings.TrimRight(opened, ". "); trimmed != opened {
			if i == last || strings.Trim(opened, ".") != "" && strings.TrimRight(opened, " ") == opened {
				return true // a name that trims to nothing
			}
		}
	}
	return false
}

func hasShortNameSegment(w string) bool {
	for _, seg := range strings.Split(w, `\`) {
		if i := strings.IndexByte(seg, '~'); i > 0 && i+1 < len(seg) && seg[i+1] >= '0' && seg[i+1] <= '9' {
			return true
		}
	}
	return false
}

func placePOSIX(spelling string, o Options) (string, bool, ReasonCode) {
	s := spelling
	switch {
	case s == "~" || strings.HasPrefix(s, "~/"):
		if o.Home == "" {
			return "", false, ReasonDynamicExpansion
		}
		s = o.Home + strings.TrimPrefix(s, "~")
	case strings.HasPrefix(s, "~"):
		// ~name: the named account's home when the caller vouched for it, a
		// literal folder when name can never be a login, else unknown.
		h, ok, reason := tildeAccount(s, o)
		if !ok {
			return "", false, reason
		}
		s = h
	}
	if !strings.HasPrefix(s, "/") {
		if o.CWD == "" || !strings.HasPrefix(o.CWD, "/") {
			return "", false, ReasonDynamicCWD
		}
		s = o.CWD + "/" + s
	}
	return cleanPOSIX(s), true, ""
}

// tildeAccount expands a POSIX ~name prefix (s starts with ~ and is not ~ or
// ~/). The active login and the accounts the caller vouched for expand to their
// home; a name that can never be a login (., .., or a character no login has)
// is the literal folder ~name, as bash keeps a tilde word whose lookup fails
// (rel-1-0-10:GAP-0948); ~+ and ~- and the directory-stack forms are the
// walker's (resolveWord), so here they are unknown.
func tildeAccount(s string, o Options) (string, bool, ReasonCode) {
	name, rest := s[1:], ""
	if i := strings.IndexByte(name, '/'); i >= 0 {
		name, rest = name[:i], name[i:]
	}
	switch {
	case name == "" || name[0] == '+' || name[0] == '-':
		return "", false, ReasonDynamicExpansion
	case !validLoginName(name):
		return "./" + s, true, ""
	case o.Login != "" && strings.EqualFold(name, o.Login):
		home := o.loginHome
		if home == "" {
			home = o.Home
		}
		if home == "" {
			return "", false, ReasonDynamicExpansion
		}
		return strings.TrimRight(home, "/") + rest, true, ""
	}
	if h, ok := o.Accounts[name]; ok && (strings.HasPrefix(h, "/") || windowsShapedHome(h)) {
		return strings.TrimRight(h, `/\`) + rest, true, ""
	}
	if h, ok := tildeAccountParityAlias(name, rest, o); ok {
		return h, true, ""
	}
	return "", false, ReasonDynamicExpansion
}

// TildeAccountNames lists, once each and in order, the login names text spells
// as a POSIX ~name prefix: a ~ at the start of the text or after a blank, an
// operator, a quote, = or : (an over-reading: the caller looks each name up for
// Options.Accounts, and a name the walk never expands costs only that lookup).
// ~, ~/, ~+, ~- and names no login can have are not listed.
func TildeAccountNames(text string) []string {
	const before, after = " \t\n\r;&|()<>=:`\"'{},", "/ \t\n\r;&|()<>`\"'{},:"
	var names []string
	for i := strings.IndexByte(text, '~'); i >= 0; {
		if i == 0 || strings.IndexByte(before, text[i-1]) >= 0 {
			name := text[i+1:]
			if j := strings.IndexAny(name, after); j >= 0 {
				name = name[:j]
			}
			if validLoginName(name) && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
		j := strings.IndexByte(text[i+1:], '~')
		if j < 0 {
			break
		}
		i += 1 + j
	}
	return names
}

// validLoginName reports a name the passwd lookup of a tilde prefix can find:
// the POSIX portable login characters (plus @ and the trailing $ of a machine
// account), never . or .. and never a leading -.
func validLoginName(name string) bool {
	if name == "" || name == "." || name == ".." || name[0] == '-' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '_', c == '-', c == '@':
		case c == '$' && i == len(name)-1:
		default:
			return false
		}
	}
	return true
}

// lexicalCandidate is the Target.Lexical of a spelling placePath refused as
// not canonical: the absolute path it names with home, account and working
// folder applied and nothing collapsed, so the resolver can walk it physically
// (a .. after a link climbs from the link's target) and the classifier can read
// it as a pattern. Empty when the spelling has no such candidate (a device or
// share prefix, a provider path, an unexpanded %VAR%, an unknown folder).
func lexicalCandidate(spelling string, o Options) string {
	if spelling == "" {
		return ""
	}
	if o.flavor() == FlavorWindows {
		w := strings.ReplaceAll(spelling, "/", `\`)
		if strings.HasPrefix(w, `\\`) || strings.Contains(spelling, "::") || strings.Contains(w, "%") {
			return ""
		}
		if windowsPOSIXStepUpCrossesSymlink(spelling, o) {
			if lex := windowsPOSIXStepUpLexical(spelling, o); lex != "" {
				return lex
			}
		}
		// Win32 collapses . and .. by name before the file system sees the
		// path, so the only non-canonical part left is the 8.3-looking name,
		// a trailing dot or space or a stream: place the rest as usual.
		if abs, ok, _ := placeWindows(spelling, o); ok {
			return abs
		}
		return ""
	}
	s := spelling
	switch {
	case s == "~" || strings.HasPrefix(s, "~/"):
		if o.Home == "" {
			return ""
		}
		s = o.Home + strings.TrimPrefix(s, "~")
	case strings.HasPrefix(s, "~"):
		h, ok, _ := tildeAccount(s, o)
		if !ok {
			return ""
		}
		s = h
	}
	if !strings.HasPrefix(s, "/") {
		if o.CWD == "" || !strings.HasPrefix(o.CWD, "/") {
			return ""
		}
		s = strings.TrimRight(o.CWD, "/") + "/" + strings.TrimPrefix(s, "./")
	}
	return s
}

// cleanPOSIX collapses . and .. and repeated slashes. Pure lexical cleaning;
// it does not follow links, so a trailing .. after a symlink is lexical only.
func cleanPOSIX(p string) string {
	abs := strings.HasPrefix(p, "/")
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(out) > 0 && out[len(out)-1] != ".." {
				out = out[:len(out)-1]
			} else if !abs {
				out = append(out, "..")
			}
		default:
			out = append(out, part)
		}
	}
	res := strings.Join(out, "/")
	if abs {
		return "/" + res
	}
	if res == "" {
		return "."
	}
	return res
}

func placeWindows(spelling string, o Options) (string, bool, ReasonCode) {
	spelling = localWindowsURIPath(spelling)
	// A leading / on Windows depends on the dialect of the frontend walking the
	// text (review 6 #1): Git Bash / Cygwin (POSIX) use POSIX-absolute spellings
	// where only a /<drive>/ MSYS mount and /cygdrive/<drive>/ are known and
	// every other absolute path is a virtual root; cmd and PowerShell treat a
	// leading / as drive-root-relative (handled below); and when the dialect is
	// unknown or only guessed, a POSIX-absolute path has no known Windows target.
	if strings.HasPrefix(spelling, "/") {
		switch o.Dialect {
		case DialectCMD, DialectPowerShell:
			// drive-root-relative; handled by the \x branch below.
		case DialectPOSIX:
			if len(spelling) >= 2 && isDriveLetter(spelling[1]) && (len(spelling) == 2 || spelling[2] == '/') {
				rest := spelling[2:]
				if rest == "" {
					rest = "/" // bare /c is the drive root C:\, not drive-relative C: (review 6 #2)
				}
				spelling = strings.ToUpper(string(spelling[1])) + ":" + rest
			} else if m, ok := cygdriveMount(spelling); ok {
				spelling = m
			} else if o.AllowBenignVirtualPOSIX {
				if clean := cleanPOSIX(spelling); clean == "/dev/null" || clean == "/dev/zero" || !isProtectedVirtualPOSIXRoot(clean) {
					return clean, true, ""
				}
				return "", false, ReasonVirtualRoot
			} else {
				return "", false, ReasonVirtualRoot
			}
		default:
			// Windows flavor, dialect unknown or guessed: no known POSIX root.
			return "", false, ReasonVirtualRoot
		}
	}
	s := strings.ReplaceAll(spelling, "/", `\`)
	// A leading ~ is the home in PowerShell (its FileSystem provider) and a
	// literal folder name in cmd (GAP-1191): under PowerShell ~ and ~\x are
	// placed in the home; in a dialect only guessed the spelling has no known
	// target. Under Git Bash (POSIX) a ~ that reaches the placer is one the
	// word walk did not expand (an option argument such as --log-file=~/x, a
	// sed w file): it is placed in the home, as placePOSIX places it on a
	// POSIX host and as the walk expands a leading ~ word (isTilde) on this
	// host (rel-1-0-10:GAP-2306).
	if s == "~" || strings.HasPrefix(s, `~\`) {
		switch o.Dialect {
		case DialectPowerShell, DialectPOSIX:
			if !windowsShapedHome(o.Home) {
				return "", false, ReasonDynamicExpansion
			}
			s = strings.TrimRight(strings.ReplaceAll(o.Home, "/", `\`), `\`) + s[1:]
		case DialectCMD:
		default:
			return "", false, ReasonDynamicExpansion
		}
	}
	winCWD := windowsTranslateMSYSCWD(o.CWD)
	// Drive-absolute: C:\x
	if len(s) >= 2 && isDriveLetter(s[0]) && s[1] == ':' {
		rest := s[2:]
		if strings.HasPrefix(rest, `\`) {
			return normalizeWindows(s, o), true, ""
		}
		// C:foo is relative to the current folder of drive C. That is the
		// working folder when the working folder is on C (Win32 keeps one
		// current folder per drive, and the process's is its own drive's);
		// another drive's current folder is unknown (review P2,
		// rel-1-0-10:GAP-1078).
		if cwd := strings.ReplaceAll(winCWD, "/", `\`); len(cwd) >= 3 && isDriveLetter(cwd[0]) && cwd[1] == ':' && cwd[2] == '\\' &&
			strings.EqualFold(cwd[:1], s[:1]) && !strings.HasPrefix(winCWD, `\\`) {
			return normalizeWindows(strings.TrimRight(cwd, `\`)+`\`+rest, o), true, ""
		}
		return "", false, ReasonDynamicCWD
	}
	// Root-relative \x (relative to current drive).
	if strings.HasPrefix(s, `\`) {
		if o.Drive == "" {
			if winCWD != "" && len(winCWD) >= 2 && isDriveLetter(winCWD[0]) {
				return normalizeWindows(string(winCWD[0])+":"+s, o), true, ""
			}
			return "", false, ReasonDynamicCWD
		}
		return normalizeWindows(o.Drive+":"+s, o), true, ""
	}
	// Plain relative.
	if winCWD == "" {
		return "", false, ReasonDynamicCWD
	}
	if o.AllowBenignVirtualPOSIX && strings.HasPrefix(winCWD, "/") && !strings.HasPrefix(winCWD, "//") {
		clean := cleanPOSIX(strings.TrimRight(winCWD, "/") + "/" + strings.ReplaceAll(s, `\`, "/"))
		if clean == "/dev/null" || clean == "/dev/zero" || !isProtectedVirtualPOSIXRoot(clean) {
			return clean, true, ""
		}
		return "", false, ReasonVirtualRoot
	}
	return normalizeWindows(strings.TrimRight(winCWD, `\`)+`\`+s, o), true, ""
}

// windowsShapedHome reports a drive-absolute home (C:\Users\alice) a
// PowerShell ~ can stand for.
func windowsShapedHome(home string) bool {
	return len(home) >= 3 && isDriveLetter(home[0]) && home[1] == ':' && (home[2] == '\\' || home[2] == '/')
}

// normalizeWindows cleans . and .. segments, trims trailing dots and spaces on
// the final element (a Windows filesystem quirk that lets "x.exe ." name
// "x.exe"), and folds case when CaseInsensitive. A flagged special form must
// either normalize here or be rejected upstream -- never "known but flagged".
// localWindowsURIPath recognizes the local file URI spelling emitted by some
// Windows tools. localhost:///C:/x is a drive path, not a UNC share whose
// server is "C:".
func localWindowsURIPath(spelling string) string {
	const prefix = "localhost:///"
	if len(spelling) < len(prefix) || !strings.EqualFold(spelling[:len(prefix)], prefix) {
		return spelling
	}
	rest := spelling[len(prefix):]
	if len(rest) < 3 || !isDriveLetter(rest[0]) || rest[1] != ':' || (rest[2] != '/' && rest[2] != '\\') {
		return spelling
	}
	return rest
}

func normalizeWindows(p string, o Options) string {
	prefix := ""
	body := p
	for _, pre := range []string{`\\?\`, `\\.\`} {
		if strings.HasPrefix(body, pre) {
			prefix = pre
			body = body[len(pre):]
			break
		}
	}
	unc := ""
	if prefix == "" && strings.HasPrefix(body, `\\`) {
		unc = `\\`
		body = body[2:]
	}
	var drive string
	if len(body) >= 2 && isDriveLetter(body[0]) && body[1] == ':' {
		drive = body[:2]
		body = body[2:]
	}
	parts := strings.Split(body, `\`)
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, part)
		}
	}
	for i := range out {
		// Each name as Win32 opens it, by the rule the path facts read too: the
		// default-stream alias ::$DATA names the file itself (review WP2), the
		// index alias of a folder the folder (rel-1-0-10:GAP-1075), and the
		// trailing dots and spaces Win32 drops go (winpath.OpenedName).
		out[i] = winpath.OpenedName(out[i], i == len(out)-1, prefix == `\\?\`, false)
	}
	res := prefix + unc + drive
	if len(out) > 0 {
		joined := strings.Join(out, `\`)
		if res == "" || strings.HasSuffix(res, `\`) {
			res += joined
		} else {
			res += `\` + joined
		}
	} else if res == "" {
		res = `\`
	}
	if o.CaseInsensitive {
		res = strings.ToLower(res)
	}
	return res
}

func isDriveLetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// Key returns the canonical join key for a target: the physical path when the
// resolver has run, else the lexical path, case-folded for a case-insensitive
// flavor. It is the one key used for in-call link/data joins and chain join
// digests (review R7).
func (t Target) Key() string {
	v := t.Path
	if t.Physical != "" {
		v = t.Physical
	}
	if v == "" {
		return ""
	}
	if t.Flavor == FlavorWindows {
		return strings.ToLower(strings.ReplaceAll(v, "/", `\`))
	}
	// A case-insensitive POSIX filesystem (macOS default) folds the key so two
	// spellings of one protected file match (review R5-5).
	if t.CaseFold {
		return strings.ToLower(v)
	}
	return v
}

// looksGlob reports whether an unquoted word is a shell glob or brace-list
// pattern. A brace list ({a,b}) expands to several paths, so it is treated as a
// pattern (unknown) rather than one literal file (review PX-6, Q2).
func looksGlob(s string) bool {
	if strings.ContainsAny(s, "*?[") {
		return true
	}
	if i := strings.IndexByte(s, '{'); i >= 0 {
		if j := strings.IndexByte(s[i:], '}'); j > 0 && strings.Contains(s[i:i+j], ",") {
			return true
		}
	}
	return false
}

// KnownPathCanonical reports whether a path spelling is canonical for its
// flavor (the harness self-audit uses it to confirm no KNOWN path is
// non-canonical over the corpus -- review N4-6).
func KnownPathCanonical(spelling string, flavor Flavor) bool {
	return canonicalIssue(spelling, Options{Flavor: flavor}) == ""
}

// cygdriveMount maps a Cygwin /cygdrive/<drive>/rest to <drive>:\rest. ok is
// false for anything else (incl. /proc/cygdrive/... which is not this form).
func isProtectedVirtualPOSIXRoot(clean string) bool {
	if !strings.HasPrefix(clean, "/") || clean == "/" {
		return true
	}
	rest := clean[1:]
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		rest = rest[:slash]
	}
	switch strings.ToLower(rest) {
	case "etc", "home", "users", "root", "proc", "var", "sys", "dev", "usr",
		"lib", "bin", "sbin", "opt", "library", "private", "applications", "system",
		"mnt", "cygdrive", "wsl", "host":
		return true
	}
	return false
}

func cygdriveMount(s string) (string, bool) {
	const p = "/cygdrive/"
	if !strings.HasPrefix(s, p) || len(s) < len(p)+1 {
		return "", false
	}
	d := s[len(p)]
	rest := s[len(p)+1:]
	if !isDriveLetter(d) || (rest != "" && rest[0] != '/') {
		return "", false
	}
	if rest == "" {
		rest = "/" // /cygdrive/c is the drive root C:\, not drive-relative C: (review 6 #2)
	}
	return string(d) + ":" + rest, true
}

func windowsPOSIXStepUpLexical(spelling string, o Options) string {
	s := spelling
	if strings.HasPrefix(s, "/") && len(s) >= 2 && isDriveLetter(s[1]) && (len(s) == 2 || s[2] == '/') {
		rest := s[2:]
		if rest == "" {
			rest = "/"
		}
		s = strings.ToUpper(string(s[1])) + ":" + rest
	} else if m, ok := cygdriveMount(s); ok {
		s = m
	} else if (s == "~" || strings.HasPrefix(s, "~/")) && windowsShapedHome(o.Home) {
		s = strings.TrimRight(o.Home, `/\`) + strings.TrimPrefix(s, "~")
	}
	sw := strings.ReplaceAll(s, "/", `\`)
	if len(sw) >= 3 && isDriveLetter(sw[0]) && sw[1] == ':' && sw[2] == '\\' {
		return sw
	}
	if cwd := windowsTranslateMSYSCWD(o.CWD); windowsShapedHome(cwd) {
		return strings.TrimRight(strings.ReplaceAll(cwd, "/", `\`), `\`) + `\` + strings.TrimPrefix(sw, `.\`)
	}
	return ""
}

func windowsPOSIXStepUpCrossesSymlink(local string, o Options) bool {
	if o.Dialect != DialectPOSIX || o.LinkNameIsSymlink == nil {
		return false
	}
	sl := strings.ReplaceAll(local, `\`, "/")
	if sl != ".." && !strings.HasPrefix(sl, "../") && !strings.HasSuffix(sl, "/..") && !strings.Contains(sl, "/../") {
		return false
	}
	lex := windowsPOSIXStepUpLexical(local, o)
	if len(lex) < 3 || !isDriveLetter(lex[0]) || lex[1] != ':' || lex[2] != '\\' {
		return false
	}
	parts := strings.Split(lex[3:], `\`)
	prefix := lex[:2]
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if i > 0 && len(prefix) > 2 && o.LinkNameIsSymlink(prefix) {
				return true
			}
			continue
		}
		prefix += `\` + seg
	}
	return false
}

func windowsTranslateMSYSCWD(cwd string) string {
	if !strings.HasPrefix(cwd, "/") {
		return cwd
	}
	if len(cwd) >= 2 && isDriveLetter(cwd[1]) && (len(cwd) == 2 || cwd[2] == '/') {
		rest := cwd[2:]
		if rest == "" {
			rest = "/"
		}
		return strings.ReplaceAll(strings.ToUpper(string(cwd[1]))+":"+rest, "/", `\`)
	}
	if m, ok := cygdriveMount(cwd); ok {
		return strings.ReplaceAll(m, "/", `\`)
	}
	return cwd
}
