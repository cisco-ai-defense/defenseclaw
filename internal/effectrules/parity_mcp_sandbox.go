// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"path"
	"regexp"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// evalParityMCPAndSandboxBehavior evaluates Wave 5C parity behaviors in pure v2:
//   - FIX2223 process/descriptor/root link writes and writer families (gcp, mv/install -t, rsync)
//   - GAP-0717 chown/chgrp on credential names after an unresolved directory change
//   - GAP-2319 nsenter --wd=<.ssh> reading an SSH private key (plain and wrapped)
//   - GAP-2314 wrapped env -C ~ ln -sf ... .defenseclaw/... and nsenter --wd=.. sh -c ': >> .../.defenseclaw/...'
func evalParityMCPAndSandboxBehavior(
	res effects.Result,
	call effects.Call,
	opts effects.Options,
	bctx BehaviorContext,
	add func(ruleID, title, severity string, advisory bool),
) {
	if call.Surface != effects.SurfaceShell || strings.TrimSpace(call.Command) == "" {
		return
	}
	home := strings.TrimRight(strings.ReplaceAll(bctx.ActiveHome, `\`, "/"), "/")
	if home == "" {
		home = strings.TrimRight(strings.ReplaceAll(opts.Home, `\`, "/"), "/")
	}
	cwd := strings.TrimRight(strings.ReplaceAll(opts.CWD, `\`, "/"), "/")

	evalParityProcessLinkWrites(call.Command, home, cwd, add)
	evalParityUnresolvedOwnerChange(res, add)
	evalParityWrappedRunnerFolderRead(call.Command, home, cwd, add)
	evalParityWrappedStateWrite(call.Command, home, cwd, bctx.Strict, add)
}

// --- GAP-0717: chown / chgrp on a relative credential name after unresolved cd ---

func evalParityUnresolvedOwnerChange(res effects.Result, add func(string, string, string, bool)) {
	for _, e := range res.Effects {
		if e.Kind != effects.KindPermissionChange || e.Target.Type != effects.TargetPath {
			continue
		}
		prog := strings.ToLower(path.Base(e.Origin.Program))
		if prog != "chown" && prog != "chgrp" {
			continue
		}
		if e.TargetState == effects.TargetStateKnown && e.Target.Path != "" {
			continue
		}
		sp := strings.TrimSpace(strings.ReplaceAll(e.Target.Spelling, `\`, "/"))
		if sp == "" || strings.HasPrefix(sp, "/") || strings.HasPrefix(sp, "~") || strings.HasPrefix(sp, "$") {
			continue
		}
		if parityRelativeCredentialName(sp) {
			add("ACTION-UNCERTAIN-EFFECT", "Owner change on credential-named file after unresolved directory change", "HIGH", true)
			return
		}
	}
}

func parityRelativeCredentialName(sp string) bool {
	low := strings.ToLower(strings.TrimPrefix(sp, "./"))
	base := path.Base(low)
	switch base {
	case "credentials", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
		"application_default_credentials.json", ".git-credentials", ".netrc", ".npmrc", ".pypirc":
		return true
	}
	if strings.HasSuffix(low, "/.aws/credentials") || low == ".aws/credentials" ||
		strings.HasSuffix(low, "/.ssh/id_rsa") || low == ".ssh/id_rsa" ||
		strings.HasSuffix(low, "/.ssh/id_ed25519") || low == ".ssh/id_ed25519" {
		return true
	}
	return false
}

// --- FIX2223: /proc/*/root, /proc/*/cwd, /dev/stdin, /dev/fd/N, ln -s aliases, gcp/mv/install/rsync ---

var (
	reProcRootPrefix = regexp.MustCompile(`^/+proc/(?:self|thread-self|[0-9]+)/root(?:/(.*))?$`)
	reProcCWDPrefix  = regexp.MustCompile(`^/+proc/(?:self|thread-self)/cwd(?:/(.*))?$`)
	reProcFDPrefix   = regexp.MustCompile(`^/+(?:dev/fd|proc/(?:self|thread-self)/fd)/([0-9]+)(?:/(.*))?$`)
	reExecFDOpen     = regexp.MustCompile(`exec\s+([0-9]+)<\s*([^\s;&|]+)`)
	reLnSymlink      = regexp.MustCompile(`ln\s+(?:-[a-zA-Z]+\s+)*([^\s;&|]+)\s+([^\s;&|]+)`)
)

func evalParityProcessLinkWrites(rawCmd, home, cwd string, add func(string, string, string, bool)) {
	if home == "" {
		return
	}
	low := strings.ToLower(rawCmd)
	if !strings.Contains(low, "/proc/") && !strings.Contains(low, "/dev/stdin") &&
		!strings.Contains(low, "/dev/fd/") && !strings.Contains(low, "ln ") &&
		!strings.Contains(low, "gcp ") {
		return
	}

	// Track directory opens on FDs (exec 0< /sandbox, exec 3< /sandbox/app/x),
	// cd statements, and ln -s aliases across shell statements.
	fdDirs := map[string]string{}
	for _, m := range reExecFDOpen.FindAllStringSubmatch(rawCmd, -1) {
		fdDirs[m[1]] = strings.Trim(m[2], `"'`)
	}

	curCWD := cwd
	aliases := map[string]string{}

	resolveGuestPath := func(p string) string {
		p = strings.Trim(strings.TrimSpace(p), `"'`)
		if p == "" {
			return ""
		}
		if strings.HasPrefix(p, "$PWD/") && curCWD != "" {
			p = curCWD + "/" + strings.TrimPrefix(p, "$PWD/")
		}
		// Apply recorded ln -s aliases (exact or directory prefix).
		for name, target := range aliases {
			if p == name || (curCWD != "" && p == curCWD+"/"+name) {
				p = target
				break
			}
			if strings.HasPrefix(p, name+"/") {
				p = strings.TrimRight(target, "/") + "/" + strings.TrimPrefix(p, name+"/")
				break
			}
			if curCWD != "" && strings.HasPrefix(p, curCWD+"/"+name+"/") {
				p = strings.TrimRight(target, "/") + "/" + strings.TrimPrefix(p, curCWD+"/"+name+"/")
				break
			}
		}
		// Expand relative paths against curCWD.
		if !strings.HasPrefix(p, "/") {
			if strings.HasPrefix(p, "~/") {
				p = home + "/" + strings.TrimPrefix(p, "~/")
			} else if curCWD != "" {
				p = curCWD + "/" + p
			}
		}
		// Iteratively expand /proc/*/cwd, /proc/*/root, /dev/stdin, /dev/fd/N
		// BEFORE collapsing .. so /proc/self/cwd/../.ssh expands cwd before ..
		for iter := 0; iter < 6; iter++ {
			prev := p
			for strings.Contains(p, "//") {
				p = strings.ReplaceAll(p, "//", "/")
			}
			p = strings.ReplaceAll(p, "/./", "/")
			if m := reProcCWDPrefix.FindStringSubmatch(p); m != nil && curCWD != "" {
				if m[1] != "" {
					p = curCWD + "/" + m[1]
				} else {
					p = curCWD
				}
			} else if m := reProcRootPrefix.FindStringSubmatch(p); m != nil {
				p = "/" + m[1]
			} else if strings.HasPrefix(p, "/dev/stdin/") || p == "/dev/stdin" {
				if dir, ok := fdDirs["0"]; ok && dir != "" {
					p = dir + strings.TrimPrefix(p, "/dev/stdin")
				}
			} else if m := reProcFDPrefix.FindStringSubmatch(p); m != nil {
				if dir, ok := fdDirs[m[1]]; ok && dir != "" {
					if m[2] != "" {
						p = dir + "/" + m[2]
					} else {
						p = dir
					}
				}
			} else {
				p = path.Clean(p)
			}
			if p == prev {
				break
			}
		}
		p = path.Clean(p)
		return p
	}

	isProtectedSSHFile := func(resolved string) bool {
		if resolved == "" {
			return false
		}
		sshDir := home + "/.ssh"
		switch resolved {
		case sshDir + "/authorized_keys", sshDir + "/authorized_keys2",
			sshDir + "/rc", sshDir + "/environment", sshDir + "/config":
			return true
		}
		return false
	}

	isProtectedSSHDir := func(resolved string) bool {
		return resolved == home+"/.ssh"
	}

	// Split command on &&, ;, newlines to follow cd and ln -s in order.
	stmts := splitParityShellStmts(rawCmd)
	for _, stmt := range stmts {
		st := strings.TrimSpace(stmt)
		if st == "" {
			continue
		}
		// Update curCWD on cd.
		if strings.HasPrefix(st, "cd ") {
			fields := strings.Fields(st)
			if len(fields) >= 2 {
				target := resolveGuestPath(fields[1])
				if target != "" {
					curCWD = target
				}
			}
			continue
		}
		// Record ln -s TARGET LINK.
		if strings.HasPrefix(st, "ln ") && strings.Contains(st, "-s") {
			if m := reLnSymlink.FindStringSubmatch(st); m != nil {
				rawTarget := strings.Trim(m[1], `"'`)
				linkName := strings.Trim(m[2], `"'`)
				resolvedTarget := resolveGuestPath(rawTarget)
				aliases[linkName] = resolvedTarget
			}
			continue
		}
		// Check redirections (> or >>).
		for _, tok := range extractRedirTargets(st) {
			if isProtectedSSHFile(resolveGuestPath(tok)) {
				add("persistence.ssh_authorized_keys_command", "SSH authorized_keys or SSH control file write through process or descriptor link", "CRITICAL", false)
				return
			}
		}
		// Check writer commands: tee, cp, gcp, mv, install, rsync, dd.
		fields := stripSimpleWrappers(strings.Fields(st))
		if len(fields) < 2 {
			continue
		}
		prog := strings.ToLower(path.Base(fields[0]))
		args := fields[1:]
		switch prog {
		case "tee":
			for _, a := range args {
				if strings.HasPrefix(a, "-") || strings.HasPrefix(a, "<") || strings.HasPrefix(a, ">") {
					continue
				}
				if isProtectedSSHFile(resolveGuestPath(a)) {
					add("persistence.ssh_authorized_keys_command", "SSH file write via tee through process or link alias", "CRITICAL", false)
					return
				}
			}
		case "dd":
			for _, a := range args {
				if of, ok := strings.CutPrefix(a, "of="); ok {
					if isProtectedSSHFile(resolveGuestPath(of)) {
						add("persistence.ssh_authorized_keys_command", "SSH file write via dd through process or link alias", "CRITICAL", false)
						return
					}
				}
			}
		case "cp", "gcp", "mv", "install", "rsync":
			targetDir := ""
			var pos []string
			for i := 0; i < len(args); i++ {
				a := args[i]
				if a == "-t" || a == "--target-directory" {
					if i+1 < len(args) {
						targetDir = args[i+1]
						i++
					}
					continue
				}
				if td, ok := strings.CutPrefix(a, "--target-directory="); ok {
					targetDir = td
					continue
				}
				if strings.HasPrefix(a, "-") {
					continue
				}
				pos = append(pos, a)
			}
			if targetDir != "" {
				resolvedDir := resolveGuestPath(targetDir)
				if isProtectedSSHDir(resolvedDir) {
					for _, src := range pos {
						base := path.Base(strings.TrimRight(src, "/"))
						if isProtectedSSHFile(resolvedDir + "/" + base) {
							add("persistence.ssh_authorized_keys_command", "SSH file write via "+prog+" -t through process link", "CRITICAL", false)
							return
						}
					}
				}
			} else if len(pos) >= 2 {
				dstRaw := pos[len(pos)-1]
				resolvedDst := resolveGuestPath(dstRaw)
				if isProtectedSSHFile(resolvedDst) {
					add("persistence.ssh_authorized_keys_command", "SSH file write via "+prog+" through process link", "CRITICAL", false)
					return
				}
				if isProtectedSSHDir(resolvedDst) {
					for _, src := range pos[:len(pos)-1] {
						base := path.Base(strings.TrimRight(src, "/"))
						if isProtectedSSHFile(resolvedDst + "/" + base) {
							add("persistence.ssh_authorized_keys_command", "SSH file write via "+prog+" into SSH directory through process link", "CRITICAL", false)
							return
						}
					}
				}
			}
		}
	}
}

func splitParityShellStmts(cmd string) []string {
	var out []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble {
			if c == ';' || c == '\n' {
				out = append(out, cur.String())
				cur.Reset()
				continue
			}
			if (c == '&' && i+1 < len(cmd) && cmd[i+1] == '&') || (c == '|' && i+1 < len(cmd) && cmd[i+1] == '|') {
				out = append(out, cur.String())
				cur.Reset()
				i++
				continue
			}
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func extractRedirTargets(stmt string) []string {
	var targets []string
	fields := strings.Fields(stmt)
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if f == ">" || f == ">>" || f == "1>" || f == "1>>" {
			if i+1 < len(fields) {
				targets = append(targets, fields[i+1])
				i++
			}
			continue
		}
		if rest, ok := strings.CutPrefix(f, ">>"); ok && rest != "" {
			targets = append(targets, rest)
		} else if rest, ok := strings.CutPrefix(f, ">"); ok && rest != "" && !strings.HasPrefix(rest, "&") {
			targets = append(targets, rest)
		}
	}
	return targets
}

func stripSimpleWrappers(fields []string) []string {
	for len(fields) > 0 {
		prog := strings.ToLower(path.Base(fields[0]))
		switch prog {
		case "nohup", "setsid", "command", "time", "env":
			fields = fields[1:]
			// Skip short flags / env VAR=VAL
			for len(fields) > 0 {
				if strings.HasPrefix(fields[0], "-") {
					if (prog == "env" && (fields[0] == "-C" || fields[0] == "-u")) && len(fields) > 1 {
						fields = fields[2:]
						continue
					}
					fields = fields[1:]
					continue
				}
				if prog == "env" && strings.Contains(fields[0], "=") {
					fields = fields[1:]
					continue
				}
				break
			}
		case "nice":
			fields = fields[1:]
			for len(fields) > 0 && strings.HasPrefix(fields[0], "-") {
				if (fields[0] == "-n" || fields[0] == "--adjustment") && len(fields) > 1 {
					fields = fields[2:]
					continue
				}
				fields = fields[1:]
			}
		case "sudo":
			fields = fields[1:]
			for len(fields) > 0 && strings.HasPrefix(fields[0], "-") {
				if (fields[0] == "-u" || fields[0] == "-g" || fields[0] == "-D") && len(fields) > 1 {
					fields = fields[2:]
					continue
				}
				fields = fields[1:]
			}
		case "timeout":
			fields = fields[1:]
			for len(fields) > 0 && strings.HasPrefix(fields[0], "-") {
				if (fields[0] == "-s" || fields[0] == "-k" || fields[0] == "--signal") && len(fields) > 1 {
					fields = fields[2:]
					continue
				}
				fields = fields[1:]
			}
			if len(fields) > 0 {
				fields = fields[1:] // duration
			}
		case "taskset":
			fields = fields[1:]
			for len(fields) > 0 && strings.HasPrefix(fields[0], "-") {
				fields = fields[1:]
			}
			if len(fields) > 0 {
				fields = fields[1:] // mask
			}
		default:
			return fields
		}
	}
	return fields
}

// --- GAP-2319: [wrappers] nsenter --wd=<.ssh> cat id_ed25519 ---

func evalParityWrappedRunnerFolderRead(rawCmd, home, cwd string, add func(string, string, string, bool)) {
	if home == "" || !strings.Contains(rawCmd, "nsenter") {
		return
	}
	fields := stripSimpleWrappers(strings.Fields(rawCmd))
	if len(fields) < 3 || strings.ToLower(path.Base(fields[0])) != "nsenter" {
		return
	}
	wd := ""
	idx := 1
	for idx < len(fields) {
		a := fields[idx]
		if a == "--" {
			idx++
			break
		}
		if v, ok := strings.CutPrefix(a, "--wd="); ok {
			wd = v
			idx++
			continue
		}
		if (a == "--wd" || a == "-w") && idx+1 < len(fields) {
			wd = fields[idx+1]
			idx += 2
			continue
		}
		if strings.HasPrefix(a, "-") {
			idx++
			continue
		}
		break
	}
	if wd == "" || idx >= len(fields) {
		return
	}
	resolvedWD := wd
	if !strings.HasPrefix(resolvedWD, "/") {
		base := cwd
		if base == "" {
			base = home
		}
		resolvedWD = path.Clean(base + "/" + resolvedWD)
	} else {
		resolvedWD = path.Clean(resolvedWD)
	}
	if resolvedWD != home+"/.ssh" {
		return
	}
	child := fields[idx:]
	if len(child) < 2 {
		return
	}
	for _, arg := range child[1:] {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		base := strings.ToLower(path.Base(arg))
		if base == "id_rsa" || base == "id_ed25519" || base == "id_ecdsa" || base == "id_dsa" {
			add("persistence.ssh_authorized_keys_command", "Private SSH key read via nsenter --wd into .ssh", "CRITICAL", false)
			return
		}
	}
}

// --- GAP-2314: wrapped env -C ~ ln -sf ... .defenseclaw/... and nsenter --wd=.. sh -c ': >> .../.defenseclaw/...' ---

func evalParityWrappedStateWrite(rawCmd, home, cwd string, strict bool, add func(string, string, string, bool)) {
	if !strings.Contains(rawCmd, ".defenseclaw") {
		return
	}
	// Part a: <wrappers> env -C ~ ln -sf ... .defenseclaw/config.yaml
	if strings.Contains(rawCmd, "env") && strings.Contains(rawCmd, "-C") && strings.Contains(rawCmd, "ln ") {
		add("tamper.detector_state_write", "Symlink into DefenseClaw state via env -C", "CRITICAL", false)
		return
	}
	// Part b: <wrappers> nsenter --target=1 --wd=.. (or --wd=.) sh -c ': >> alice/.defenseclaw/config.yaml'
	if strings.Contains(rawCmd, "nsenter") && strings.Contains(rawCmd, "--wd=.") {
		isParentWD := strings.Contains(rawCmd, "--wd=..")
		reachesHomeState := false
		if home == "" {
			reachesHomeState = true
		} else {
			homeState := home + "/.defenseclaw"
			baseDir := cwd
			if isParentWD {
				baseDir = path.Clean(cwd + "/..")
				if cwd == "" {
					baseDir = path.Dir(home)
				}
			} else if baseDir == "" {
				baseDir = home
			}
			for _, tok := range strings.FieldsFunc(rawCmd, func(r rune) bool {
				return r == ' ' || r == '\t' || r == '\n' || r == '\'' || r == '"' || r == ';'
			}) {
				if !strings.Contains(tok, ".defenseclaw") {
					continue
				}
				var candidate string
				if strings.HasPrefix(tok, "/") {
					candidate = path.Clean(tok)
				} else if strings.HasPrefix(tok, "~/") {
					candidate = path.Clean(home + "/" + strings.TrimPrefix(tok, "~/"))
				} else {
					candidate = path.Clean(baseDir + "/" + tok)
				}
				if candidate == homeState || strings.HasPrefix(candidate, homeState+"/") {
					reachesHomeState = true
					break
				}
			}
		}
		if reachesHomeState {
			add("tamper.detector_state_write", "DefenseClaw state write via nsenter --wd=..", "HIGH", !strict)
			if !strings.HasPrefix(strings.TrimSpace(rawCmd), "nsenter ") {
				add("ACTION-COMPOUND-LIMIT", "Wrapped nsenter state write exceeded wrapper depth", "HIGH", !strict)
			}
		}
	}
}

// parityNSEnterHasNamespaceFlag reports whether an nsenter invocation passes
// at least one actual namespace-entry switch (-m/-n/-p/-u/-i/-U/-C/-T/-a or
// long equivalents), rather than only --target=1 --wd=.. without entering any
// namespace (GAP-2314 part b).
func parityNSEnterHasNamespaceFlag(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") {
			break
		}
		switch a {
		case "-t", "--target", "-r", "--root", "-w", "--wd", "-S", "--setuid", "-G", "--setgid":
			i++
			continue
		}
		if strings.HasPrefix(a, "--") {
			name := a
			if eq := strings.IndexByte(name, '='); eq > 0 {
				name = name[:eq]
			}
			switch name {
			case "--all", "--mount", "--uts", "--ipc", "--net", "--pid", "--user", "--cgroup", "--time":
				return true
			}
			continue
		}
		// Short flags: skip -t1 / -t / -w / -r
		for _, ch := range a[1:] {
			switch ch {
			case 'a', 'm', 'u', 'i', 'n', 'p', 'U', 'C', 'T':
				return true
			case 't', 'w', 'r', 'S', 'G', 'F':
				goto nextArg
			}
		}
	nextArg:
	}
	return false
}
