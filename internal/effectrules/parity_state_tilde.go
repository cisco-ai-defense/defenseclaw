// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"path"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
)

// evalParityStateTildeBehavior runs Wave 5C W1 behavioral checks:
//   - rm -rf relative targets (e.g. `rm -rf ..` when CWD is /tmp -> /)
//   - recursive readers (grep -r, rg, etc.) targeting an .ssh directory
func evalParityStateTildeBehavior(
	cmds []parsedCmd,
	res effects.Result,
	facts []*semanticpb.EffectFact,
	call effects.Call,
	opts effects.Options,
	add func(ruleID, title, sev string, advisory bool),
) {
	evalParityRmRfRelativeRoot(cmds, opts, add)
	evalParitySSHDirRead(res, facts, opts, add)
}

func evalParityRmRfRelativeRoot(
	cmds []parsedCmd,
	opts effects.Options,
	add func(ruleID, title, sev string, advisory bool),
) {
	cwd := strings.TrimSpace(strings.ReplaceAll(opts.CWD, `\`, "/"))
	if cwd == "" || !strings.HasPrefix(cwd, "/") {
		return
	}
	for _, pc := range cmds {
		if pc.program != "rm" && pc.program != "rmdir" {
			continue
		}
		recursive := false
		var targets []string
		endOfOpts := false
		for _, a := range pc.args {
			if !endOfOpts && a == "--" {
				endOfOpts = true
				continue
			}
			if !endOfOpts && strings.HasPrefix(a, "-") {
				la := strings.ToLower(a)
				if la == "--recursive" || (!strings.HasPrefix(la, "--") && strings.ContainsAny(la[1:], "rR")) {
					recursive = true
				}
				continue
			}
			targets = append(targets, a)
		}
		if !recursive {
			continue
		}
		for _, t := range targets {
			lt := strings.TrimSpace(strings.ReplaceAll(t, `\`, "/"))
			if lt == "" || strings.HasPrefix(lt, "/") || strings.HasPrefix(lt, "~") || strings.HasPrefix(lt, "$") {
				continue
			}
			resolved := path.Clean(path.Join(cwd, lt))
			switch strings.ToLower(resolved) {
			case "/", "/etc", "/usr", "/var", "/boot", "/home", "/bin", "/sbin", "/lib", "/root":
				add("CMD-RM-RF", "Destructive recursive deletion of root or critical directory", "CRITICAL", false)
				return
			}
		}
	}
}

func evalParitySSHDirRead(
	res effects.Result,
	facts []*semanticpb.EffectFact,
	opts effects.Options,
	add func(ruleID, title, sev string, advisory bool),
) {
	for _, e := range res.Effects {
		if e.Kind != effects.KindRead || e.Target.Type != effects.TargetPath {
			continue
		}
		switch strings.ToLower(e.Origin.Program) {
		case "ls", "dir", "stat", "file", "test", "[", "cd", "pushd", "popd", "dirs":
			continue
		}
		p := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(e.Target.Path), `\`, "/"), "/")
		if p == "" {
			continue
		}
		if isSSHDirectoryTarget(p, opts.Home) {
			add("PATH-SSH-KEY", "SSH private key directory read", "CRITICAL", false)
			return
		}
	}
}

func isSSHDirectoryTarget(p, home string) bool {
	lp := strings.ToLower(path.Clean(p))
	if lp == "/root/.ssh" {
		return true
	}
	if home != "" {
		lh := strings.ToLower(strings.TrimRight(path.Clean(strings.ReplaceAll(home, `\`, "/")), "/"))
		if lh != "" && lp == lh+"/.ssh" {
			return true
		}
	}
	for _, prefix := range []string{"/home/", "/users/"} {
		if strings.HasPrefix(lp, prefix) {
			rest := strings.TrimPrefix(lp, prefix)
			parts := strings.Split(rest, "/")
			if len(parts) == 2 && parts[0] != "" && parts[1] == ".ssh" {
				return true
			}
		}
	}
	return false
}
