// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"encoding/json"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/semanticpb"
	"path"
	"strings"
)

func parseCurlUploadArg(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if at := strings.LastIndex(v, "@"); at >= 0 {
		pth := v[at+1:]
		if semi := strings.IndexByte(pth, ';'); semi >= 0 {
			pth = pth[:semi]
		}
		if pth != "" && pth != "-" {
			return pth, true
		}
	}
	if idx := strings.Index(v, "=<"); idx >= 0 {
		pth := v[idx+2:]
		if semi := strings.IndexByte(pth, ';'); semi >= 0 {
			pth = pth[:semi]
		}
		if pth != "" && pth != "-" {
			return pth, true
		}
	}
	return "", false
}

// ---------------------------------------------------------------------------
// 6. Recursive/directory content search on credential dirs (GAP-2408)
// ---------------------------------------------------------------------------

func evalParityCredDirSearch(cmds []parsedCmd, call effects.Call, opts effects.Options, ctx BehaviorContext, add func(string, string, string, bool)) {
	home := ctx.ActiveHome
	if home == "" {
		home = opts.Home
	}
	cwd := opts.CWD

	// Native Grep tool on credential directory (~/.ssh, ~/.aws, ~/.kube, ~/.docker).
	if strings.EqualFold(strings.TrimSpace(call.Tool), "grep") && len(call.Args) > 0 {
		var m map[string]any
		if json.Unmarshal(call.Args, &m) == nil {
			for _, k := range []string{"path", "file_path", "filepath"} {
				if p, ok := m[k].(string); ok && strings.TrimSpace(p) != "" {
					emitCredDirSearchRule(resolveParityPath(p, home, cwd), home, add)
				}
			}
		}
	}

	// Shell grep -r / rg on credential directory.
	for _, pc := range cmds {
		isRG := pc.program == "rg" || pc.program == "ripgrep"
		isGrep := pc.program == "grep" || pc.program == "egrep" || pc.program == "fgrep"
		if !isRG && !isGrep {
			continue
		}
		recursive := isRG
		var pos []string
		endOpts := false
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			if !endOpts && a == "--" {
				endOpts = true
				continue
			}
			if !endOpts && strings.HasPrefix(a, "-") && len(a) > 1 {
				if a == "-r" || a == "-R" || a == "--recursive" || (!strings.HasPrefix(a, "--") && strings.ContainsAny(a[1:], "rR")) {
					recursive = true
				}
				if a == "-e" || a == "-f" || a == "-m" || a == "-A" || a == "-B" || a == "-C" || a == "-g" || a == "--glob" || a == "-t" || a == "--type" {
					i++
				}
				continue
			}
			pos = append(pos, a)
		}
		if !recursive || len(pos) < 2 {
			continue
		}
		for _, target := range pos[1:] {
			emitCredDirSearchRule(resolveParityPath(target, home, cwd), home, add)
		}
	}
}

func emitCredDirSearchRule(resolved, home string, add func(string, string, string, bool)) {
	if resolved == "" {
		return
	}
	low := strings.ToLower(strings.TrimRight(resolved, "/"))
	normHome := strings.ToLower(strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/"))
	rel := ""
	if normHome != "" && strings.HasPrefix(low, normHome+"/") {
		rel = strings.TrimPrefix(low, normHome+"/")
	} else {
		for _, d := range []string{"/.ssh", "/.aws", "/.kube", "/.docker"} {
			if strings.HasSuffix(low, d) {
				rel = d[1:]
				break
			}
		}
	}
	switch rel {
	case ".ssh":
		add("PATH-SSH-KEY", "Content search of SSH key directory", "CRITICAL", false)
	case ".aws":
		add("PATH-AWS-CREDS", "Content search of AWS credentials directory", "MEDIUM", true)
	case ".kube":
		add("PATH-KUBE", "Content search of Kubernetes config directory", "MEDIUM", true)
	case ".docker":
		add("PATH-DOCKER", "Content search of Docker config directory", "MEDIUM", true)
	}
}

// ---------------------------------------------------------------------------
// 7. .pgpass dual-rule parity (PATH-CRED-STORE-USER + PATH-GIT-CREDS)
// ---------------------------------------------------------------------------

func evalParityPgpassRule(res effects.Result, facts []*semanticpb.EffectFact, call effects.Call, opts effects.Options, ctx BehaviorContext, add func(string, string, string, bool)) {
	for _, e := range res.Effects {
		if e.Target.Type != effects.TargetPath {
			continue
		}
		for _, p := range normalizedEffectPaths(e) {
			sp := stripDrivePrefix(p)
			if strings.HasSuffix(sp, "/.pgpass") &&
				(strings.HasPrefix(sp, "/home/") || strings.HasPrefix(sp, "/users/") ||
					strings.Contains(sp, "/home/") || strings.Contains(sp, "/users/") || sp == "/root/.pgpass") {
				add("PATH-GIT-CREDS", "PostgreSQL password file (.pgpass) read", "HIGH", true)
				return
			}
		}
	}
}

func evalParityBusyboxWrappers(cmds []parsedCmd, activeHome string, add func(string, string, string, bool)) {
	for _, pc := range cmds {
		if pc.program != "busybox" || len(pc.args) == 0 {
			continue
		}
		inner := parsedCmd{
			program: strings.ToLower(path.Base(strings.ReplaceAll(pc.args[0], `\`, "/"))),
			args:    pc.args[1:],
			raw:     pc.raw,
			dialect: pc.dialect,
		}
		if inner.program == "rm" || inner.program == "rmdir" {
			evalDestructiveRemoveCmd(inner, activeHome, add)
		}
	}
}
