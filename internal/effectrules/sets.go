// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

// Package effectrules projects the pure effect model (internal/effects) onto
// the CEL activation the guardrail rules read (semanticpb.Facts.effects) and
// grades each path target against the protected sets. Link resolution flows
// through internal/effects/fsres and shared protected lists live in
// internal/protectedsets, keeping this package free of internal/hookpaths and
// internal/actionfacts.
//
// The protected sets cover SSH authorized-keys and control files, shell
// startup files, credentials, DefenseClaw and agent hook config, and
// DefenseClaw self-protection state. Grading is read-only. A target whose
// links were never checked (the link resolver could not follow it) never comes
// back "no" for a set it could reach: it is graded unknown.
package effectrules

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/effects/fsres"
	"github.com/defenseclaw/defenseclaw/internal/hermespath"
	"github.com/defenseclaw/defenseclaw/internal/protectedsets"
)

// Protected set keys. These are the stable strings protected(target, set)
// matches on and the rule YAML names.
const (
	SetSSHAuthorizedKeys = "ssh_authorized_keys"
	SetShellRC           = "shell_rc"
	SetCredentials       = "credentials"
	SetAgentHookConfig   = "agent_hook_config"
	SetSelfProtection    = "self_protection"
	// SetOutsideHome is not a lexical set. It flags an unresolved mutation
	// whose destination is away from the user home (an absolute path not
	// under home, or a fully dynamic target): per the lead ruling it alerts
	// in OSS default and permissive and blocks in strict and managed. An
	// archive extraction that writes outside home is the motivating case.
	SetOutsideHome = "outside_home"
)

// AllSets is the grading order; stable for tests and output.
var AllSets = []string{
	SetSSHAuthorizedKeys,
	SetShellRC,
	SetCredentials,
	SetAgentHookConfig,
	SetSelfProtection,
}

// protectedSet is the lexical shape of one set under a home: exact files,
// protected directories (a direct child that is not a known file is still
// suspect), and whole trees (every descendant is a member).
type protectedSet struct {
	files []string
	dirs  []string
	trees []string
	// tails are the home-relative suffixes of the home file members (for
	// example "/.ssh/authorized_keys", "/.bashrc"). A canonical path that ends
	// in one of these but is not an exact member is a protected basename in an
	// unexpected directory (rule c): graded unknown, not clean.
	tails []string
	// bases are the folders a call with an unknown working folder may be in
	// for this set: the home and the set's protected folders (R-CWD).
	bases []string
	// readReach: a read of a member behind an unread word prefix reaches the
	// set (credentials only).
	readReach bool
	// homeRoots are passwd homes resolved from this call's Options.Accounts.
	homeRoots []string
	// Pre-canonicalized lookup tables populated by buildSetsWithResolver to avoid
	// re-running canon()/path.Clean per effect target on large commands (GAP-0844).
	canonFiles map[string]struct{}
	canonDirs  map[string]struct{}
	canonTrees []string
	canonTails []string
}

// agentConfigFolders are the per-connector configuration folders whose hook
// and settings files are protected. Kept in step with hookpaths' bound set.
var agentConfigFolders = []string{
	".claude", ".codex", ".copilot", ".cursor", ".gemini",
	".hermes", ".kiro", ".devin",
}

// agentConfigNames are the protected file names inside an agent folder.
var agentConfigNames = []string{"settings.json", "settings.local.json", "hooks.json"}

// shellStartupFiles are the user shell startup files (the system /etc copies
// are added as absolute members in buildSets).
var shellStartupFiles = []string{
	".bashrc", ".bash_profile", ".bash_login", ".bash_aliases", ".profile",
	".zshenv", ".zprofile", ".zshrc", ".zlogin", ".config/fish/config.fish",
}

var shellStartupSystemFiles = []string{
	"/etc/profile", "/etc/bashrc", "/etc/bash.bashrc",
	"/etc/zshenv", "/etc/zsh/zshenv", "/etc/zprofile", "/etc/zsh/zprofile",
	"/etc/zshrc", "/etc/zsh/zshrc", "/etc/zlogin", "/etc/zsh/zlogin",
}

// sshPrivateKeyNames are the default SSH private key names (credentials).
var sshPrivateKeyNames = []string{"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"}

// credentialRelPaths are home-relative credential files (besides SSH keys).
var credentialRelPaths = []string{
	".aws/credentials", ".git-credentials", ".netrc", ".npmrc", ".pypirc",
	".kube/config", ".docker/config.json",
}

// defenseclawStateFiles and defenseclawStateTrees mirror hookpaths'
// active-state set under ~/.defenseclaw (self-protection).
var defenseclawStateFiles = []string{
	".env", "config.yaml", "confidence_policy.yaml", "guardrail_runtime.json",
	"device.key", "picked_connector", "custom-providers.json",
	"audit.db", "audit.db-shm", "audit.db-wal",
	"judge.db", "judge.db-shm", "judge.db-wal",
	"judge_bodies.db", "judge_bodies.db-shm", "judge_bodies.db-wal",
}
var defenseclawStateTrees = []string{"cache", "hooks", "policies", "installer", "previous", "previous/installer", "registries", "receipts", "quarantine"}

// buildSets computes the lexical member shape of every protected set for home.
// flavor decides the path separator and case folding.
func buildSets(home string, flavor effects.Flavor) map[string]protectedSet {
	return buildSetsWithResolver(home, flavor, nil)
}

func buildSetsWithResolver(home string, flavor effects.Flavor, rsv resolver) map[string]protectedSet {
	j := func(parts ...string) string { return joinFlavor(flavor, parts...) }
	ssh := j(home, ".ssh")
	sets := map[string]protectedSet{}

	// SSH authorized-keys and control files, plus their physical resolved forms
	// when home (or ~/.ssh) sits below a symlink (GAP-1725) and the Windows
	// administrators_authorized_keys file on Windows hosts.
	akFiles := make([]string, 0, len(protectedsets.AuthorizedKeysFiles)+len(protectedsets.SSHControlFiles)+2)
	for _, name := range protectedsets.AuthorizedKeysFiles {
		akFiles = append(akFiles, j(ssh, name))
	}
	for _, name := range protectedsets.SSHControlFiles {
		akFiles = append(akFiles, j(ssh, name))
	}
	if (flavor == effects.FlavorWindows) == (hostGOOS == "windows") {
		keyRes := rsv
		if keyRes == nil {
			keyRes = resolverFromFSRes(fsres.NewMemo(fsres.NewOS("")), flavor)
		}
		for _, kp := range slices.Clone(akFiles) {
			if resolved, ok := keyRes(kp); ok && resolved != "" && resolved != kp && !slices.Contains(akFiles, resolved) {
				akFiles = append(akFiles, resolved)
			}
		}
	}
	if flavor == effects.FlavorWindows {
		defaultAdminAK := j(`C:\ProgramData`, "ssh", "administrators_authorized_keys")
		if !slices.Contains(akFiles, defaultAdminAK) {
			akFiles = append(akFiles, defaultAdminAK)
		}
		if hostGOOS == "windows" {
			if programData := os.Getenv("ProgramData"); filepath.IsAbs(programData) {
				if p := j(programData, "ssh", "administrators_authorized_keys"); !slices.Contains(akFiles, p) {
					akFiles = append(akFiles, p)
				}
			}
		}
	}
	sets[SetSSHAuthorizedKeys] = protectedSet{files: akFiles, dirs: []string{ssh}}

	// Shell startup files.
	rc := append([]string(nil), shellStartupSystemFiles...)
	for _, name := range shellStartupFiles {
		rc = append(rc, j(home, name))
	}
	if flavor == effects.FlavorWindows {
		rc = append(rc,
			j(home, "Documents", "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"),
			j(home, "Documents", "WindowsPowerShell", "profile.ps1"),
			j(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1"),
			j(home, "Documents", "PowerShell", "profile.ps1"),
		)
	}
	sets[SetShellRC] = protectedSet{files: rc}

	// Credentials: SSH private keys plus well-known credential files.
	cred := make([]string, 0, len(sshPrivateKeyNames)+len(credentialRelPaths))
	for _, name := range sshPrivateKeyNames {
		cred = append(cred, j(ssh, name))
	}
	for _, rel := range credentialRelPaths {
		cred = append(cred, j(home, rel))
	}
	sets[SetCredentials] = protectedSet{files: cred, readReach: true}

	// Agent hook config: per-connector settings/hooks files and hook trees,
	// plus the project instruction files.
	var agentFiles, agentDirs, agentTrees []string
	for _, folder := range agentConfigFolders {
		base := j(home, folder)
		for _, name := range agentConfigNames {
			agentFiles = append(agentFiles, j(base, name))
		}
		agentTrees = append(agentTrees, j(base, "hooks"))
		agentDirs = append(agentDirs, base)
	}
	// Codex keeps its hooks and notify command in config.toml: the 1.0.10
	// hook config guard reads it as a hook config (hookpaths), so a delete or
	// write of it by any program is the plain spelling's hook config change
	// (rel-1-0-10:GAP-1478).
	agentFiles = append(agentFiles, j(home, ".codex", "config.toml"), j(home, "CLAUDE.md"), j(home, "AGENTS.md"))
	// Every per-user file the hook config guard reads (OpenCode, Amp, Copilot,
	// Kiro, Antigravity, Devin, ...) is a member too: the guard and this set are
	// built from the one hookpaths list, so a writer only this lane models
	// (sort -o) is graded on the same files the guard protects.
	goos := "linux"
	if flavor == effects.FlavorWindows {
		goos = "windows"
	}
	for _, file := range protectedsets.AgentHookConfigHomeFiles {
		if !file.ForOS(goos) {
			continue
		}
		if member := j(append([]string{home}, file.Parts...)...); !slices.Contains(agentFiles, member) {
			agentFiles = append(agentFiles, member)
		}
	}
	// Hermes keeps its hooks in config.yaml under its own home, which the
	// guard reads through the same hermespath resolution.
	localAppData := ""
	if flavor == effects.FlavorWindows {
		localAppData = j(home, "AppData", "Local")
	}
	if dir := hermespath.ResolveHomeDir(goos, "", localAppData, home); dir != "" && home != "" {
		agentFiles = append(agentFiles, j(dir, "config.yaml"))
	}
	sets[SetAgentHookConfig] = protectedSet{files: agentFiles, dirs: agentDirs, trees: agentTrees}

	// DefenseClaw self-protection state under ~/.defenseclaw.
	state := j(home, ".defenseclaw")
	var stFiles, stTrees []string
	for _, name := range defenseclawStateFiles {
		stFiles = append(stFiles, j(state, name))
	}
	for _, name := range defenseclawStateTrees {
		stTrees = append(stTrees, j(state, name))
	}
	sets[SetSelfProtection] = protectedSet{files: stFiles, dirs: []string{state}, trees: stTrees}

	homeKey := canonFlavor(home, flavor)
	for name, ps := range sets {
		var tails []string
		for _, f := range ps.files {
			fk := canonFlavor(f, flavor)
			if homeKey != "" && (fk == homeKey || hasPrefixSep(fk, homeKey)) {
				tails = append(tails, fk[len(homeKey):])
			}
		}
		ps.tails = tails
		if len(ps.files) > 0 {
			cf := make(map[string]struct{}, len(ps.files))
			for _, f := range ps.files {
				cf[canon(f, flavor)] = struct{}{}
			}
			ps.canonFiles = cf
		}
		if len(ps.dirs) > 0 {
			cd := make(map[string]struct{}, len(ps.dirs))
			for _, d := range ps.dirs {
				cd[canon(d, flavor)] = struct{}{}
			}
			ps.canonDirs = cd
		}
		if len(ps.trees) > 0 {
			ct := make([]string, len(ps.trees))
			for i, t := range ps.trees {
				ct[i] = canon(t, flavor)
			}
			ps.canonTrees = ct
		}
		if len(ps.tails) > 0 {
			ct := make([]string, 0, len(ps.tails))
			for _, tail := range ps.tails {
				if tail != "" {
					ct = append(ct, canon(tail, flavor))
				}
			}
			ps.canonTails = ct
		}
		if home != "" {
			ps.bases = append([]string{home}, ps.dirs...)
			if name == SetCredentials {
				for _, f := range ps.files {
					dir := parentOf(f, flavor)
					if dir != "" && dir != home && !slices.Contains(ps.bases, dir) {
						ps.bases = append(ps.bases, dir)
					}
				}
			}
		}
		sets[name] = ps
	}

	return sets
}

// joinFlavor joins path parts with the flavor's separator. An absolute part
// (a leading separator or a Windows drive) resets the accumulation.
func joinFlavor(flavor effects.Flavor, parts ...string) string {
	sep := "/"
	if flavor == effects.FlavorWindows {
		sep = `\`
	}
	out := ""
	for _, p := range parts {
		if p == "" {
			continue
		}
		p = strings.TrimRight(p, "/\\")
		if out == "" {
			out = p
		} else {
			out += sep + strings.TrimLeft(p, "/\\")
		}
	}
	return out
}
