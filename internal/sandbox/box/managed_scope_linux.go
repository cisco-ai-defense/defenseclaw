//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

const managedBoxLaunch = `set -euo pipefail
mount -t overlay overlay -o "lowerdir=/etc,upperdir=$1/upper,workdir=$1/work" /etc
test "$(findmnt -n -o FSTYPE /etc)" = overlay
mount --bind "$1/upper/$4" "/etc/$4"
mount -o remount,bind,ro "/etc/$4"
findmnt -n -o OPTIONS "/etc/$4" | tr ',' '\n' | grep -qx ro
# The namespace root needs capabilities only for the private mounts above.
# Drop all of them before Box or any workload process starts.
exec /usr/bin/setpriv --no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all "$2" run --config "$3"`

func managedBoxPolicyPaths(harness string) []string {
	switch harness {
	case "claudecode":
		return []string{"/etc/claude-code/managed-mcp.json", "/etc/claude-code/managed-settings.d/50-defenseclaw.json"}
	case "codex":
		return []string{"/etc/codex/managed_config.toml", "/etc/codex/requirements.toml"}
	default:
		return nil
	}
}

// managedOverlayReady proves that every system policy file staged for this
// harness is still private and byte-identical before entering the delegated
// scope. The overlay upper directory is never granted to the Box workload.
func (r *Runtime) managedOverlayReady(id, harness string) (string, error) {
	paths := managedBoxPolicyPaths(harness)
	if !validBoxID(id) || len(paths) == 0 {
		return "", errors.New("box managed policy: unsupported harness")
	}
	root := filepath.Join(r.boxRoot, id, "private", "managed-etc")
	upper := filepath.Join(root, "upper")
	for _, dir := range []string{root, upper, filepath.Join(root, "work")} {
		if !noLinkedComponents(dir) || safefile.ValidatePrivateDirectory(dir) != nil {
			return "", errors.New("box managed policy: private overlay is unavailable")
		}
	}
	if err := exactManagedOverlayEntries(upper, harness); err != nil {
		return "", err
	}
	hash := sha256.New()
	for _, name := range paths {
		file := filepath.Join(upper, name[5:])
		if err := privateBoxLaunchFile(file, false); err != nil {
			return "", errors.New("box managed policy: system settings are unavailable")
		}
		data, err := os.ReadFile(file)
		if err != nil || len(data) == 0 || len(data) > 1<<20 {
			return "", errors.New("box managed policy: system settings are unreadable")
		}
		addManagedDigest(hash, name, data)
	}
	var got [sha256.Size]byte
	copy(got[:], hash.Sum(nil))
	r.mu.Lock()
	want, recorded := r.renderedHashes[id]
	r.mu.Unlock()
	if !recorded || got != want.Managed {
		return "", errors.New("box managed policy: system settings changed")
	}
	return root, nil
}

// The user tier may change during a session. This is an alert source;
// the read-only managed tier remains the enforcing control.
func (r *Runtime) userSettingsTampered(id, harness string) bool {
	r.mu.Lock()
	want, ok := r.renderedHashes[id]
	r.mu.Unlock()
	if !ok || !want.UserSet {
		return false
	}
	got, err := trustedUserSettingsDigest(boxUserSettingsPath(filepath.Join(r.boxRoot, id), harness))
	return err != nil || got != want.User
}

func exactManagedOverlayEntries(upper, harness string) error {
	selected := "codex"
	want := []string{"managed_config.toml", "requirements.toml"}
	if harness == "claudecode" {
		selected = "claude-code"
		want = []string{"managed-mcp.json", "managed-settings.d"}
	}
	for _, check := range []struct {
		path string
		want []string
	}{
		{upper, []string{"claude-code", "codex"}},
		{filepath.Join(upper, selected), want},
	} {
		entries, err := os.ReadDir(check.path)
		if err != nil || len(entries) != len(check.want) {
			return errors.New("box managed policy: unexpected staged settings")
		}
		for i, entry := range entries {
			if entry.Name() != check.want[i] || entry.Type()&os.ModeSymlink != 0 {
				return errors.New("box managed policy: unexpected staged settings")
			}
		}
	}
	if harness == "claudecode" {
		entries, err := os.ReadDir(filepath.Join(upper, selected, "managed-settings.d"))
		if err != nil || len(entries) != 1 || entries[0].Name() != "50-defenseclaw.json" || entries[0].Type()&os.ModeSymlink != 0 {
			return errors.New("box managed policy: unexpected staged settings")
		}
	}
	return nil
}

// A per-session bind hides the host directory. Refuse that substitution if
// the host already has a managed policy whose semantics we cannot preserve.
func managedBoxHostPolicyClean(harness string) error {
	return hostManagedPolicyClean("/etc", harness)
}

func hostManagedPolicyClean(hostEtc, harness string) error {
	selected := "codex"
	if harness == "claudecode" {
		selected = "claude-code"
	}
	path := filepath.Join(hostEtc, selected)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("box managed policy: host system settings cannot be preserved")
	}
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) != 0 {
		return errors.New("box managed policy: host system settings cannot be preserved")
	}
	return nil
}

func managedBoxScopeCommand(root, binary, config, harness string) []string {
	managedDir := ""
	switch harness {
	case "claudecode":
		managedDir = "claude-code"
	case "codex":
		managedDir = "codex"
	}
	return []string{boxEnvPath, "-i", "PATH=/usr/bin:/bin", "LANG=C",
		"/usr/bin/unshare", "--user", "--map-root-user", "--mount", "--propagation", "private",
		"/usr/bin/bash", "-c", managedBoxLaunch, "--", root, binary, config, managedDir}
}

func managedBoxPolicyScopeReady() error {
	for _, path := range []string{"/usr/bin/unshare", "/usr/bin/bash", "/usr/bin/mount", "/usr/bin/findmnt", "/usr/bin/tr", "/usr/bin/grep", "/usr/bin/setpriv"} {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			return errors.New("box managed policy: namespace launcher is unavailable")
		}
	}
	return nil
}

// Probe the exact user/mount namespace and overlay combination before a
// scoped launch. A hardened host may have the binaries but refuse the
// namespace operation; that must be a named prerequisite refusal.
func probeManagedBoxNamespace(root string) error {
	target, err := os.MkdirTemp(root, "probe-")
	if err != nil {
		return errors.New("box managed policy: namespace probe directory is unavailable")
	}
	defer func() { _ = os.Remove(target) }()
	upper := filepath.Join(root, "upper")
	work := filepath.Join(root, "work")
	cmd := exec.Command("/usr/bin/unshare", "--user", "--map-root-user", "--mount", "--propagation", "private",
		"/usr/bin/mount", "-t", "overlay", "overlay", "-o",
		"lowerdir=/etc,upperdir="+upper+",workdir="+work, target)
	if err := cmd.Run(); err != nil {
		return errors.New("box managed policy: unprivileged user and mount namespaces with overlay support are required")
	}
	return nil
}
