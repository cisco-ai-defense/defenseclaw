// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
)

type renderedDigest struct {
	TOML       [sha256.Size]byte
	Policy     [sha256.Size]byte
	Managed    [sha256.Size]byte
	ManagedSet bool
	User       [sha256.Size]byte
	UserSet    bool
}

type boxLayout struct {
	Root         string
	View         string
	AgentHome    string
	AgentBin     string
	HookFailures string
	Private      string
	Telemetry    string
	ManagedUpper string
	ManagedWork  string
}

// prepareLayout creates only the generated id's tree beneath an existing
// private parent. Create calls it after saving a name hold. On any failure,
// the partial tree and hold remain for explicit recovery rather than making
// an uncertain name available to another backend.
func (r *Runtime) prepareLayout(id string) (boxLayout, error) {
	// Shutdown and record reconciliation wait for this complete operation.
	// A close that has already begun is refused by hasCreatingID.
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	if !validBoxID(id) || !r.hasCreatingID(id) || !noLinkedComponents(r.boxRoot) ||
		safefile.ValidatePrivateDirectory(filepath.Dir(r.boxRoot)) != nil {
		return boxLayout{}, errors.New("box layout: root parent is not private")
	}
	if err := os.Mkdir(r.boxRoot, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return boxLayout{}, err
	}
	if err := safefile.ValidatePrivateDirectory(r.boxRoot); err != nil {
		return boxLayout{}, errors.New("box layout: root is not private")
	}
	base := filepath.Join(r.boxRoot, id)
	if err := os.Mkdir(base, 0o700); err != nil {
		return boxLayout{}, err
	}
	layout := boxLayout{
		Root: base, View: filepath.Join(base, "view"),
		AgentHome:    filepath.Join(base, "agent", "home"),
		AgentBin:     filepath.Join(base, "agent", "bin"),
		HookFailures: filepath.Join(base, "agent", "hook-failures"),
		Private:      filepath.Join(base, "private"),
		Telemetry:    filepath.Join(base, "private", "telemetry"),
		ManagedUpper: filepath.Join(base, "private", "managed-etc", "upper"),
		ManagedWork:  filepath.Join(base, "private", "managed-etc", "work"),
	}
	for _, path := range []string{layout.View, filepath.Join(base, "agent"), layout.AgentHome,
		layout.AgentBin, layout.HookFailures, layout.Private, layout.Telemetry,
		filepath.Join(layout.Private, "managed-etc"), layout.ManagedUpper, layout.ManagedWork,
		filepath.Join(layout.ManagedUpper, "claude-code"), filepath.Join(layout.ManagedUpper, "claude-code", "managed-settings.d"),
		filepath.Join(layout.ManagedUpper, "codex")} {
		if err := os.Mkdir(path, 0o700); err != nil {
			return boxLayout{}, err
		}
		if err := safefile.ValidatePrivateDirectory(path); err != nil {
			return boxLayout{}, errors.New("box layout: a created directory is not private")
		}
	}
	return layout, nil
}

// writeRendered publishes the compiler's two bounded inputs only inside a
// previously prepared private tree. Existing links and unsafe files refuse
// before either output changes. The durable creating record remains held if
// a later write fails, so no partial pair can start another sandbox.
func (r *Runtime) writeRendered(id string, rendered compile.Rendered) error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	if !validBoxID(id) || !r.hasCreatingID(id) || len(rendered.TOML) == 0 || len(rendered.Policy) == 0 ||
		len(rendered.TOML) > 16<<20 || len(rendered.Policy) > 16<<20 {
		return errors.New("box layout: rendered policy is unavailable or too large")
	}
	base := filepath.Join(r.boxRoot, id)
	privateDir := filepath.Join(base, "private")
	managedUpper := filepath.Join(privateDir, "managed-etc", "upper")
	managed := slices.Clone(rendered.ManagedFiles)
	seenManaged := make(map[string]bool, len(managed))
	for _, file := range managed {
		if !boxManagedPolicyFile(file.Path) || seenManaged[file.Path] || len(file.Data) == 0 || len(file.Data) > 1<<20 {
			return errors.New("box layout: managed policy file is invalid")
		}
		seenManaged[file.Path] = true
	}
	harness, err := managedPolicyHarness(seenManaged)
	if err != nil {
		return err
	}
	var userSum [sha256.Size]byte
	if harness != "" {
		baseline, ok := boxUserSettingsBaseline(harness)
		if !ok {
			return errors.New("box layout: user settings baseline is unavailable")
		}
		userSum = sha256.Sum256(baseline)
	}
	for _, dir := range []string{r.boxRoot, base, privateDir} {
		if !noLinkedComponents(dir) || safefile.ValidatePrivateDirectory(dir) != nil {
			return errors.New("box layout: rendered policy directory is not private")
		}
	}
	policy := filepath.Join(privateDir, "policy.dw")
	config := filepath.Join(privateDir, "box.toml")
	for _, path := range []string{policy, config} {
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil || safefile.ValidatePrivateFile(path) != nil {
			return errors.New("box layout: existing rendered policy is not private")
		}
	}
	if err := safefile.WritePrivate(policy, []byte(rendered.Policy)); err != nil {
		return err
	}
	if err := safefile.WritePrivate(config, []byte(rendered.TOML)); err != nil {
		return err
	}
	managedHash := sha256.New()
	slices.SortFunc(managed, func(a, b compile.ManagedFile) int { return strings.Compare(a.Path, b.Path) })
	for _, file := range managed {
		path := filepath.Join(managedUpper, file.Path[5:])
		if !noLinkedComponents(path) {
			return errors.New("box layout: managed policy path contains a link")
		}
		if err := safefile.WritePrivate(path, file.Data); err != nil {
			return err
		}
		addManagedDigest(managedHash, file.Path, file.Data)
	}
	var managedSum [sha256.Size]byte
	copy(managedSum[:], managedHash.Sum(nil))
	r.mu.Lock()
	if r.renderedHashes == nil {
		r.renderedHashes = map[string]renderedDigest{}
	}
	r.renderedHashes[id] = renderedDigest{TOML: sha256.Sum256([]byte(rendered.TOML)),
		Policy: sha256.Sum256([]byte(rendered.Policy)), Managed: managedSum, ManagedSet: len(managed) != 0,
		User: userSum, UserSet: harness != ""}
	r.mu.Unlock()
	return nil
}

func managedPolicyHarness(seen map[string]bool) (string, error) {
	switch {
	case len(seen) == 0:
		return "", nil
	case len(seen) == 2 && seen["/etc/claude-code/managed-settings.d/50-defenseclaw.json"] && seen["/etc/claude-code/managed-mcp.json"]:
		return "claudecode", nil
	case len(seen) == 2 && seen["/etc/codex/managed_config.toml"] && seen["/etc/codex/requirements.toml"]:
		return "codex", nil
	default:
		return "", errors.New("box layout: managed policy set is incomplete")
	}
}

func boxUserSettingsPath(base, harness string) string {
	switch harness {
	case "claudecode":
		return filepath.Join(base, "agent", "home", ".claude", "settings.json")
	case "codex":
		return filepath.Join(base, "agent", "home", ".codex", "config.toml")
	default:
		return ""
	}
}

// The baseline is the renderer's immutable initial document, not whatever
// writable user file happens to be present when a session is restarted.
func boxUserSettingsBaseline(harness string) ([]byte, bool) {
	switch harness {
	case "claudecode":
		return []byte("{}\n"), true
	case "codex":
		return []byte("# Box user settings\n"), true
	default:
		return nil, false
	}
}

func trustedUserSettingsDigest(path string) ([sha256.Size]byte, error) {
	if path == "" || !noLinkedComponents(path) || safefile.ValidatePrivateFile(path) != nil {
		return [sha256.Size]byte{}, errors.New("box user settings: file is not private")
	}
	data, err := safefile.ReadRegularFileBounded(path, 1<<20)
	if err != nil || len(data) == 0 {
		return [sha256.Size]byte{}, errors.New("box user settings: file is unreadable")
	}
	return sha256.Sum256(data), nil
}

func addManagedDigest(h hash.Hash, path string, data []byte) {
	var length [8]byte
	binary.LittleEndian.PutUint64(length[:], uint64(len(path)))
	_, _ = h.Write(length[:])
	_, _ = h.Write([]byte(path))
	binary.LittleEndian.PutUint64(length[:], uint64(len(data)))
	_, _ = h.Write(length[:])
	_, _ = h.Write(data)
}

func boxManagedPolicyFile(path string) bool {
	switch path {
	case "/etc/claude-code/managed-settings.d/50-defenseclaw.json",
		"/etc/claude-code/managed-mcp.json",
		"/etc/codex/requirements.toml", "/etc/codex/managed_config.toml":
		return true
	default:
		return false
	}
}
