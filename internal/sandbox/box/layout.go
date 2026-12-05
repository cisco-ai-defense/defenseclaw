// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
)

type renderedDigest struct {
	TOML   [sha256.Size]byte
	Policy [sha256.Size]byte
}

type boxLayout struct {
	Root         string
	View         string
	AgentHome    string
	AgentBin     string
	HookFailures string
	Private      string
	Telemetry    string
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
	}
	for _, path := range []string{layout.View, filepath.Join(base, "agent"), layout.AgentHome,
		layout.AgentBin, layout.HookFailures, layout.Private, layout.Telemetry} {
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
	r.mu.Lock()
	if r.renderedHashes == nil {
		r.renderedHashes = map[string]renderedDigest{}
	}
	r.renderedHashes[id] = renderedDigest{TOML: sha256.Sum256([]byte(rendered.TOML)),
		Policy: sha256.Sum256([]byte(rendered.Policy))}
	r.mu.Unlock()
	return nil
}
