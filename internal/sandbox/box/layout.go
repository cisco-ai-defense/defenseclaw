// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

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
	if !validBoxID(id) || !noLinkedComponents(r.boxRoot) ||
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
