// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/openshell"
	"github.com/defenseclaw/defenseclaw/internal/openshell/harness"
	"github.com/defenseclaw/defenseclaw/internal/openshell/image"
)

type stageInput struct{ name, ref, path string }

func configuredImageRefs(cfg *config.Config) (base, supervisor, sandbox string) {
	var i config.OpenShellImageConfig
	release := openshell.InstallerVersion
	if cfg != nil {
		i = cfg.OpenShell.Image
		if v, err := openshell.ParseVersion(cfg.Enterprise.OpenShell.Version); err == nil {
			release = v.Release().String()
		}
	}
	return i.ResolveRef(i.Base, openshell.DefaultBaseImage),
		i.ResolveRef(i.Supervisor, "ghcr.io/nvidia/openshell/supervisor:"+release),
		i.ResolveRef(i.SandboxRuntime, "ghcr.io/nvidia/openshell/sandbox:"+release)
}

// StageImages imports administrator-provided docker save archives. It never
// fetches an image or binary. Each archive must have the configured image
// identity after import. The CLI may run before any sandbox exists.
func (a *App) StageImages(ctx context.Context, dir string) error {
	a.defaults()
	goos := a.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	docker := image.ManagedCLI(a.ManagedHost() || onManagedHost(), goos)
	managed := a.ManagedHost() || onManagedHost()
	var cfg *config.Config
	if !managed {
		cfg = a.Cfg
	}
	base, supervisor, sandbox := configuredImageRefs(cfg)
	if managed {
		paths := managedRenderedGateway()
		if paths == nil {
			return errors.New("stage-images: the administrator's rendered gateway configuration is unavailable")
		}
		r, _, err := openshell.ReadRenderedGateway(paths.TOML, paths.Env)
		if err != nil {
			return fmt.Errorf("stage-images: read administrator image refs: %w", err)
		}
		if r.SupervisorImage != "" {
			supervisor = r.SupervisorImage
		}
		if r.DefaultImage != "" {
			base = r.DefaultImage
		}
		if r.SandboxRuntimeImage != "" {
			sandbox = r.SandboxRuntimeImage
		}
	}
	return stageImagesWithRefs(ctx, a.imageDataDir(), docker, dir, base, supervisor, sandbox)
}

func stageImages(ctx context.Context, cfg *config.Config, dataDir string, docker image.Docker, dir string) error {
	base, supervisor, sandbox := configuredImageRefs(cfg)
	return stageImagesWithRefs(ctx, dataDir, docker, dir, base, supervisor, sandbox)
}

func stageImagesWithRefs(ctx context.Context, dataDir string, docker image.Docker, dir, base, supervisor, sandbox string) error {
	inputs := []stageInput{{"base", base, filepath.Join(dir, "base.tar")}, {"supervisor", supervisor, filepath.Join(dir, "supervisor.tar")}, {"sandbox runtime", sandbox, filepath.Join(dir, "sandbox.tar")}}
	if !filepath.IsAbs(dir) {
		return errors.New("stage-images --from needs an absolute directory")
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return errors.New("stage-images --from is not a directory")
	}
	for _, in := range inputs {
		info, err := os.Lstat(in.path)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 20<<30 {
			return fmt.Errorf("stage-images: %s must be a regular docker save archive under 20 GiB in %s", filepath.Base(in.path), dir)
		}
	}
	for _, in := range inputs {
		if err := docker.Run(ctx, nil, io.Discard, io.Discard, "load", "-i", in.path); err != nil {
			return fmt.Errorf("stage-images: cannot import %s archive: %w", in.name, err)
		}
		if err := inspectStagedImage(ctx, docker, in.ref); err != nil {
			return fmt.Errorf("stage-images: %s archive did not provide %s: %w", in.name, in.ref, err)
		}
	}
	arch := "x86_64"
	if runtime.GOARCH == "arm64" {
		arch = "aarch64"
	}
	vendor := filepath.Join(dir, "claude-"+arch)
	if info, err := os.Lstat(vendor); err == nil {
		if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 500<<20 {
			return errors.New("stage-images: Claude Code binary must be a regular file under 500 MiB")
		}
		_, want, ok := harness.ClaudeCodeStagedBinary(arch)
		if !ok {
			return errors.New("stage-images: no pinned Claude Code binary for this architecture")
		}
		f, err := os.Open(vendor)
		if err != nil {
			return err
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return err
		}
		if hex.EncodeToString(h.Sum(nil)) != want {
			return errors.New("stage-images: Claude Code binary differs from the pinned release")
		}
		if err := os.MkdirAll(filepath.Dir(image.StagedClaudePath(dataDir)), 0o700); err != nil {
			return err
		}
		out, err := os.CreateTemp(filepath.Dir(image.StagedClaudePath(dataDir)), ".claude-stage-*")
		if err != nil {
			return err
		}
		tmp := out.Name()
		defer os.Remove(tmp)
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			out.Close()
			return err
		}
		if _, err := io.Copy(out, f); err != nil {
			out.Close()
			return err
		}
		if err := out.Chmod(0o600); err != nil {
			out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
		if err := os.Rename(tmp, image.StagedClaudePath(dataDir)); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func inspectStagedImage(ctx context.Context, docker image.Docker, ref string) error {
	if err := docker.Run(ctx, nil, io.Discard, io.Discard, "image", "inspect", ref); err == nil {
		return nil
	}
	if _, digest, ok := strings.Cut(ref, "@"); ok {
		if err := docker.Run(ctx, nil, io.Discard, io.Discard, "image", "inspect", digest); err == nil {
			return nil
		}
	}
	return errors.New("image reference is absent after docker load")
}
