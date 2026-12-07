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
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/image"
)

type stageInput struct {
	name, ref, path string
	info            os.FileInfo
}

func localImageID(ref string) bool {
	if len(ref) != len("sha256:")+64 || !strings.HasPrefix(ref, "sha256:") || ref != strings.ToLower(ref) {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(ref, "sha256:"))
	return err == nil
}

func configuredImageRefsForRelease(cfg *config.Config, runningRelease string) (base, supervisor, sandbox string) {
	var i config.OpenShellImageConfig
	if cfg != nil {
		i = cfg.Sandbox.OpenShell.Image
	}
	if runningRelease == "" {
		runningRelease = openshell.InstallerVersion
	}
	// Stage and doctor must select the same per-user release as setup.
	resolved := openshell.ResolveEffectiveRuntimeImages(i, openshell.DockerImageSettings{}, openshell.DockerImageSettings{}, runningRelease, runningRelease)
	return resolved.Effective.DefaultImage, resolved.Effective.SupervisorImage, resolved.Effective.SandboxRuntimeImage
}

// managedDockerImageGateway reads the administrator's Docker configuration.
// On a VM-first Linux host the account may run the rendered Docker fallback,
// whose image refs are in gateway-docker.toml rather than gateway.toml.
func managedDockerImageGateway() (openshell.RenderedGateway, error) {
	return managedDockerImageGatewayFrom(managedRenderedGateway(), openshell.ReadRenderedGateway)
}

func managedDockerImageGatewayFrom(paths *openshell.RenderedPaths, read func(string, string) (openshell.RenderedGateway, string, error)) (openshell.RenderedGateway, error) {
	if paths == nil {
		return openshell.RenderedGateway{}, errors.New("the administrator's rendered gateway configuration is unavailable")
	}
	r, _, err := read(paths.TOML, paths.Env)
	if err != nil {
		return openshell.RenderedGateway{}, err
	}
	if r.ComputeDriver != openshell.DriverDocker {
		fallback := filepath.Join(filepath.Dir(paths.TOML), openshell.GatewayFallbackTOMLFile)
		r, _, err = read(fallback, paths.Env)
		if err != nil {
			return openshell.RenderedGateway{}, fmt.Errorf("no managed Docker gateway configuration: %w", err)
		}
	}
	if r.ComputeDriver != openshell.DriverDocker {
		return openshell.RenderedGateway{}, errors.New("the managed gateway has no Docker driver")
	}
	return r, nil
}

// StageImages imports administrator-provided docker save archives. It never
// fetches an image or binary. After import, each configured ref must exist;
// a local sha256: ID checks content, while a tag checks only the tag name.
// The CLI may run before any sandbox exists.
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
	version := ""
	if api, err := a.api(); err == nil {
		if st, err := api.Status(ctx); err == nil && st.Gateway != nil {
			version = st.Gateway.Version
		}
	}
	base, supervisor, sandbox := configuredImageRefsForRelease(cfg, version)
	runtimeImage := true
	policy := ""
	if cfg != nil {
		policy = cfg.Sandbox.OpenShell.Image.PullPolicy
	}
	if managed {
		r, err := managedDockerImageGateway()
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
		policy = r.ImagePullPolicy
	} else if a.Gateway != nil {
		if st, err := a.Gateway.State(); err == nil {
			im := st.DockerImageSettings()
			if im.ImagePullPolicy != "" && (cfg == nil || cfg.Sandbox.OpenShell.Image.PullPolicy == "") {
				policy = im.ImagePullPolicy
			}
			// Configuration can name the next release before the running gateway
			// changes. Use current gateway refs only where no target ref or
			// registry prefix has been configured.
			preferConfigured := cfg != nil && cfg.Sandbox.OpenShell.Image.RegistryPrefix != ""
			if im.DefaultImage != "" && !preferConfigured && (cfg == nil || cfg.Sandbox.OpenShell.Image.Base == "") {
				base = im.DefaultImage
			}
			if im.SupervisorImage != "" && !preferConfigured && (cfg == nil || cfg.Sandbox.OpenShell.Image.Supervisor == "") {
				supervisor = im.SupervisorImage
			}
			if im.SandboxRuntimeImage != "" && !preferConfigured && (cfg == nil || cfg.Sandbox.OpenShell.Image.SandboxRuntime == "") {
				sandbox = im.SandboxRuntimeImage
			}
			runtimeImage = im.SupervisorBin == ""
		}
	}
	if !managed && policy == "always" {
		return errors.New("stage-images: image_pull_policy always would fetch locally built sandbox overlays; use if_not_present or never")
	}
	if policy == "never" {
		refs := []string{base, supervisor}
		if runtimeImage {
			refs = append(refs, sandbox)
		}
		for _, ref := range refs {
			if !localImageID(ref) {
				return fmt.Errorf("stage-images: offline image %s needs an immutable local sha256 image ID in sandbox.openshell.image", ref)
			}
		}
	}
	return stageImagesWithRefs(ctx, a.imageDataDir(), docker, dir, base, supervisor, sandbox, runtimeImage)
}

func stageImagesWithRefs(ctx context.Context, dataDir string, docker image.Docker, dir, base, supervisor, sandbox string, runtimeNeeded bool) error {
	inputs := []stageInput{{name: "base", ref: base, path: filepath.Join(dir, "base.tar")},
		{name: "supervisor", ref: supervisor, path: filepath.Join(dir, "supervisor.tar")},
		{name: "sandbox runtime", ref: sandbox, path: filepath.Join(dir, "sandbox.tar")}}
	if !runtimeNeeded {
		inputs = inputs[:2]
	}
	if !filepath.IsAbs(dir) {
		return errors.New("stage-images --from needs an absolute directory")
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return errors.New("stage-images --from is not a directory")
	}
	for n := range inputs {
		in := &inputs[n]
		info, err := os.Lstat(in.path)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 20<<30 {
			return fmt.Errorf("stage-images: %s must be a regular docker save archive under 20 GiB in %s", filepath.Base(in.path), dir)
		}
		in.info = info
	}
	for _, in := range inputs {
		f, err := os.Open(in.path)
		if err != nil {
			return fmt.Errorf("stage-images: open %s archive: %w", in.name, err)
		}
		info, err := f.Stat()
		if err != nil || !os.SameFile(info, in.info) {
			f.Close()
			return fmt.Errorf("stage-images: %s archive changed before import", in.name)
		}
		err = docker.Run(ctx, f, io.Discard, io.Discard, "load")
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			return fmt.Errorf("stage-images: cannot import %s archive: %w", in.name, err)
		}
	}
	// A later archive may replace a tag loaded by an earlier one. Check the
	// entire set only after every import has completed.
	for _, in := range inputs {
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
	return errors.New("image reference is absent after docker load")
}
