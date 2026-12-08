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

package openshell

// The runtime image selection lives here, not in internal/config, so that
// the config package does not link OpenShell into every binary that reads
// configuration (the slim hook binaries above all).

import "github.com/defenseclaw/defenseclaw/internal/config"

// ResolvedRuntimeImages keeps the gateway settings separate from the images
// OpenShell will use when a setting is empty. Release guards compare Effective;
// gateway writes use Gateway so OpenShell keeps its release defaults.
type ResolvedRuntimeImages struct {
	Gateway, Effective DockerImageSettings
	Configured         bool
}

// RuntimeImageRef names an image that the Docker gateway starts.
type RuntimeImageRef struct {
	Field, Label, Ref string
}

func imageRelease(version string) string {
	if parsed, err := ParseVersion(version); err == nil {
		return parsed.String()
	}
	return ""
}

// ResolveEffectiveRuntimeImages is the common image selection for the managed
// renderer, setup, pre-pull and upgrade staging. original is the saved
// pre-configuration state, current supplies supervisor_bin, runningRelease
// supplies OpenShell's defaults, and versionPin selects generated mirror refs.
func ResolveEffectiveRuntimeImages(i config.OpenShellImageConfig, original, current DockerImageSettings, runningRelease, versionPin string) ResolvedRuntimeImages {
	running := imageRelease(runningRelease)
	refRelease := running
	if refRelease == "" {
		refRelease = InstallerVersion
	}
	if _, err := ParseVersion(versionPin); err == nil {
		refRelease = imageRelease(versionPin)
	}
	gateway := original
	gateway.SupervisorBin = current.SupervisorBin
	if i.Base != "" || i.RegistryPrefix != "" {
		gateway.DefaultImage = i.ResolveRef(i.Base, DefaultBaseImage)
	}
	if i.Supervisor != "" || i.RegistryPrefix != "" {
		gateway.SupervisorImage = i.ResolveRef(i.Supervisor, "ghcr.io/nvidia/openshell/supervisor:"+refRelease)
	}
	if i.SandboxRuntime != "" || i.RegistryPrefix != "" {
		gateway.SandboxRuntimeImage = i.ResolveRef(i.SandboxRuntime, "ghcr.io/nvidia/openshell/sandbox:"+refRelease)
	}
	if i.PullPolicy != "" {
		gateway.ImagePullPolicy = i.PullPolicy
	}
	effective := gateway
	if effective.DefaultImage == "" {
		effective.DefaultImage = DefaultBaseImage
	}
	if effective.SupervisorImage == "" && running != "" {
		effective.SupervisorImage = "ghcr.io/nvidia/openshell/supervisor:" + running
	}
	if effective.SandboxRuntimeImage == "" && running != "" {
		effective.SandboxRuntimeImage = "ghcr.io/nvidia/openshell/sandbox:" + running
	}
	if effective.ImagePullPolicy == "" {
		effective.ImagePullPolicy = i.EffectivePullPolicy()
	}
	return ResolvedRuntimeImages{Gateway: gateway, Effective: effective,
		Configured: i.Base != "" || i.Supervisor != "" || i.SandboxRuntime != "" || i.RegistryPrefix != "" || i.PullPolicy != ""}
}

// RuntimeRefs returns only the images this Docker gateway starts. A custom
// supervisor binary replaces the sandbox runtime image.
func (r ResolvedRuntimeImages) RuntimeRefs() []RuntimeImageRef {
	refs := []RuntimeImageRef{{Field: "supervisor", Label: "supervisor", Ref: r.Effective.SupervisorImage}}
	if r.Gateway.SupervisorBin == "" {
		refs = append(refs, RuntimeImageRef{Field: "sandbox_runtime", Label: "sandbox runtime", Ref: r.Effective.SandboxRuntimeImage})
	}
	return refs
}

// ReusedRuntimeRef names the first image this target would reuse from before.
func (r ResolvedRuntimeImages) ReusedRuntimeRef(before ResolvedRuntimeImages) *RuntimeImageRef {
	old := before.RuntimeRefs()
	for _, next := range r.RuntimeRefs() {
		for _, previous := range old {
			if next.Field == previous.Field && next.Ref != "" && next.Ref == previous.Ref {
				return &next
			}
		}
	}
	return nil
}

// ChangesRuntimeRefs reports whether applying the target settings would
// change any image the running gateway uses.
func (r ResolvedRuntimeImages) ChangesRuntimeRefs(before ResolvedRuntimeImages) bool {
	next, old := r.RuntimeRefs(), before.RuntimeRefs()
	if len(next) != len(old) {
		return true
	}
	for n := range next {
		if next[n] != old[n] {
			return true
		}
	}
	return false
}
