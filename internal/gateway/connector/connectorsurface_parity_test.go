// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/connectorsurface"
)

func TestBuiltinConnectorNameSetMatchesNewBuiltinConnectors(t *testing.T) {
	want := make(map[string]struct{})
	for _, conn := range newBuiltinConnectors() {
		want[conn.Name()] = struct{}{}
	}
	if !reflect.DeepEqual(builtinConnectorNameSet, want) {
		t.Fatalf("builtinConnectorNameSet = %v, want %v", builtinConnectorNameSet, want)
	}
}

func TestPerUserOwnedHookCommandsMatchesRegistry(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".defenseclaw")
	opts := SetupOpts{DataDir: dataDir}
	for _, conn := range newBuiltinConnectors() {
		name := conn.Name()
		t.Run(name, func(t *testing.T) {
			var wantScripts []string
			var wantHas bool
			if owner, ok := conn.(HookScriptOwner); ok {
				wantScripts = owner.HookScriptNames(opts)
				wantHas = true
			}
			gotScripts, gotHas := builtinHookScriptNamesFor(runtime.GOOS, name)
			if gotHas != wantHas || !reflect.DeepEqual(gotScripts, wantScripts) {
				t.Fatalf("builtinHookScriptNamesFor(%s, %s) = (%v, %v), want (%v, %v)",
					runtime.GOOS, name, gotScripts, gotHas, wantScripts, wantHas)
			}
			wantNeedles := ownedHookCommandNeedlesFor(runtime.GOOS, opts, conn)
			var gotNeedles []string
			if gotHas {
				gotNeedles = ownedHookCommandNeedlesForBuiltin(runtime.GOOS, opts, name, gotScripts)
			}
			if !reflect.DeepEqual(gotNeedles, wantNeedles) {
				t.Fatalf("ownedHookCommandNeedlesForBuiltin(%s, %s) = %v, want %v",
					runtime.GOOS, name, gotNeedles, wantNeedles)
			}
		})
	}
}

func TestConnectorReExportsMatchConnectorSurface(t *testing.T) {
	if HookSidecarMaxBytes != connectorsurface.HookSidecarMaxBytes {
		t.Fatalf("HookSidecarMaxBytes mismatch")
	}
	if CopilotHookSurfaceVSCodeLocal != connectorsurface.CopilotHookSurfaceVSCodeLocal {
		t.Fatalf("CopilotHookSurfaceVSCodeLocal mismatch")
	}
	if ClaudeCodeLauncherGuardSubcommand != connectorsurface.ClaudeCodeLauncherGuardSubcommand {
		t.Fatalf("ClaudeCodeLauncherGuardSubcommand mismatch")
	}
	if HostSurfaceCLI != connectorsurface.HostSurfaceCLI ||
		HostSurfaceDesktop != connectorsurface.HostSurfaceDesktop ||
		HostSurfaceExtension != connectorsurface.HostSurfaceExtension {
		t.Fatalf("HostSurface constants mismatch")
	}
	prev := connectorsurface.SecureClientDeploymentVerified
	t.Cleanup(func() { connectorsurface.SecureClientDeploymentVerified = prev })
	connectorsurface.SecureClientDeploymentVerified = func() bool { return true }
	if !SecureClientDeploymentVerified() {
		t.Fatal("SecureClientDeploymentVerified did not delegate to connectorsurface")
	}
	connectorsurface.SecureClientDeploymentVerified = func() bool { return false }
	if SecureClientDeploymentVerified() {
		t.Fatal("SecureClientDeploymentVerified did not reflect connectorsurface false")
	}
}

func TestNormalizeConnectorNameMatchesConnectorSurface(t *testing.T) {
	for _, sample := range []string{"claudecode", "claude-code", "CLAUDE_CODE", "claude", "codex", "openclaw", "kiro", " copilot "} {
		if got, want := connectorsurface.NormalizeConnectorName(sample), normalizeConnectorName(sample); got != want {
			t.Errorf("NormalizeConnectorName(%q) = %q, want %q", sample, got, want)
		}
	}
}
