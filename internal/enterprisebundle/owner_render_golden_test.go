// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisebundle_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisebundle"
)

// testdata/owner_render is the control plane renderer's current-mode
// golden (the AI Defense control plane's shared priority policy render),
// copied byte
// for byte: config.yaml and the eng-strict overlay. The device must sign and
// load it for every platform, and config.yaml with the overlay is the
// golden effective config. Regenerate the golden with
// DEFENSECLAW_UPDATE_GOLDEN=1 for this test only and review the diff.
func TestControlPlaneOwnerRenderLoadsAndMergesAsGolden(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("testdata", "owner_render"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := enterprisebundle.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.ValidateV8SchemaBytes("config.yaml", b.Files["config.yaml"]); err != nil {
		t.Fatalf("the device schema refuses the rendered config.yaml: %v", err)
	}
	keys, err := enterprisebundle.OwnerOverlayKeys(b)
	if err != nil || !slices.Equal(keys, []string{"eng-strict"}) {
		t.Fatalf("overlays %v %v", keys, err)
	}
	eff, err := enterprisebundle.WithOwnerOverlay(b, "eng-strict")
	if err != nil {
		t.Fatalf("the rendered overlay is refused: %v", err)
	}
	if err := config.ValidateV8SchemaBytes("config.yaml", eff.Files["config.yaml"]); err != nil {
		t.Fatalf("the device schema refuses config.yaml with the overlay: %v", err)
	}
	golden := filepath.Join("testdata", "owner_render.effective-eng-strict.golden.yaml")
	if os.Getenv("DEFENSECLAW_UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(golden, eff.Files["config.yaml"], 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	// The native Windows harness checks out fixture files with CRLF; the
	// YAML encoder emits LF on every platform.
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(eff.Files["config.yaml"], want) {
		t.Fatalf("effective config differs from %s:\n%s", golden, eff.Files["config.yaml"])
	}
	// A Windows checkout may supply CRLF in both signed YAML files. The
	// effective config must still have the same bytes on every platform.
	crlf := &enterprisebundle.Bundle{Files: make(map[string][]byte, len(b.Files))}
	for name, data := range b.Files {
		crlf.Files[name] = data
		if filepath.Ext(name) == ".yaml" {
			lf := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
			crlf.Files[name] = bytes.ReplaceAll(lf, []byte("\n"), []byte("\r\n"))
		}
	}
	crlfEff, err := enterprisebundle.WithOwnerOverlay(crlf, "eng-strict")
	if err != nil || !bytes.Equal(crlfEff.Files["config.yaml"], want) {
		t.Fatalf("CRLF render differs from the control plane golden: %v", err)
	}
	// Sign it as the control plane does, for every platform: config.yaml
	// and config.yaml with the overlay load and pass the managed checks.
	_, _, err = enterprisebundle.Compose(context.Background(), enterprisebundle.ComposeInput{
		Bundle: b, Root: root, BundleID: tamperBundleID, TenantID: "acme", DeviceGroup: "eng", Version: 5,
		Platforms: enterprisebundle.Platforms, CreatedAt: signedAt, CreatedBy: "operator:alice",
		MinProductVersion: config.ProfileSelectionMinProductVersion, ProductVersion: config.ProfileSelectionMinProductVersion,
		HostPlatform: enterprisebundle.PlatformLinux, Digester: digester,
	})
	if err != nil {
		t.Fatalf("the device signer refuses the control plane render: %v", err)
	}
}
