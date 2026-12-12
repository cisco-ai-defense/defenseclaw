// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// TestNormalizePatchEnvelopeFields: a patch tool's envelope is read from
// OpenCode's patchText / patch_text too, and every field holding an envelope
// is read (S3-PRE security review relayed 2026-11-22, DET111 R1).
func TestNormalizePatchEnvelopeFields(t *testing.T) {
	env := func(path string) string {
		return "*** Begin Patch\n*** Add File: " + path + "\n+x\n*** End Patch\n"
	}
	for _, k := range []string{"patchText", "patch_text"} {
		args, _ := json.Marshal(map[string]string{k: env("/home/u/proj/a.txt")})
		c := effects.Normalize("opencode", "apply_patch", args)
		if c.Surface != effects.SurfacePatch || !strings.Contains(c.Command, "/home/u/proj/a.txt") {
			t.Errorf("%s: surface %q command %q", k, c.Surface, c.Command)
		}
	}
	args, _ := json.Marshal(map[string]string{"patch": env("/home/u/proj/a.txt"), "input": env("/home/u/proj/b.txt")})
	c := effects.Normalize("codex", "apply_patch", args)
	if !strings.Contains(c.Command, "/home/u/proj/a.txt") || !strings.Contains(c.Command, "/home/u/proj/b.txt") {
		t.Errorf("two envelopes: only one read: %q", c.Command)
	}
	r := effects.Extract(c, effects.Options{Flavor: effects.FlavorPOSIX, CWD: "/home/u/proj", Home: "/home/u"})
	got := map[string]bool{}
	for _, e := range r.Effects {
		got[e.Target.Path] = true
	}
	if !got["/home/u/proj/a.txt"] || !got["/home/u/proj/b.txt"] {
		t.Errorf("two envelopes: effects do not name both files: %+v", r.Effects)
	}
}

// TestGAP2390NormalizeDevinTopLevelStringPatch pins #1511 / rel-1-0-10:GAP-2390:
// Devin CLI sends apply_patch with its V4A patch envelope as a raw top-level
// JSON string argument rather than wrapped in an object field. Normalize must
// extract the envelope into Call.Command on effects.SurfacePatch so downstream
// extraction sees only the Add/Update/Delete File targets and never treats the
// "***" marker lines as command globs.
func TestGAP2390NormalizeDevinTopLevelStringPatch(t *testing.T) {
	envelope := "*** Begin Patch\n*** Add File: C:\\Users\\alice\\proj\\README.md\n+hello\n*** End Patch\n"
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	c := effects.Normalize("devin", "apply_patch", raw)
	if c.Surface != effects.SurfacePatch {
		t.Fatalf("Surface = %q, want %q", c.Surface, effects.SurfacePatch)
	}
	if !strings.Contains(c.Command, "*** Add File: C:\\Users\\alice\\proj\\README.md") {
		t.Fatalf("Command = %q, want full V4A patch envelope", c.Command)
	}
	opts := effects.Options{
		Flavor:          effects.FlavorWindows,
		Home:            `C:\Users\alice`,
		CWD:             `C:\Users\alice`,
		Drive:           "C",
		CaseInsensitive: true,
	}
	res := effects.Extract(c, opts)
	if len(res.Effects) != 1 || res.Effects[0].Kind != effects.KindWrite || res.Effects[0].TargetState != effects.TargetStateKnown {
		t.Fatalf("unexpected effects for Devin top-level string patch: effects=%+v unknowns=%+v", res.Effects, res.Unknowns)
	}
	if !strings.EqualFold(res.Effects[0].Target.Path, `C:\Users\alice\proj\README.md`) {
		t.Fatalf("target path = %q, want C:\\Users\\alice\\proj\\README.md", res.Effects[0].Target.Path)
	}
	if len(res.Unknowns) != 0 {
		t.Fatalf("unexpected unknowns: %+v", res.Unknowns)
	}
}
