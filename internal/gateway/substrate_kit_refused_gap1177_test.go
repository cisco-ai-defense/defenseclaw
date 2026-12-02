// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/substrate/ateapi"
	"github.com/defenseclaw/defenseclaw/internal/substrate/ateapi/ateapifake"
	"github.com/defenseclaw/defenseclaw/internal/substrate/registry"
)

// TestGAP1177ListShowsKitRefusedActor: substrate-1 GAP-1177. After a
// cluster upgrade the controller refuses an actor whose kit is older than
// N-1 (or not a release version, such as a template built with the default
// --kit-version dev) and removes its policy, but list, status and policy explain said
// running with no hint. The actor row now carries kit_refused with the fix,
// and policy explain says why the actor has no network.
func TestGAP1177ListShowsKitRefusedActor(t *testing.T) {
	prev := substrateKitVersion
	substrateKitVersion = func() string { return "1.0.11" }
	t.Cleanup(func() { substrateKitVersion = prev })
	fake := ateapifake.New()
	fake.PutActor(&ateapi.Actor{Metadata: &ateapi.ResourceMetadata{Atespace: "eng-web", Name: "alice-1"}})
	f := newSubstrateFixture(t, func(c *SubstrateConfig) { c.Policies = fake })
	ctx := context.Background()
	for _, r := range []registry.Registration{
		{Atespace: "eng-web", Name: "alice-1", UID: subUID1, Connector: "claudecode", Profile: "eng", Person: ownerOf(alice), KitVersion: "dev"},
		{Atespace: "eng-web", Name: "alice-2", UID: subUIDOther, Connector: "claudecode", Profile: "eng", Person: ownerOf(alice), KitVersion: "1.0.10"},
	} {
		if err := f.regs.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	rec := f.do(t, f.admin, http.MethodGet, "/api/v1/substrate/actors", "p-alice", "")
	var list struct {
		Actors []map[string]any `json:"actors"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil {
		t.Fatalf("list %d %s", rec.Code, rec.Body)
	}
	seen := map[string]bool{}
	for _, a := range list.Actors {
		kr, _ := a["kit_refused"].(map[string]any)
		switch a["name"] {
		case "alice-1":
			seen["alice-1"] = true
			if kr == nil || kr["kit"] != "dev" || kr["cluster"] != "1.0.11" || !strings.Contains(kr["fix"].(string), "template build") {
				t.Errorf("alice-1 (kit dev on 1.0.11) kit_refused = %v", a["kit_refused"])
			}
		case "alice-2":
			seen["alice-2"] = true
			if kr != nil {
				t.Errorf("alice-2 (kit 1.0.10, N-1) must not be refused: %v", kr)
			}
		}
	}
	if !seen["alice-1"] || !seen["alice-2"] {
		t.Fatalf("list = %s", rec.Body)
	}
	rec = f.do(t, f.admin, http.MethodGet, "/api/v1/substrate/policy/explain?actor=eng-web/alice-1", "p-alice", "")
	if !strings.Contains(rec.Body.String(), "does not accept its DefenseClaw kit dev") {
		t.Errorf("policy explain of a kit-refused actor without a policy: %s", rec.Body)
	}
}
