// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"context"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/observability"
	"github.com/defenseclaw/defenseclaw/internal/sandboxreg"
	"github.com/defenseclaw/defenseclaw/internal/substrate/registry"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// rel-1-0-10:GAP-2337: a Substrate actor's model-call rows name the person
// (principal, assurance verified) and, like its hook rows, the actor UID
// (ate.actor.uid and defenseclaw.sandbox.substrate.*). The actor rides with
// the person's identity, so another account's record gets neither, and a
// field the emitter already set is kept.
func TestGAP2337ModelRowsNameTheActorUID(t *testing.T) {
	prevFacts, prevPrincipal := identityFactsEnabled.Load(), userPrincipalCollectionEnabled.Load()
	t.Cleanup(func() { setIdentityFactsEnabled(prevFacts); SetUserPrincipalCollectionEnabled(prevPrincipal) })
	setIdentityFactsEnabled(true)
	SetUserPrincipalCollectionEnabled(true)

	reg := registry.Registration{Atespace: "eng-web", Name: "alice-1", UID: subUID1, Connector: "claudecode", Profile: "eng",
		SandboxClass: "gvisor", Template: "eng-web/claude", Person: ownerOf(alice)}
	key, err := sandboxreg.SubstrateKey(reg.Atespace, reg.UID)
	if err != nil {
		t.Fatal(err)
	}
	reg.Key = key
	ctx := withSubstrateActor(context.Background(), verifiedSubstrateActor(reg.Atespace, reg.Name, reg.UID, "actor/eng-web/alice-1", key))
	ctx = context.WithValue(ctx, substrateRegistrationKey{}, reg)
	ctx = contextWithSubstratePerson(ctx, reg)
	person := AgentIdentityFromContext(ctx).UserID
	id := requestIdentityFor(ctx, person)
	if id == nil {
		t.Fatal("no identity group for the actor's person")
	}
	meta := llmEventMeta{Identity: id}

	want := func(t *testing.T, name string, got map[string]observability.Optional[string]) {
		t.Helper()
		for field, value := range map[string]string{
			"ate.actor.uid": reg.UID, "actor_uid": reg.UID, "atespace": reg.Atespace, "actor": reg.Name,
			"template": reg.Template, "runtime": "substrate", "driver": "gvisor", "assurance": string(useridentity.AssuranceVerified),
		} {
			if v, ok := got[field].Get(); !ok || v != value {
				t.Errorf("%s %s = %q (present %t), want %q", name, field, v, ok, value)
			}
		}
	}

	var request observability.LogModelRequestInput
	applyHookModelRequestLogIdentity(&request, meta)
	want(t, "model.request", map[string]observability.Optional[string]{
		"ate.actor.uid": request.AteActorUid, "actor_uid": request.DefenseClawSandboxSubstrateActorUid,
		"atespace": request.DefenseClawSandboxSubstrateAtespace, "actor": request.DefenseClawSandboxSubstrateActor,
		"template": request.DefenseClawSandboxSubstrateTemplate, "runtime": request.DefenseClawSandboxRuntime,
		"driver": request.DefenseClawSandboxDriver, "assurance": request.DefenseClawUserPrincipalAssurance,
	})

	var response observability.LogModelResponseInput
	applyHookModelResponseLogIdentity(&response, meta)
	want(t, "model.response", map[string]observability.Optional[string]{
		"ate.actor.uid": response.AteActorUid, "actor_uid": response.DefenseClawSandboxSubstrateActorUid,
		"atespace": response.DefenseClawSandboxSubstrateAtespace, "actor": response.DefenseClawSandboxSubstrateActor,
		"template": response.DefenseClawSandboxSubstrateTemplate, "runtime": response.DefenseClawSandboxRuntime,
		"driver": response.DefenseClawSandboxDriver, "assurance": response.DefenseClawUserPrincipalAssurance,
	})

	// A value the emitter set stays (the hook decision sets its own).
	preset := observability.LogModelRequestInput{DefenseClawSandboxDriver: observability.Present("microvm")}
	id.applyTo(&preset)
	if d, _ := preset.DefenseClawSandboxDriver.Get(); d != "microvm" {
		t.Fatalf("applyTo replaced the emitter's driver with %q", d)
	}

	// A record an emitter placed in another sandbox runtime gets none of the
	// actor's fields.
	other := observability.LogModelRequestInput{DefenseClawSandboxRuntime: observability.Present("openshell")}
	id.applyTo(&other)
	if other.AteActorUid.IsPresent() || other.DefenseClawSandboxSubstrateActorUid.IsPresent() {
		t.Fatal("applyTo mixed the Substrate actor into an openshell record")
	}

	// Another account's record gets no person and so no actor.
	if requestIdentityFor(ctx, "someone-else") != nil {
		t.Fatal("the person's identity was put on another user's record")
	}
	// A record with no Substrate person (no registration) names no actor.
	var plain observability.LogModelRequestInput
	(&llmEventIdentity{Directory: useridentity.DirectoryFacts{Principal: "bob@example.com",
		Source: useridentity.SourceOIDC, Assurance: useridentity.AssuranceVerified}}).applyTo(&plain)
	if plain.AteActorUid.IsPresent() || plain.DefenseClawSandboxSubstrateActorUid.IsPresent() || plain.DefenseClawSandboxRuntime.IsPresent() {
		t.Fatal("a record with no Substrate actor names one")
	}
}
