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

package gateway

import (
	"context"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/observability"
	observabilityruntime "github.com/defenseclaw/defenseclaw/internal/observability/runtime"
	"github.com/defenseclaw/defenseclaw/internal/sandboxreg"
	"github.com/defenseclaw/defenseclaw/internal/substrate/identity"
	"github.com/defenseclaw/defenseclaw/internal/substrate/registry"
	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// defenseclaw.user.id_kind names the namespace of user.id: a person the
// gateway verified with a Kubernetes TokenReview is a k8s_user, and a
// person or CI workload verified from an OIDC token is an oidc_subject
// (telemetry schema, defenseclaw.user.id_kind).
func TestSubstrateSubjectIDKindFollowsTheSignIn(t *testing.T) {
	isolateIdentityObservedThrottle(t)
	prev := identityFactsEnabled.Load()
	identityFactsEnabled.Store(true)
	t.Cleanup(func() { identityFactsEnabled.Store(prev) })

	const uid = "7d1e2c3b-4a5f-4e6d-8c9b-0a1b2c3d4e5f"
	for _, tc := range []struct {
		name       string
		person     registry.Person
		wantKind   string
		wantSource string
	}{
		{"kubernetes user", registry.Person{Kind: identity.PersonKube, Issuer: identity.KubeIssuer, Subject: "alice", Principal: "alice"}, "k8s_user", "k8s_token_review"},
		{"oidc person", registry.Person{Kind: identity.PersonHuman, Issuer: "https://idp.example.test", Subject: "00u1", Principal: "bob@example.com"}, "oidc_subject", "oidc"},
		{"oidc workload", registry.Person{Kind: identity.PersonWorkload, Issuer: "https://t-oidc.t.svc", Subject: "system:serviceaccount:t:ci",
			Principal: "system:serviceaccount:t:ci"}, "oidc_subject", "workload_oidc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := sandboxreg.SubstrateKey("dc-eng", uid)
			if err != nil {
				t.Fatal(err)
			}
			reg := registry.Registration{Key: key, Atespace: "dc-eng", Name: "a1", UID: uid, Connector: "claudecode", Person: tc.person, CreatedAt: time.Now()}
			ctx := withSubstrateActor(context.Background(), verifiedSubstrateActor("dc-eng", "a1", uid, "actor/dc-eng/a1", key))
			ctx = context.WithValue(ctx, substrateRegistrationKey{}, reg)
			ctx = contextWithSubstratePerson(ctx, reg)
			ctx = (*APIServer)(nil).attachSubstrateSubject(ctx, reg)
			user := resolveHookUserIdentity(ctx, "claudecode", nil)
			if user.ID != tc.person.Subject || user.IDKind != tc.wantKind {
				t.Errorf("record user %q (%s), want %q (%s)", user.ID, user.IDKind, tc.person.Subject, tc.wantKind)
			}
			checkSubstrateIdentityV8Records(t, ctx, user, tc.wantKind, tc.wantSource)
		})
	}
}

func checkSubstrateIdentityV8Records(t *testing.T, ctx context.Context, user llmEventUser, wantKind, wantSource string) {
	t.Helper()
	subject, ok := verifiedSubjectFromContext(ctx)
	if !ok {
		t.Fatal("actor has no verified subject")
	}
	capture := &endpointInventoryCapture{}
	observeIdentity(ctx, capture, subject, useridentity.SessionFacts{})

	meta := richHookModelV8Meta()
	meta.UserID, meta.UserIDKind, meta.UserName, meta.Identity = user.ID, user.IDKind, user.Name, user.Identity
	if _, err := emitHookModelRequestLogV8WithEmitter(ctx, capture, meta, "hello"); err != nil {
		t.Fatalf("model request log: %v", err)
	}
	if _, err := emitHookToolLogV8WithEmitter(ctx, capture, meta, "call", "read", "", "", nil); err != nil {
		t.Fatalf("tool request log: %v", err)
	}
	builder, err := aiDiscoveryV8Builder()
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := buildHookLifecycleV8Record(ctx, builder, observabilityruntime.EmitContext{}, meta)
	if err != nil {
		t.Fatalf("lifecycle log: %v", err)
	}

	records := append(capture.snapshot(), lifecycle)
	wantEvents := map[string]bool{
		observability.TelemetryEventIdentityObserved:        true,
		observability.TelemetryEventModelRequest:            true,
		observability.TelemetryEventToolInvocationRequested: true,
		observability.TelemetryEventTurnEnd:                 true,
	}
	for _, record := range records {
		event := string(record.EventName())
		delete(wantEvents, event)
		body := canonicalBody(t, record)
		if got := body[observability.TelemetryAttributeDefenseClawUserIDKind]; got != wantKind {
			t.Errorf("%s user.id_kind = %v, want %q", event, got, wantKind)
		}
		if got := body[observability.TelemetryAttributeDefenseClawUserIdentitySource]; got != wantSource {
			t.Errorf("%s identity.source = %v, want %q", event, got, wantSource)
		}
	}
	if len(wantEvents) != 0 {
		t.Errorf("missing events: %v", wantEvents)
	}

	model := hookModelV8Observation{meta: meta}
	for label, kind := range map[string]observability.Optional[string]{
		"hook model":   hookModelV8ModelInput(model).DefenseClawUserIDKind,
		"router agent": eventRouterAgentInputV8(model).DefenseClawUserIDKind,
		"hook tool":    generatedToolV8Input(generatedToolV8Observation{meta: meta}).DefenseClawUserIDKind,
	} {
		if got, present := kind.Get(); !present || got != wantKind {
			t.Errorf("%s span input user.id_kind = %q (present: %t), want %q", label, got, present, wantKind)
		}
	}
}
