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

	"github.com/defenseclaw/defenseclaw/internal/sandboxreg"
	"github.com/defenseclaw/defenseclaw/internal/substrate/identity"
	"github.com/defenseclaw/defenseclaw/internal/substrate/registry"
)

// defenseclaw.user.id_kind names the namespace of user.id: a person the
// gateway verified with a Kubernetes TokenReview is a k8s_user, and a
// person or CI workload verified from an OIDC token is an oidc_subject
// (telemetry schema, defenseclaw.user.id_kind).
func TestSubstrateSubjectIDKindFollowsTheSignIn(t *testing.T) {
	prev := identityFactsEnabled.Load()
	identityFactsEnabled.Store(true)
	t.Cleanup(func() { identityFactsEnabled.Store(prev) })

	const uid = "7d1e2c3b-4a5f-4e6d-8c9b-0a1b2c3d4e5f"
	for _, tc := range []struct {
		name   string
		person registry.Person
		want   string
	}{
		{"kubernetes user", registry.Person{Kind: identity.PersonKube, Issuer: identity.KubeIssuer, Subject: "alice", Principal: "alice"}, "k8s_user"},
		{"oidc person", registry.Person{Kind: identity.PersonHuman, Issuer: "https://idp.example.test", Subject: "00u1", Principal: "bob@example.com"}, "oidc_subject"},
		{"oidc workload", registry.Person{Kind: identity.PersonWorkload, Issuer: "https://t-oidc.t.svc", Subject: "system:serviceaccount:t:ci",
			Principal: "system:serviceaccount:t:ci"}, "oidc_subject"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := sandboxreg.SubstrateKey("dc-eng", uid)
			if err != nil {
				t.Fatal(err)
			}
			reg := registry.Registration{Key: key, Atespace: "dc-eng", Name: "a1", UID: uid, Connector: "claudecode", Person: tc.person, CreatedAt: time.Now()}
			ctx := withSubstrateActor(context.Background(), verifiedSubstrateActor("dc-eng", "a1", uid, "actor/dc-eng/a1", key))
			ctx = context.WithValue(ctx, substrateRegistrationKey{}, reg)
			ctx = (*APIServer)(nil).attachSubstrateSubject(ctx, reg)
			user := resolveHookUserIdentity(ctx, "claudecode", nil)
			if user.ID != tc.person.Subject || user.IDKind != tc.want {
				t.Errorf("record user %q (%s), want %q (%s)", user.ID, user.IDKind, tc.person.Subject, tc.want)
			}
		})
	}
}
