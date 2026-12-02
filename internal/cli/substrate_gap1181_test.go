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

package cli

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestGAP1181ApprovalsSecretBindingRun: a person's ask to bind their own
// secret has no agent run, so the RUN column says "secret binding", not
// "attached"; an agent's ask still says attached.
func TestGAP1181ApprovalsSecretBindingRun(t *testing.T) {
	now := time.Now()
	useFakeAdmin(t, &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET asks": jsonReply(map[string]any{"asks": []map[string]any{
			{"id": "b1", "kind": "secret_binding", "summary": "alice@example.com asks to bind their own secret hme-b (template github) to gitlab.com",
				"severity": "MEDIUM", "created": now.Add(-time.Minute)},
			{"id": "a1", "actor": "eng-web/alice-1", "summary": "reach example.com", "severity": "MEDIUM", "created": now.Add(-time.Minute)},
		}}),
	}})
	out, _, err := runSubstrate(t, newSubstrateApprovalsCmd(), "--all")
	if err != nil {
		t.Fatalf("approvals: %v", err)
	}
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "b1 ") && !strings.HasSuffix(strings.TrimSpace(line), "secret binding"):
			t.Errorf("binding ask row %q: want RUN secret binding", line)
		case strings.HasPrefix(line, "a1 ") && !strings.HasSuffix(strings.TrimSpace(line), "attached"):
			t.Errorf("agent ask row %q: want RUN attached", line)
		}
	}
	if !strings.Contains(out, "b1 ") || !strings.Contains(out, "a1 ") {
		t.Fatalf("approvals = %q", out)
	}
}
