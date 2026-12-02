// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/cliusage"
)

// TestGAP1177KitRefusedShownAndMigrateSaysWhatToDo: substrate-1 GAP-1177.
// list, status and doctor showed a kit-refused actor (no network) as plain
// running, and migrate answered "the cluster has no such item, or it is not
// yours" for an agent list had just found.
func TestGAP1177KitRefusedShownAndMigrateSaysWhatToDo(t *testing.T) {
	actors := map[string]any{"actors": []map[string]any{
		{"atespace": "dc-eng", "name": "hmsm", "uid": "u1", "profile": "eng", "connector": "claudecode", "state": "running",
			"kit_refused": map[string]any{"kit": "1.0.9", "cluster": "1.0.11", "fix": "rebuild the template with the current kit (defenseclaw substrate template build) and start a new agent from it"}},
		{"atespace": "dc-eng", "name": "fine", "uid": "u2", "profile": "eng", "connector": "claudecode", "state": "running"},
	}}
	f := &fakeAdmin{h: map[string]func(http.ResponseWriter, *http.Request){
		"GET actors":                      jsonReply(actors),
		"POST actors/dc-eng/hmsm/migrate": jsonStatus(http.StatusNotFound, "not_found"),
	}}
	useFakeAdmin(t, f)
	out, _, err := runSubstrate(t, newSubstrateListCmd())
	if err != nil || !strings.Contains(out, "running, kit_refused") {
		t.Fatalf("list = %q, %v", out, err)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "dc-eng/fine") && strings.Contains(line, "kit_refused") {
			t.Errorf("an accepted agent is marked: %q", line)
		}
	}
	_, _, err = runSubstrate(t, newSubstrateMigrateCmd(), "hmsm")
	if err == nil || strings.Contains(err.Error(), "no such item") || !strings.Contains(err.Error(), "template build") ||
		cliusage.ExitCode(err) != substrateExitRefused {
		t.Fatalf("migrate on a cluster without migrate = %v (exit %d)", err, cliusage.ExitCode(err))
	}
	s, err := substrateOpen(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := doctorKitRefused(context.Background(), s)
	if !ok || c.ID != "kit_refused" || c.Status != doctorWarn || !strings.Contains(c.Summary, "dc-eng/hmsm (kit 1.0.9)") || strings.Contains(c.Summary, "fine") {
		t.Fatalf("doctor kit_refused = %+v %v", c, ok)
	}
}
