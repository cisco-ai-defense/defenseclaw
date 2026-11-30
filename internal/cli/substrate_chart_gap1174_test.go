// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/substrate/setup"
)

// substrate-1:GAP-1174: helm keeps a rollback whose pre-rollback hook failed
// as a pending-rollback revision, whatever made the hook fail. The chart
// README says every failed pre-rollback hook prints how to clear it; a hook
// that could not build its Kubernetes client printed only the error.
func TestGAP1174PreRollbackKubeSetupFailureCarriesTheRecovery(t *testing.T) {
	plan := setup.ChartPlan{Schema: setup.PlanSchema, Release: "dc", Namespace: "defenseclaw-system", StoreSchema: 1,
		SubstrateNamespace: "ate-system", API: setup.PlanAPI{Address: "api.ate-system.svc:443"}, ActorHost: "actor.example",
		Editors: []string{"system:serviceaccount:defenseclaw-system:defenseclaw-hooks"}, StoreStateConfigMap: "defenseclaw-store-state",
		CredentialProvider: setup.CredentialProvider{SecretsNamespace: "defenseclaw-actor-secrets"}}
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	planFile := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(planFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Not in a pod: NewInClusterKube fails before any API call.
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	oldPlan, oldKube := substrateChartPlan, substrateChartKubeDir
	t.Cleanup(func() { substrateChartPlan, substrateChartKubeDir = oldPlan, oldKube })
	substrateChartPlan, substrateChartKubeDir = planFile, filepath.Join(dir, "kube")

	var step *cobra.Command
	for _, c := range substrateChartCmd.Commands() {
		if c.Name() == "pre-rollback" {
			step = c
		}
	}
	if step == nil {
		t.Fatal("substrate-chart has no pre-rollback step")
	}
	var out bytes.Buffer
	oldCtx := step.Context()
	step.SetOut(&out)
	step.SetContext(context.Background())
	t.Cleanup(func() { step.SetOut(nil); step.SetContext(oldCtx) })
	err = step.RunE(step, nil)
	if err == nil {
		t.Fatal("pre-rollback succeeded without a Kubernetes client")
	}
	for _, want := range []string{"not in a Kubernetes pod", "pending-rollback", "helm -n defenseclaw-system rollback dc N",
		"helm -n defenseclaw-system history dc"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("pre-rollback error lacks %q: %v", want, err)
		}
	}
}
