// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// substrate-1:GAP-1174. helm rollback from 1.0.11 to a 1.0.10-labelled chart
// failed its pre-rollback hook with a 403 on the store-state ConfigMap: that
// chart (an unpublished build from before GAP-0459) ran the hook as
// defenseclaw-hooks and relied on that account's plain Role, but helm runs the
// target's pre-rollback hook before it applies the target's objects, so the
// Role in the cluster was 1.0.11's, which no longer grants the read. The
// published 1.0.10 chart and this one run the hook as defenseclaw-store-check,
// with a Role that is a pre-rollback hook object of the same chart. The chart
// check accepted the broken shape because it counted plain objects as ready
// for pre-rollback; it now treats them as the other release's, and it refuses
// a hook-scoped account with no RoleBinding for one of its Jobs' events.

func TestGAP1174ReadyForTreatsPlainObjectsAsTheOtherReleaseInARollback(t *testing.T) {
	plain := k8sObject{Kind: "RoleBinding", Metadata: map[string]any{"name": "defenseclaw-hooks"}}
	hookObj := k8sObject{Kind: "RoleBinding", Metadata: map[string]any{"name": "defenseclaw-hooks-store-check",
		"annotations": map[string]any{"helm.sh/hook": "pre-upgrade,pre-rollback", "helm.sh/hook-weight": "-10"}}}
	if err := readyFor(t, plain, "pre-rollback", 0); err == nil {
		t.Error("a plain RoleBinding counts as this chart's grant for a pre-rollback hook; during a rollback it is the release rolled back from")
	}
	if err := readyFor(t, hookObj, "pre-rollback", 0); err != nil {
		t.Errorf("a pre-rollback hook RoleBinding at weight -10 is not ready for a weight 0 Job: %v", err)
	}
	// After the release's objects are applied (post-*) and on uninstall
	// (pre-delete, the release's own objects), plain objects are this chart's.
	for _, ev := range []string{"post-install", "post-upgrade", "post-rollback", "pre-delete"} {
		if err := readyFor(t, plain, ev, 0); err != nil {
			t.Errorf("%s: a plain object of the release is refused: %v", ev, err)
		}
	}
}

// renderChanged renders this chart with one template edit and returns what the
// hook readiness check reports.
func renderChanged(t *testing.T, file, old, repl string, n int) []string {
	t.Helper()
	helm := helmBinary(t)
	dir := filepath.Join(t.TempDir(), "defenseclaw-substrate")
	if err := os.CopyFS(dir, os.DirFS(chartDir)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "templates", "hooks", file)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if c := bytes.Count(raw, []byte(old)); c < n {
		t.Fatalf("templates/hooks/%s has %d of %q, want at least %d", file, c, old, n)
	}
	// Replace the n-th occurrence only.
	i := -1
	for k := 0; k < n; k++ {
		i += 1 + bytes.Index(raw[i+1:], []byte(old))
	}
	raw = append(raw[:i:i], append([]byte(repl), raw[i+len(old):]...)...)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(helm, "template", "dc", dir, "--namespace", "defenseclaw-system", "--kube-version", chartKubeVersion)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, stderr.String())
	}
	var errs []string
	hookJobReadiness(t, decodeObjects(t, out), func(e string) { errs = append(errs, e) })
	return errs
}

// The chart check finds the GAP-1174 shape in a real render: this chart with
// the pre-rollback Job moved back to the plain defenseclaw-hooks account, as
// the unpublished chart had it.
func TestGAP1174ChartCheckFindsAPreRollbackHookOnAPlainAccount(t *testing.T) {
	const line = `"name" "pre-rollback" "hook" "pre-rollback" "weight" "0" "step" "pre-rollback" "owner" false "sa" "store-check")`
	errs := renderChanged(t, "jobs.yaml", line, strings.Replace(line, ` "sa" "store-check"`, "", 1), 1)
	found := false
	for _, e := range errs {
		if strings.Contains(e, "defenseclaw-pre-rollback (pre-rollback): its ServiceAccount defenseclaw-hooks is a plain object") {
			found = true
		}
		if strings.Contains(e, "(pre-upgrade)") || strings.Contains(e, "(pre-install)") {
			t.Errorf("only the pre-rollback Job moved, but: %s", e)
		}
	}
	if !found {
		t.Errorf("a pre-rollback hook Job on the plain defenseclaw-hooks account passes the chart check (errors: %q)", errs)
	}
}

// The same 403 without moving the Job: the store-check RoleBinding is a hook
// of pre-upgrade only, so in a rollback the account exists with no grant.
func TestGAP1174ChartCheckFindsAPreRollbackAccountWithoutItsBinding(t *testing.T) {
	// SA, Role, RoleBinding of store-check carry the same annotation, in that
	// order; the third is the RoleBinding.
	const ann = `(dict "hooks" "pre-upgrade,pre-rollback")`
	errs := renderChanged(t, "rbac.yaml", ann, `(dict "hooks" "pre-upgrade")`, 3)
	found := false
	for _, e := range errs {
		if strings.Contains(e, "defenseclaw-pre-rollback (pre-rollback): its hook ServiceAccount defenseclaw-store-check has no RoleBinding for pre-rollback") {
			found = true
		}
		if strings.Contains(e, "(pre-upgrade)") {
			t.Errorf("the pre-upgrade grant is unchanged, but: %s", e)
		}
	}
	if !found {
		t.Errorf("a pre-rollback hook whose account is bound for pre-upgrade only passes the chart check (errors: %q)", errs)
	}
}

// The store-check account with no RoleBinding at all (its binding names
// another account): the hook runs, as itself, with no grant.
func TestGAP1174ChartCheckFindsAHookAccountWithNoBinding(t *testing.T) {
	const subj = "  name: defenseclaw-store-check\n  namespace: {{ .Release.Namespace }}"
	errs := renderChanged(t, "rbac.yaml", subj, "  name: defenseclaw-store-check-gone\n  namespace: {{ .Release.Namespace }}", 1)
	for _, ev := range []string{"pre-upgrade", "pre-rollback"} {
		want := "defenseclaw-" + ev + " (" + ev + "): its hook ServiceAccount defenseclaw-store-check has no RoleBinding for " + ev
		if !slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, want) }) {
			t.Errorf("a %s hook whose account has no RoleBinding passes the chart check (errors: %q)", ev, errs)
		}
	}
}
