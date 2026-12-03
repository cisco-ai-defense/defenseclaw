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
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/cliusage"
)

// No gateway or controller moves an agent onto a new kit: the cluster
// keeps the current kit and the one before it, and the fix for an older
// agent is a rebuilt template and a new agent. migrate's help must say
// that, not promise a move that cannot happen.
func TestSubstrateMigrateHelpSaysWhatItDoes(t *testing.T) {
	cmd := newSubstrateMigrateCmd()
	text := cmd.Short + "\n" + cmd.Long
	for _, w := range []string{"defenseclaw substrate template build", "defenseclaw substrate run --template"} {
		if !strings.Contains(text, w) {
			t.Errorf("migrate help does not name %q:\n%s", w, text)
		}
	}
	for _, w := range []string{"Move an agent made by an older DefenseClaw kit to the current kit", "without losing its work"} {
		if strings.Contains(text, w) {
			t.Errorf("migrate help still promises %q:\n%s", w, text)
		}
	}
	// The refusal itself is unchanged: exit refused, the rebuild path named.
	f := &fakeAdmin{h: map[string]func(w http.ResponseWriter, r *http.Request){
		"GET actors":                     jsonReply(map[string]any{"actors": []map[string]any{{"atespace": "dc-eng", "name": "old", "uid": "u1", "state": "running"}}}),
		"POST actors/dc-eng/old/migrate": jsonStatus(http.StatusNotFound, "not_found"),
	}}
	useFakeAdmin(t, f)
	_, _, err := runSubstrate(t, newSubstrateMigrateCmd(), "old")
	if err == nil || !strings.Contains(err.Error(), "template build") || cliusage.ExitCode(err) != substrateExitRefused {
		t.Fatalf("migrate on a cluster that cannot move agents = %v (exit %d)", err, cliusage.ExitCode(err))
	}
}

// A template built without --kit-version carried "dev", which every
// released controller refuses (the agent gets no network). The help says
// what the default is now.
func TestSubstrateTemplateBuildHelpKitVersionDefault(t *testing.T) {
	if strings.Contains(templateBuildLong, "(default dev)") {
		t.Errorf("template build help still says --kit-version defaults to dev:\n%s", templateBuildLong)
	}
	if !strings.Contains(templateBuildLong, "--kit-version VERSION") || !strings.Contains(templateBuildLong, "this DefenseClaw's version") {
		t.Errorf("template build help does not say --kit-version defaults to this DefenseClaw's version:\n%s", templateBuildLong)
	}
}

// substrateAdminCommands are the cluster administrator tools: they run on
// the administrator's own computer or with defenseclaw-gateway, never
// from the managed launcher.
var substrateAdminCommands = []string{"setup", "bundle", "template", "verify", "admin"}

// Every substrate command a person runs is offered by the managed Linux
// and macOS launcher, and every administrator tool is in the
// administrator row: no command falls in neither.
func TestSubstrateManagedRowsCoverEveryCommand(t *testing.T) {
	var adminRow *managedCommand
	for i := range managedCommands {
		if managedCommands[i].Command == "defenseclaw substrate setup" {
			adminRow = &managedCommands[i]
		}
	}
	if adminRow == nil {
		t.Fatal("no administrator substrate row")
	}
	adminProbes := map[string]bool{}
	for _, p := range adminRow.Probes {
		if len(p) == 2 && p[0] == "substrate" {
			adminProbes[p[1]] = true
		}
	}
	for _, c := range substrateCmd.Commands() {
		name := c.Name()
		if c.Hidden || name == "help" || name == "completion" {
			continue
		}
		args := []string{"substrate", name}
		if slices.Contains(substrateAdminCommands, name) {
			if launcherOffers(args) {
				t.Errorf("the launcher offers the administrator tool %q", args)
			}
			if !adminProbes[name] {
				t.Errorf("the administrator row does not name %q", args)
			}
			continue
		}
		if !launcherOffers(args) {
			t.Errorf("the launcher refuses the user command %q", args)
		}
		if adminProbes[name] {
			t.Errorf("the user command %q is in the administrator row", args)
		}
	}
	for _, args := range [][]string{
		{"substrate", "watch"}, {"substrate", "push", "fix-tests"}, {"substrate", "sync", "fix-tests"},
		{"substrate", "recover", "fix-tests"}, {"substrate", "revoke", "fix-tests", "github.com"},
	} {
		if !launcherOffers(args) {
			t.Errorf("the launcher refuses %q", args)
		}
	}
	for _, args := range [][]string{{"substrate", "admin"}, {"substrate", "admin", "revoke", "--user", "bob@example.com"}} {
		if launcherOffers(args) {
			t.Errorf("the launcher offers %q", args)
		}
	}
}

// setup, verify, doctor and status agree on where DefenseClaw is
// installed: the documented namespace.
func TestSubstrateSetupNamespaceDefaultMatchesVerify(t *testing.T) {
	setupNS := newSubstrateSetupCmd().Flags().Lookup("namespace")
	verifyNS := newSubstrateVerifyCmd().Flags().Lookup("namespace")
	if setupNS == nil || verifyNS == nil {
		t.Fatal("setup or verify has no --namespace")
	}
	if setupNS.DefValue != "defenseclaw-system" || setupNS.DefValue != verifyNS.DefValue {
		t.Errorf("setup --namespace defaults to %q, verify to %q; both should be defenseclaw-system", setupNS.DefValue, verifyNS.DefValue)
	}
	dir := t.TempDir()
	file := subAdminWrite(t, dir, "install.yaml", subAdminInstall)
	out, _, err := runSubAdmin(newSubstrateSetupCmd(), "--install-file", file, "--dry-run")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "defenseclaw-system/defenseclaw-callout:9443") {
		t.Errorf("setup without --namespace does not point the callout at defenseclaw-system:\n%s", out)
	}
}

// An install file that already holds DefenseClaw's callout keeps the
// namespace it names when --namespace is not given, so running setup
// again after an upgrade neither refuses ("another callout") nor moves
// the callout away from the chart that is installed.
func TestSubstrateSetupKeepsTheNamespaceOfTheInstallFile(t *testing.T) {
	old := strings.Replace(subAdminInstall, "  dataplane: envoy\n",
		"  dataplane: envoy\n  egress:\n    additionalExtprocService: defenseclaw/defenseclaw-callout:9443\n", 1)
	old = strings.Replace(old, "ingressAllowedSPIFFEIDs: spiffe://cluster.local/ns/demo/sa/client",
		"ingressAllowedSPIFFEIDs: spiffe://cluster.local/ns/demo/sa/client,spiffe://cluster.local/ns/defenseclaw/sa/defenseclaw-gateway", 1)
	dir := t.TempDir()
	file := subAdminWrite(t, dir, "install.yaml", old)
	out, _, err := runSubAdmin(newSubstrateSetupCmd(), "--install-file", file, "--dry-run")
	if err != nil {
		t.Fatalf("setup again on a file it wrote = %v\n%s", err, out)
	}
	if strings.Contains(out, "defenseclaw-system") {
		t.Errorf("setup moved the callout to defenseclaw-system:\n%s", out)
	}
	if !strings.Contains(out, "namespace defenseclaw") {
		t.Errorf("setup does not name the namespace it kept:\n%s", out)
	}
	// --namespace still decides when it is given: another namespace is
	// the D10 refusal, as before.
	_, _, err = runSubAdmin(newSubstrateSetupCmd(), "--install-file", file, "--namespace", "defenseclaw-system", "--dry-run")
	if err == nil || cliusage.ExitCode(err) != substrateExitRefused {
		t.Errorf("setup --namespace defenseclaw-system on a file of namespace defenseclaw = %v (exit %d), want the refusal", err, cliusage.ExitCode(err))
	}
	// --remove without --namespace takes DefenseClaw's settings out of the
	// file it wrote.
	out, _, err = runSubAdmin(newSubstrateSetupCmd(), "--install-file", file, "--remove", "--dry-run")
	if err != nil || !strings.Contains(out, "defenseclaw/defenseclaw-callout:9443") {
		t.Errorf("setup --remove on a file of namespace defenseclaw = %v\n%s", err, out)
	}
}

// doctor --cluster shows every row the gateway's own doctor returns, not
// only signin_revocation; without --cluster the laptop checks are as
// before.
func TestSubstrateDoctorClusterShowsTheGatewayRows(t *testing.T) {
	body := `{"checks":[` +
		`{"id":"substrate.signin_revocation","status":"pass","detail":"on: 0 person-wide end(s) active"},` +
		`{"id":"substrate.secret_echo_host","status":"fail","detail":"the echo host answers\u001b[31m","fix":"set substrate.secrets.echo_host"},` +
		`{"id":"substrate.secret_binding_form","status":"pass","detail":"every binding's value is in its template's form"},` +
		`{"id":"substrate.model_upstreams_private","status":"warn","detail":"the gateway cannot resolve these providers: openai"}]}`
	run := func(args ...string) (string, error) {
		f := newSubAdminFake(t)
		f.doctorBody = body
		c := f.context()
		subAdminSeams(t, func() (*substrateSession, error) { return f.session(t, c), nil }, nil)
		out, _, err := runSubAdmin(newSubstrateDoctorCmd(), args...)
		return out, err
	}
	out, err := run("--cluster")
	if cliusage.ExitCode(err) != 1 {
		t.Fatalf("doctor --cluster with a failing gateway row: exit %d (%v)\n%s", cliusage.ExitCode(err), err, out)
	}
	for _, w := range []string{
		"ok    signin_revocation",
		"fail  substrate.secret_echo_host", "substrate.secret_echo_host: set substrate.secrets.echo_host",
		"ok    substrate.secret_binding_form", "warn  substrate.model_upstreams_private", "not ready: 1 problem(s)",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("doctor --cluster lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "\x1b") || strings.Contains(out, "substrate.signin_revocation") {
		t.Errorf("doctor --cluster prints an escape or the signin_revocation row twice:\n%s", out)
	}
	out, err = run()
	if err != nil {
		t.Fatalf("doctor without --cluster: %v\n%s", err, out)
	}
	if strings.Contains(out, "substrate.secret_echo_host") {
		t.Errorf("doctor without --cluster shows the gateway rows:\n%s", out)
	}
}
