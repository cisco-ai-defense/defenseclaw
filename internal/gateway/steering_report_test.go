// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

func steeringReport(t *testing.T, cfg *config.Config, connector, profile string) *SteeringReport {
	t.Helper()
	report, err := ReportSteering(cfg, connector, profile, nil)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func reportedEntry(t *testing.T, report *SteeringReport, id string) SteeringReportEntry {
	t.Helper()
	for _, entry := range report.Entries {
		if entry.ID == id {
			return entry
		}
	}
	t.Fatalf("no entry %s in the report", id)
	return SteeringReportEntry{}
}

func reportedScope(t *testing.T, report *SteeringReport, connector, profile string) SteeringScopeState {
	t.Helper()
	for _, scope := range report.Scopes {
		if scope.Connector == connector && scope.Profile == profile {
			return scope
		}
	}
	t.Fatalf("no scope %q/%q in the report", profile, connector)
	return SteeringScopeState{}
}

const steeringReportScopes = `config_version: 9
guardrail:
  enabled: true
  mode: action
  rules:
    steering_enabled: true
    steering: [{id: STEER-ENV-FILE}]
  connectors:
    codex: {rules: {steering: [{id: STEER-RECURSIVE-DELETE, instead: "Move the folder to the Codex team's trash directory."}]}}
    claudecode: {mode: action}
  profiles:
    contractors:
      mode: action
      rules: {steering: [{id: OPS-CONTRACTORS, finding_pattern: CMD-RM-RF, instead: "Ask the contractor desk to remove the folder."}]}
      connectors:
        codex: {rules: {steering: [{id: OPS-CONTRACTORS, finding_pattern: CMD-RM-RF, instead: "Ask the Codex contractor desk to remove the folder.", preventive: true}]}}
    quiet: {mode: action, rules: {steering_enabled: false}}
  profile_assignments:
    - {profile: contractors, match: {users: [alice]}}
    - {profile: quiet, match: {users: [bob]}}
`

// In each scope the report's entries are those of the pack the live gateway
// composed, in its order, the text it shows is in the answer of a real block,
// and a scope it calls off gives a block without steering.
func TestSteeringReportIsWhatTheLiveGatewaySends(t *testing.T) {
	steeringTestHome(t)
	stubProfileSources(t)
	resetConnectorRuleCategories(t)
	cfg, err := config.LoadRuntimeV8FromBytes("config.yaml", []byte(steeringReportScopes))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Guardrail.RulePackDir = ""
	generation := identityGeneration(t, cfg)
	generation.N = 1
	api := &APIServer{scannerCfg: cfg}
	api.SetGenerationSource(func() *Generation { return generation })
	for _, tc := range []struct{ user, profile, connector, entry, from string }{
		{"", "", "codex", "STEER-RECURSIVE-DELETE", "connector"},
		{"", "", "claudecode", "STEER-RECURSIVE-DELETE", "built-in"},
		{"alice", "contractors", "codex", "OPS-CONTRACTORS", "profile"},
		{"alice", "contractors", "claudecode", "OPS-CONTRACTORS", "profile"},
		{"bob", "quiet", "codex", "STEER-RECURSIVE-DELETE", "connector"},
	} {
		t.Run(tc.profile+"/"+tc.connector, func(t *testing.T) {
			ctx := t.Context()
			key := "conn:" + tc.connector
			if tc.user != "" {
				ctx = context.WithValue(ctx, testVerifiedSubjectKey{}, profileSubject{UserID: "70001", UserName: tc.user})
				key = "prof:" + tc.profile + "/" + tc.connector
			}
			report := steeringReport(t, cfg, tc.connector, tc.profile)
			pack := generation.RulePacks[key]
			if pack == nil {
				t.Fatalf("the generation has no pack %s", key)
			}
			var live, listed []string
			for _, entry := range pack.Steering.Entries {
				live = append(live, entry.ID+" "+entry.FindingPattern+" "+entry.Why+" "+entry.Instead)
			}
			for _, entry := range report.Entries {
				if entry.On {
					listed = append(listed, entry.ID+" "+entry.FindingPattern+" "+entry.Why+" "+entry.Instead)
				}
			}
			if !slices.Equal(live, listed) {
				t.Errorf("the report lists\n%q\nbut the gateway composed\n%q", listed, live)
			}
			if note := pack.SteeringIndex().SessionNote(); report.SessionNote != note {
				t.Errorf("session note %q, want %q", report.SessionNote, note)
			}
			entry := reportedEntry(t, report, tc.entry)
			if entry.From != tc.from || entry.BlockText == "" {
				t.Errorf("entry %+v, want one from %s with a block text", entry, tc.from)
			}
			reason := nativeDecisionReason(steeringHookAnswer(t, api, ctx, tc.connector, steeringDeleteCall))
			on := reportedScope(t, report, tc.connector, tc.profile).On
			if got := reportedScope(t, report, "", tc.profile); got.On != on {
				t.Errorf("scope %+v, want on %t", got, on)
			}
			if got := reportedScope(t, steeringReport(t, cfg, tc.connector, ""), tc.connector, tc.profile); got.On != on {
				t.Errorf("the connector's own report says %+v, want on %t", got, on)
			}
			if strings.HasSuffix(reason, entry.BlockText) != on || !strings.Contains(reason, "CMD-RM-RF") {
				t.Errorf("steering is on: %t, block text %q, but the real block says %q", on, entry.BlockText, reason)
			}
			if off := reportedEntry(t, report, "STEER-ENV-FILE"); off.On || off.From != "global" || off.BlockText != "" || off.Why == "" {
				t.Errorf("the opt-out is listed as %+v, want it off from global with the reason it had", off)
			}
		})
	}
}

const steeringCrossingScopes = `config_version: 9
guardrail:
  connectors:
    codex: {rules: {steering_enabled: true, steering: [{id: STEER-ENV-FILE}, {id: STEER-SUDO, instead: "Ask in the infra channel for the change."}]}}
  profiles:
    contractors: {mode: action}
    quiet:
      rules: {steering_enabled: false, steering: [{id: STEER-SUDO}, {id: STEER-ENV-FILE, instead: "Read the committed example file."}]}
`

// The answer for a scope is right about every scope inside it, which its own
// report tells: where neither Scopes nor Apart says otherwise, the scope gets
// what the wider one gets. Codex's own settings apply under a profile that
// sets nothing, and not under one that does.
func TestSteeringReportIsRightAboutEveryScopeInsideItsOwn(t *testing.T) {
	steeringTestHome(t)
	cfg, err := config.LoadRuntimeV8FromBytes("config.yaml", []byte(steeringCrossingScopes))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Guardrail.RulePackDir = ""
	reports := map[SteeringReportScope]*SteeringReport{}
	for _, profile := range []string{"", "contractors", "quiet"} {
		for _, connector := range []string{"", "codex"} {
			reports[SteeringReportScope{connector, profile}] = steeringReport(t, cfg, connector, profile)
		}
	}
	for scope, report := range reports {
		for inner, own := range reports {
			if !scope.contains(inner) {
				continue
			}
			if got, want := reportedScope(t, report, inner.Connector, inner.Profile).On, reportedScope(t, own, inner.Connector, inner.Profile).On; got != want {
				t.Errorf("%+v says steering is on for %+v: %t, want %t", scope, inner, got, want)
			}
			for _, id := range []string{"STEER-SUDO", "STEER-ENV-FILE", "STEER-RECURSIVE-DELETE"} {
				entry, want := reportedEntry(t, report, id), reportedEntry(t, own, id)
				apart := slices.IndexFunc(entry.Apart, func(row SteeringEntryScope) bool { return row.SteeringReportScope == inner })
				if apart < 0 && (entry.On != want.On || entry.Instead != want.Instead) || apart >= 0 && entry.Apart[apart].On != want.On {
					t.Errorf("%+v says %s is %+v, but %+v gets %+v", scope, id, entry, inner, want)
				}
			}
		}
	}

	// Whether a change of the report's scope reaches the inner one.
	codex, contractors, quiet := SteeringReportScope{Connector: "codex"}, SteeringReportScope{Profile: "contractors"}, SteeringReportScope{Profile: "quiet"}
	for _, tc := range []struct {
		scope, inner            SteeringReportScope
		steering, sudo, envFile bool
	}{
		{SteeringReportScope{}, codex, false, false, false},
		{SteeringReportScope{}, SteeringReportScope{Connector: "claudecode"}, true, true, true},
		{SteeringReportScope{}, quiet, false, false, false},
		{codex, SteeringReportScope{"codex", "contractors"}, true, true, true},
		{codex, SteeringReportScope{"codex", "quiet"}, false, false, false},
		// Codex's text there gives way to the profile's opt-out; its own opt-out stays without one.
		{contractors, SteeringReportScope{"codex", "contractors"}, true, true, false},
		{quiet, SteeringReportScope{"codex", "quiet"}, true, true, true},
	} {
		follows := func(id string) bool {
			for _, row := range reportedEntry(t, reports[tc.scope], id).Apart {
				if row.SteeringReportScope == tc.inner {
					return row.Follows
				}
			}
			return true
		}
		if got := reportedScope(t, reports[tc.scope], tc.inner.Connector, tc.inner.Profile).Follows; got != tc.steering {
			t.Errorf("a switch of %+v reaches %+v: %t, want %t", tc.scope, tc.inner, got, tc.steering)
		}
		if sudo, envFile := follows("STEER-SUDO"), follows("STEER-ENV-FILE"); sudo != tc.sudo || envFile != tc.envFile {
			t.Errorf("%+v to %+v: STEER-SUDO follows %t, STEER-ENV-FILE %t; want %t, %t", tc.scope, tc.inner, sudo, envFile, tc.sudo, tc.envFile)
		}
	}
}

// Every built-in entry's text is the text of a real block, whichever scope
// has it: the sentence a verdict of one of its rules carries. Three entries
// also have a line in the session note.
func TestSteeringReportBlockTextIsEveryBlocksSentence(t *testing.T) {
	steeringTestHome(t)
	on := true
	cfg := steeringTestConfig(&on)
	api, ctx := steeringCodexAPI(t, cfg)
	index := api.steeringIndexUnder(ctx, cfg, "codex")
	report := steeringReport(t, cfg, "codex", "")
	if len(report.Entries) == 0 || len(report.Invalid)+len(report.Warnings) != 0 {
		t.Fatalf("the built-in report is %+v", report)
	}
	noted := map[string]bool{"STEER-PERSISTENCE": true, "STEER-CREDENTIAL-FILE": true, "STEER-PRIVILEGED-CONTAINER": true}
	for _, entry := range report.Entries {
		if line := entry.NoteText; (line != "") != noted[entry.ID] || !strings.Contains(report.SessionNote, "\n- "+line) {
			t.Errorf("%s has the line %q in the session note %q", entry.ID, line, report.SessionNote)
		}
	}
	for _, ruleID := range []string{"CMD-SUDO", "PATH-SSH-KEY", "JUDGE-PII-SSN", "CISCO-CODE"} {
		block := ruleSteeringFor(ctx, index, steerBlock, []RuleFinding{{RuleID: ruleID, Severity: "HIGH"}})
		if got := reportedEntry(t, report, block.EntryIDs[0]).BlockText; got != block.Sentence || got == "" {
			t.Errorf("%s: the report says %q, a block says %q", ruleID, got, block.Sentence)
		}
	}
}

// The report shows a connector's session note only where a real session start
// carries it.
func TestSteeringReportShowsTheSessionNoteWhereASessionGetsIt(t *testing.T) {
	steeringTestHome(t)
	on := true
	cfg := steeringTestConfig(&on, steeringNoteEntries...)
	cfg.ClaudeCode.Enabled = true
	if got := steeringReport(t, cfg, "", "").SessionNote; got != steeringNote {
		t.Errorf("every connector: session note %q, want %q", got, steeringNote)
	}
	// One gateway answers for every connector, which cfg then names in turn.
	api, _, _ := steeringAuditedAPI(t, cfg, "codex")
	for connector := range steeredHookBlocks {
		if connector == "openclaw" {
			// Its plugin asks the inspect route, which has no session start.
			if note := steeringReport(t, cfg, connector, "").SessionNote; note != "" {
				t.Errorf("openclaw: the report shows the session note %q, which no answer carries", note)
			}
			continue
		}
		cfg.Guardrail.Connector = connector
		ctx := withPinnedGeneration(t.Context(), steeringGeneration(t, cfg, connector))
		start := identityHook{payload: func(string) map[string]any {
			return map[string]any{"session_id": "s1", "hook_event_name": "SessionStart", "cwd": "/repo", "source": "startup"}
		}}
		if connector != "codex" && connector != "claudecode" {
			// Kiro's first event of a session is a prompt.
			agent := identityHookAgents[connector]
			start = slices.Concat(agent.starts, agent.prompts)[0]
		}
		call := start.with("", "Summarize the notes.", nil)
		request := httptest.NewRequest(http.MethodPost, "/api/v1/"+connector+"/hook", bytes.NewReader(call.body)).WithContext(ctx)
		request.Header.Set("Content-Type", "application/json")
		for name, value := range call.headers {
			request.Header.Set(name, value)
		}
		if connector == "codex" {
			setTestCodexHookBinding(request, "SessionStart", defaultTestCodexHookContract)
		}
		reply := httptest.NewRecorder()
		api.handleAgentHook(connector).ServeHTTP(reply, request)
		if reply.Code != http.StatusOK {
			t.Fatalf("%s answered %d %s", connector, reply.Code, reply.Body.String())
		}
		sent := strings.Contains(reply.Body.String(), guardrail.SessionNoteHeader)
		if note := steeringReport(t, cfg, connector, "").SessionNote; (note == steeringNote) != sent || (note == "") == sent {
			t.Errorf("%s: the report shows the session note %q, but a session start carries one: %t", connector, note, sent)
		}
	}
}

// A managed deployment is off in every scope and names no steered connector,
// which is how `guardrail steer` knows that it can't be steered.
func TestSteeringReportSaysWhereSteeringIsOn(t *testing.T) {
	steeringTestHome(t)
	on := true
	agents := []string{"amp", "antigravity", "claudecode", "codex", "copilot", "cursor", "devin", "hermes", "kiro", "openclaw", "opencode"}
	none := []string{}
	for _, tc := range []struct {
		name      string
		configure func(*config.Config)
		on        bool
		steered   []string
	}{
		{"per user", func(*config.Config) {}, true, agents},
		{"off", func(cfg *config.Config) { cfg.Guardrail.Rules.SteeringEnabled = nil }, false, agents},
		{"standalone managed", func(cfg *config.Config) {
			cfg.DeploymentMode, cfg.Enterprise.Profile = managed.DeploymentModeManagedEnterprise, managed.ProfileStandalone
		}, false, none},
		{"Secure Client", func(cfg *config.Config) {
			cfg.DeploymentMode, cfg.Enterprise.Profile = managed.DeploymentModeManagedEnterprise, managed.ProfileSecureClient
		}, false, none},
	} {
		cfg := steeringTestConfig(&on)
		tc.configure(cfg)
		report := steeringReport(t, cfg, "zeptoclaw", "")
		if report.SteeredConnectors == nil || !slices.Equal(report.SteeredConnectors, tc.steered) {
			t.Errorf("%s: steered connectors %#v, want %q", tc.name, report.SteeredConnectors, tc.steered)
		}
		for connector, want := range map[string]bool{"": tc.on, "codex": tc.on, "claudecode": tc.on, "cursor": tc.on} {
			if got := reportedScope(t, report, connector, ""); got.On != want {
				t.Errorf("%s: scope %+v, want on %t", tc.name, got, want)
			}
		}
		if reportedEntry(t, report, "STEER-SUDO").BlockText == "" {
			t.Errorf("%s: the entry shows no text to read before steering is turned on", tc.name)
		}
	}
}

// A custom pack's own steering replaces the built-in entries, and one that
// cannot be read leaves only the configured entries. A finding_pattern of a
// rule only that pack or CodeGuard's rules folder has raises no warning in any
// scope when it matches the ID as the gateway does, trimmed and without what
// follows a ":"; a misspelled one does, and so does the pack's entry for a rule
// a configured entry steers first.
func TestSteeringReportOfACustomPack(t *testing.T) {
	steeringTestHome(t)
	const text = "Ask in the infra channel for the change."
	on := true
	custom := func(steering string) *config.Config {
		dir := t.TempDir()
		write := func(rel, content string) {
			path := filepath.Join(dir, rel)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write("pack/steering.yaml", steering)
		write("pack/rules/acme.yaml", "version: 1\ncategory: command\nrules:\n  - {id: ' ACME-LEAK ', pattern: 'acme-leak', title: Acme leak, severity: HIGH, confidence: 0.9, tags: [acme]}\n")
		write("codeguard/own.yaml", "version: 1\nrules:\n  - {id: 'OWN-CODE:v2', severity: high, title: Own, pattern: own-code}\n")
		cfg := steeringTestConfig(&on,
			config.GuardrailSteeringEntry{ID: "OPS-LEAK", FindingPattern: "ACME-LEAK", Instead: text},
			config.GuardrailSteeringEntry{ID: "OPS-CODE", FindingPattern: "OWN-CODE", Instead: text},
			config.GuardrailSteeringEntry{ID: "OPS-TYPO", FindingPattern: "ACME-LEEK", Instead: text},
			config.GuardrailSteeringEntry{ID: "OPS-DETAIL", FindingPattern: "OWN-CODE:v2", Instead: text})
		cfg.Guardrail.Connectors = map[string]config.PerConnectorGuardrailConfig{"codex": {RulePackDir: filepath.Join(dir, "pack")}}
		cfg.Scanners.CodeGuard = filepath.Join(dir, "codeguard")
		return cfg
	}

	cfg := custom("version: 1\nsteering:\n  - {id: ACME-ENTRY, finding_pattern: ACME-LEAK, instead: '" + text + "'}\n")
	for connector, want := range map[string][]string{"codex": {"OPS-TYPO", "OPS-DETAIL", "ACME-ENTRY"}, "claudecode": {"OPS-TYPO", "OPS-DETAIL"}, "": {"OPS-TYPO", "OPS-DETAIL"}} {
		if got := warnedEntries(steeringReport(t, cfg, connector, "")); !slices.Equal(got, want) {
			t.Errorf("%q: warnings of %q, want %q", connector, got, want)
		}
	}
	report := steeringReport(t, cfg, "codex", "")
	if entry := reportedEntry(t, report, "ACME-ENTRY"); entry.From != "custom-pack" || len(report.Entries) != 5 {
		t.Errorf("%d entries, %+v; want the pack's own entry and the four configured", len(report.Entries), entry)
	}

	report = steeringReport(t, custom("version: 7\n"), "codex", "")
	if len(report.Invalid) != 1 || !strings.Contains(report.Invalid[0].Reason, "steering.yaml") || len(report.Entries) != 4 {
		t.Errorf("a broken steering.yaml: invalid %+v, %d entries; want its reason and the four configured", report.Invalid, len(report.Entries))
	}

	if err := os.RemoveAll(cfg.Guardrail.Connectors["codex"].RulePackDir); err != nil {
		t.Fatal(err)
	}
	if report := steeringReport(t, cfg, "claudecode", ""); len(report.Warnings) != 0 {
		t.Errorf("with a pack that cannot be read, warnings %+v are not certain", report.Warnings)
	}
}

func warnedEntries(report *SteeringReport) []string {
	var ids []string
	for _, warning := range report.Warnings {
		ids = append(ids, warning.ID)
	}
	return ids
}

// An entry is reported when an earlier one steers every rule it matches, and
// only then. A reworded entry keeps its place.
func TestSteeringReportWarnsOfAnEntryAnEarlierOneAnswers(t *testing.T) {
	steeringTestHome(t)
	const text = "Move the folder to the project trash directory."
	on := true
	cfg := steeringTestConfig(&on,
		config.GuardrailSteeringEntry{ID: "OPS-FIRST", FindingPattern: "CMD-RM-RF", Instead: text},
		config.GuardrailSteeringEntry{ID: "OPS-WIDER", FindingPattern: "CMD-(?:RM-RF|MKFS)", Instead: text})
	for _, tc := range []struct {
		id, pattern string
		want        []string
	}{
		{"OPS-NEW", "CMD-RM-RF", []string{"OPS-NEW: OPS-FIRST"}},
		{"OPS-NEW", "CMD-RM-RF|CMD-MKFS", []string{"OPS-NEW: OPS-WIDER, OPS-FIRST"}},
		{"OPS-NEW", "CMD-(?:RM-RF|SUDO)", nil},
		{"OPS-FIRST", "CMD-RM-RF", nil},
		{"OPS-FIRST", "CMD-(?:RM-RF|MKFS)", []string{"OPS-WIDER: OPS-FIRST"}},
	} {
		report, err := ReportSteering(cfg, "", "", &config.GuardrailSteeringEntry{ID: tc.id, FindingPattern: tc.pattern, Instead: text})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, warning := range report.Warnings {
			got = append(got, warning.ID+": "+strings.TrimPrefix(warning.Reason, "every known rule it matches is answered by an earlier entry: "))
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s for %s: warnings %q, want %q", tc.id, tc.pattern, got, tc.want)
		}
	}
}

// An entry only the session note leaves out still steers, and is marked.
func TestSteeringReportMarksANoteOnlyIssue(t *testing.T) {
	steeringTestHome(t)
	on := true
	var entries []config.GuardrailSteeringEntry
	for _, id := range strings.Split("ABCDEFGHIJ", "") {
		entries = append(entries, config.GuardrailSteeringEntry{ID: "OPS-" + id, FindingPattern: "CMD-SUDO", Preventive: true,
			Instead: "For step " + id + ", " + strings.Repeat("ask the team that owns the host, ", 5) + "then go on."})
	}
	report := steeringReport(t, steeringTestConfig(&on, entries...), "codex", "")
	if report.SessionNote == "" || len(report.Invalid) == 0 {
		t.Fatalf("control: note %q, invalid %+v; want a note that left entries out", report.SessionNote, report.Invalid)
	}
	for _, issue := range report.Invalid {
		if entry := reportedEntry(t, report, issue.ID); !issue.NoteOnly || !entry.On || entry.BlockText == "" {
			t.Errorf("issue %+v of entry %+v, want note_only and the entry on", issue, entry)
		}
	}
}
