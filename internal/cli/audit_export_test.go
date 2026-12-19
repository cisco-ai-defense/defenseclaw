// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/version"
)

func TestExportAuditEventsFallbackHonorsLimit(t *testing.T) {
	db, err := sql.Open("sqlite", t.TempDir()+"/legacy-audit.db")
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE audit_events (
		id TEXT, timestamp TEXT, action TEXT, target TEXT, actor TEXT,
		details TEXT, severity TEXT, run_id TEXT)`); err != nil {
		t.Fatalf("create legacy table: %v", err)
	}
	for i, id := range []string{
		"11111111-1111-1111-1111-111111111111",
		"22222222-2222-2222-2222-222222222222",
		"33333333-3333-3333-3333-333333333333",
	} {
		if _, err := db.Exec(
			`INSERT INTO audit_events (id,timestamp,action,actor,details,severity,run_id)
			 VALUES (?,?,?,?,?,?,?)`,
			id, "2026-05-19T12:00:0"+string(rune('0'+i))+"Z",
			string(audit.ActionConnectorHook), "defenseclaw", "connector=codex", "INFO", "run-1",
		); err != nil {
			t.Fatalf("insert legacy row: %v", err)
		}
	}

	previousLimit := auditExportLimit
	auditExportLimit = 2
	t.Cleanup(func() { auditExportLimit = previousLimit })

	var out bytes.Buffer
	if err := exportAuditEventsFallback(db, &out, version.Provenance{}, ""); err != nil {
		t.Fatalf("fallback export: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("fallback emitted %d rows, want 2:\n%s", len(lines), out.String())
	}
}

func TestExportAuditEventsFallbackOrdersExactTime(t *testing.T) {
	db, err := sql.Open("sqlite", t.TempDir()+"/audit.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE audit_events (
		id TEXT, timestamp TEXT, retention_timestamp_unix_nano INTEGER,
		action TEXT, target TEXT, actor TEXT, details TEXT, severity TEXT, run_id TEXT)`); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		id, timestamp string
		instant       int64
	}{
		{"earlier", "2026-10-13T12:00:00.12345Z", 123450},
		{"later", "2026-10-13T12:00:00.123451Z", 123451},
	} {
		if _, err := db.Exec(`INSERT INTO audit_events VALUES (?, ?, ?, 'scan-finding', '', 'test', '', 'HIGH', '')`, row.id, row.timestamp, row.instant); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := exportAuditEventsFallback(db, &out, version.Provenance{}, ""); err != nil {
		t.Fatal(err)
	}
	if strings.Index(out.String(), `"id":"earlier"`) > strings.Index(out.String(), `"id":"later"`) ||
		!strings.Contains(out.String(), `"id":"earlier"`) || !strings.Contains(out.String(), `"id":"later"`) {
		t.Fatalf("audit export order = %s", out.String())
	}
}

// TestNormalizeAuditAction_PassesThroughKnownActions guards the F3 fix:
// `defenseclaw audit export` previously kept a hand-maintained copy of the
// audit action enum that silently fell behind whenever internal/audit added
// new actions (connector-hook, connector-hook-synthetic, codex.notify.*,
// otel.ingest.*, asset-policy, …). The result was that perfectly valid
// rows had their `action` field rewritten to `"action"` with the original
// stuffed into `legacy_action=…`, breaking every Splunk dashboard that
// keyed on the actual action. This test enumerates the canonical registry
// so a future addition that forgets to wire through audit.AllActions()
// fails loudly.
func TestNormalizeAuditAction_PassesThroughKnownActions(t *testing.T) {
	t.Parallel()
	for _, a := range audit.AllActions() {
		s := string(a)
		got, gotDetails := normalizeAuditAction(s, "x=1")
		if got != s {
			t.Errorf("normalizeAuditAction(%q) action=%q, want %q (regression: action enum drifted from internal/audit)", s, got, s)
		}
		if gotDetails != "x=1" {
			t.Errorf("normalizeAuditAction(%q) details=%q, want %q (legacy_action prefix incorrectly applied)", s, gotDetails, "x=1")
		}
	}
}

// TestNormalizeAuditAction_AcceptsCodexNotifyDynamicSuffix exercises the
// dynamic-suffix family `codex.notify.<sanitized-type>`. The audit schema
// permits these via a regex (^codex\.notify\.[a-z0-9._-]{1,64}$) and the
// export tool MUST honour the same rule so a notify with an unusual but
// well-formed suffix (e.g. codex.notify.task-completed) is not silently
// downgraded to the generic "action" bucket.
func TestNormalizeAuditAction_AcceptsCodexNotifyDynamicSuffix(t *testing.T) {
	t.Parallel()
	cases := []string{
		"codex.notify.agent-turn-complete",
		"codex.notify.task-completed",
		"codex.notify.tool_invoked",
		"codex.notify.foo.bar.baz",
	}
	for _, s := range cases {
		got, _ := normalizeAuditAction(s, "")
		if got != s {
			t.Errorf("normalizeAuditAction(%q) = %q, want %q (codex.notify dynamic-suffix not preserved)", s, got, s)
		}
	}
}

// TestNormalizeAuditAction_RewritesUnknownActions confirms the fallback
// path still works: a genuinely unknown action (typo, attacker injection,
// old code path) is rewritten to "action" with `legacy_action=<orig>`
// prepended to the details blob. This is the original intent of the
// helper; the F3 fix narrowed the trigger set but did not remove the
// safety rewrite.
func TestNormalizeAuditAction_RewritesUnknownActions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in            string
		details       string
		wantAction    string
		wantHasPrefix string
	}{
		{"definitely-not-a-real-action", "x=1", "action", "legacy_action=definitely-not-a-real-action"},
		{"capital-letters-NOT-allowed", "", "action", "legacy_action=capital-letters-NOT-allowed"},
		// codex.notify suffix with disallowed chars is NOT honoured.
		{"codex.notify.HAS-CAPS", "", "action", "legacy_action=codex.notify.HAS-CAPS"},
	}
	for _, tc := range cases {
		gotAction, gotDetails := normalizeAuditAction(tc.in, tc.details)
		if gotAction != tc.wantAction {
			t.Errorf("normalizeAuditAction(%q) action=%q, want %q", tc.in, gotAction, tc.wantAction)
		}
		if !strings.HasPrefix(gotDetails, tc.wantHasPrefix) {
			t.Errorf("normalizeAuditAction(%q) details=%q, want prefix %q", tc.in, gotDetails, tc.wantHasPrefix)
		}
	}
}

// TestIsKnownAuditAction_DelegatesToAuditPackage asserts that the helper
// stays a thin wrapper around audit.IsKnownAction + audit.IsKnownActionPrefix.
// If a future change re-introduces a local map this test will fail because
// it will diverge from the canonical registry the moment any new action is
// added on the audit side.
func TestIsKnownAuditAction_DelegatesToAuditPackage(t *testing.T) {
	t.Parallel()
	for _, a := range audit.AllActions() {
		if !isKnownAuditAction(string(a)) {
			t.Errorf("isKnownAuditAction(%q) = false, want true (drift from internal/audit/actions.go)", a)
		}
	}
	if isKnownAuditAction("not-a-real-action") {
		t.Errorf("isKnownAuditAction accepted unknown action; want false")
	}
}

// TestAuditEventConnector covers the attribution precedence: structured
// payload first (authoritative), then a connector= token in details, then "".
func TestAuditEventConnector(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		details    string
		structured string
		want       string
	}{
		{"structured wins", `connector=codex`, `{"connector":"ClaudeCode"}`, "claudecode"},
		{"details fallback", `result=ok connector=Codex would_block=false`, ``, "codex"},
		{"structured only", ``, `{"connector":"antigravity"}`, "antigravity"},
		{"none", `result=ok would_block=false`, `{"event":"PreToolUse"}`, ""},
		{"malformed structured falls back to details", `connector=codex`, `{not json`, "codex"},
	}
	for _, tc := range cases {
		if got := auditEventConnector(tc.details, tc.structured); got != tc.want {
			t.Errorf("%s: auditEventConnector(%q,%q)=%q want %q", tc.name, tc.details, tc.structured, got, tc.want)
		}
	}
}

// TestRunAuditExport_ConnectorFilter writes a tiny audit DB with rows from
// two connectors plus one unattributed row, then asserts --connector exports
// only the matching connector's rows.
func TestRunAuditExport_ConnectorFilter(t *testing.T) {
	dir := t.TempDir()
	dbPath := dir + "/audit.db"
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE audit_events (
		id TEXT, timestamp TEXT, action TEXT, target TEXT, actor TEXT,
		details TEXT, structured_json TEXT, severity TEXT, run_id TEXT,
		session_id TEXT, trace_id TEXT, agent_id TEXT, agent_name TEXT,
		agent_instance_id TEXT, sidecar_instance_id TEXT, schema_version INTEGER,
		content_hash TEXT, generation INTEGER, binary_version TEXT,
		destination_app TEXT, tool_name TEXT, tool_id TEXT, policy_id TEXT,
		connector TEXT)`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	insert := func(id, ts, details, structured, connector string) {
		if _, err := db.Exec(
			`INSERT INTO audit_events (id,timestamp,action,actor,details,structured_json,severity,schema_version,generation,connector)
			 VALUES (?,?,?,?,?,?,?,?,?,?)`,
			id, ts, string(audit.ActionConnectorHook), "defenseclaw", details, structured, "INFO", 7, 0,
			sqlNullableConnector(connector),
		); err != nil {
			t.Fatalf("insert %s: %v", id, err)
		}
	}
	// Row 1 uses the dedicated connector column (authoritative). Row 2 is a
	// non-matching connector. Row 3 leaves the column NULL to prove the
	// structured/details fallback still resolves to codex.
	insert("11111111-1111-1111-1111-111111111111", "2026-05-19T12:00:00Z", `connector=codex`, `{"connector":"codex"}`, "codex")
	insert("22222222-2222-2222-2222-222222222222", "2026-05-19T12:00:01Z", `connector=claudecode`, `{"connector":"claudecode"}`, "claudecode")
	insert("33333333-3333-3333-3333-333333333333", "2026-05-19T12:00:02Z", `connector=codex`, `{"connector":"codex"}`, "")
	db.Close()

	// Drive runAuditExport via its package-level state.
	prevCfg := cfg
	prevOut, prevConn, prevLimit, prevAct := auditExportOut, auditExportConnector, auditExportLimit, auditExportIncludeActivity
	t.Cleanup(func() {
		cfg = prevCfg
		auditExportOut, auditExportConnector, auditExportLimit, auditExportIncludeActivity = prevOut, prevConn, prevLimit, prevAct
	})

	outPath := dir + "/out.jsonl"
	cfg = &config.Config{AuditDB: dbPath}
	auditExportOut = outPath
	auditExportConnector = "codex"
	auditExportLimit = 0
	auditExportIncludeActivity = false

	if err := runAuditExport(nil, nil); err != nil {
		t.Fatalf("runAuditExport: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read out: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2 (codex rows only):\n%s", len(lines), raw)
	}
	for _, ln := range lines {
		var ev map[string]any
		if err := json.Unmarshal([]byte(ln), &ev); err != nil {
			t.Fatalf("line not JSON: %v\n%s", err, ln)
		}
		s, _ := ev["structured"].(map[string]any)
		if s == nil || s["connector"] != "codex" {
			t.Fatalf("non-codex row leaked through filter: %s", ln)
		}
	}

	// GAP-1398: a second export to the same file names the way out, and
	// --force overwrites it.
	err = runAuditExport(nil, nil)
	if err == nil || !strings.Contains(err.Error(), "already exists; pass --force") {
		t.Fatalf("second export error = %v, want an 'already exists; pass --force' hint", err)
	}
	prevForce := auditExportForce
	t.Cleanup(func() { auditExportForce = prevForce })
	auditExportForce = true
	if err := runAuditExport(nil, nil); err != nil {
		t.Fatalf("runAuditExport --force: %v", err)
	}
	if raw2, _ := os.ReadFile(outPath); string(raw2) != string(raw) {
		t.Fatalf("--force output differs:\n%s\nvs\n%s", raw2, raw)
	}

	// GAP-0126: --db reads a database by path with no configuration, the
	// way the other install's audit log is read after a rollback.
	prevDB := auditExportDB
	t.Cleanup(func() { auditExportDB = prevDB })
	cfg = nil
	auditExportDB = dbPath
	auditExportConnector = ""
	auditExportOut = dir + "/other-window.jsonl"
	if err := runAuditExport(nil, nil); err != nil {
		t.Fatalf("runAuditExport --db: %v", err)
	}
	if other, _ := os.ReadFile(auditExportOut); len(strings.Split(strings.TrimSpace(string(other)), "\n")) != 3 {
		t.Fatalf("--db export rows:\n%s", other)
	}
	auditExportDB = dir + "/missing.db"
	if err := runAuditExport(nil, nil); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("--db with a missing file error = %v", err)
	}
}

func TestLineCountWriterCountsLines(t *testing.T) {
	var buf strings.Builder
	lc := &lineCountWriter{w: &buf}
	_, _ = lc.Write([]byte("a\nb\n"))
	_, _ = lc.Write([]byte("c\n"))
	if lc.lines != 3 {
		t.Fatalf("lines = %d, want 3", lc.lines)
	}
}

// sqlNullableConnector maps an empty connector to a SQL NULL so test rows
// can exercise the column-absent fallback path.
func sqlNullableConnector(c string) any {
	if c == "" {
		return nil
	}
	return c
}

func TestBuildAuditEventLineIncludesStructuredPayload(t *testing.T) {
	line, err := buildAuditEventLine(
		"00000000-0000-0000-0000-000000000001",
		"2026-05-19T12:00:00Z",
		string(audit.ActionConnectorHook),
		"PreToolUse",
		`connector=codex result=ok details_json="{\"schema\":\"defenseclaw.hook.v1\"}"`,
		"INFO",
		"run-1",
		`{"schema":"defenseclaw.hook.v1","connector":"codex","event":"PreToolUse","result":"ok","would_block":false}`,
		"session-1",
		"trace-1",
		"defenseclaw",
		"agent-1",
		"codex",
		"instance-1",
		"sidecar-1",
		sql.NullInt64{Int64: 7, Valid: true},
		"hash-1",
		sql.NullInt64{Int64: 2, Valid: true},
		"0.0.0-test",
		"codex",
		"shell",
		"tool-1",
		"policy-1",
		"codex", "",
		version.Provenance{SchemaVersion: 7, ContentHash: "hash-1", Generation: 2, BinaryVersion: "0.0.0-test"},
	)
	if err != nil {
		t.Fatalf("buildAuditEventLine: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(line, &got); err != nil {
		t.Fatalf("export line is not JSON: %v\n%s", err, string(line))
	}
	if got["connector"] != "codex" {
		t.Fatalf("top-level connector = %#v, want \"codex\"", got["connector"])
	}
	structured, ok := got["structured"].(map[string]any)
	if !ok {
		t.Fatalf("structured missing or wrong type: %#v", got["structured"])
	}
	if structured["schema"] != "defenseclaw.hook.v1" || structured["connector"] != "codex" {
		t.Fatalf("structured payload mismatch: %#v", structured)
	}
}

// managedAuditTestDatabase creates an initialized audit store with one row
// and returns its path.
func managedAuditTestDatabase(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.db")
	store, err := audit.NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := store.LogEvent(audit.Event{Action: "scan", Target: "/tmp/skill", Severity: "INFO", Details: "connector=codex"}); err != nil {
		t.Fatalf("LogEvent: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// On a standalone host the audit commands open the gateway service's store
// read-only after its ownership check, instead of refusing it as an
// untrusted owner or migrating it beside the running gateway.
func TestManagedAuditStoreOpensReadOnly(t *testing.T) {
	path := managedAuditTestDatabase(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	restore := managedAuditStoreTrustCheck
	t.Cleanup(func() { managedAuditStoreTrustCheck = restore })
	var checked string
	managedAuditStoreTrustCheck = func(candidate string) error {
		checked = candidate
		return nil
	}

	store, err := openManagedAuditStoreReadOnly(path)
	if err != nil {
		t.Fatalf("openManagedAuditStoreReadOnly: %v", err)
	}
	if checked != path {
		t.Fatalf("trust check saw %q, want %q", checked, path)
	}
	if err := store.LogEvent(audit.Event{Action: "scan", Target: "/tmp/other", Severity: "INFO"}); err == nil {
		t.Fatal("the managed audit store accepted a write")
	}
	_ = store.Close()

	previousConfig := cfg
	previousOut, previousConnector, previousLimit, previousActivity := auditExportOut, auditExportConnector, auditExportLimit, auditExportIncludeActivity
	t.Cleanup(func() {
		cfg = previousConfig
		auditExportOut, auditExportConnector, auditExportLimit, auditExportIncludeActivity = previousOut, previousConnector, previousLimit, previousActivity
	})
	cfg = &config.Config{AuditDB: path}
	auditExportOut = filepath.Join(t.TempDir(), "out.jsonl")
	auditExportConnector, auditExportLimit, auditExportIncludeActivity = "", 0, false
	if err := runAuditExport(nil, nil); err != nil {
		t.Fatalf("runAuditExport: %v", err)
	}
	exported, err := os.ReadFile(auditExportOut)
	if err != nil || !strings.Contains(string(exported), `"action":"scan"`) {
		t.Fatalf("export = %q, %v; want the stored row", exported, err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the read-only review changed the managed audit database")
	}

	managedAuditStoreTrustCheck = func(string) error { return errors.New("owner uid 1000 is not trusted") }
	if _, err := openManagedAuditStoreReadOnly(path); err == nil || !strings.Contains(err.Error(), "managed audit store") {
		t.Fatalf("an untrusted managed audit store opened: %v", err)
	}
}

func TestManagedAuditStoreServiceAccount(t *testing.T) {
	t.Setenv(managed.WindowsServiceAccountEnv, "")
	if got := managedAuditStoreServiceAccount("linux"); got != "" {
		t.Fatalf("linux service account = %q, want empty", got)
	}
	if got := managedAuditStoreServiceAccount("darwin"); got != "" {
		t.Fatalf("darwin service account = %q, want empty", got)
	}
	wantDefault := `NT SERVICE\` + managed.StandaloneWindowsGatewaySvc
	if got := managedAuditStoreServiceAccount("windows"); got != wantDefault {
		t.Fatalf("windows default service account = %q, want %q", got, wantDefault)
	}
	t.Setenv(managed.WindowsServiceAccountEnv, `NT SERVICE\CustomGateway`)
	if got := managedAuditStoreServiceAccount("windows"); got != `NT SERVICE\CustomGateway` {
		t.Fatalf("windows pinned service account = %q, want NT SERVICE\\CustomGateway", got)
	}
}

// GAP-2203: a v8 runtime record keeps the action of its telemetry family
// (telemetry-destination, circuit_breaker_open, config.change.applied, and
// the llm_prompt, lifecycle and correlation rows of GAP-2220);
// only legacy rows with an unregistered action are rewritten to "action".
func TestBuildAuditEventLineKeepsV8RecordAction(t *testing.T) {
	build := func(action, eventName string) map[string]any {
		t.Helper()
		line, err := buildAuditEventLine(
			"00000000-0000-0000-0000-000000000002", "2026-10-03T04:00:00Z", action,
			"otlp", "destination=otlp", "HIGH", "run-1", "",
			"", "", "gateway.destination_circuit",
			"", "", "", "",
			sql.NullInt64{Int64: 8, Valid: true}, "", sql.NullInt64{}, "",
			"", "", "", "",
			"", eventName,
			version.Provenance{SchemaVersion: 8},
		)
		if err != nil {
			t.Fatalf("buildAuditEventLine(%q, %q): %v", action, eventName, err)
		}
		var ev map[string]any
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	for action, eventName := range map[string]string{
		"circuit_breaker_open":  "subsystem.degraded",
		"telemetry-destination": "subsystem.degraded",
		"config.change.applied": "config.change.applied",
		// GAP-2220: OpenClaw event-router and correlation rows.
		"llm_prompt":                       "model.request",
		"llm_response":                     "model.response",
		"lifecycle":                        "agent.run.observed",
		"tool_invocation":                  "tool.invocation.requested",
		"correlation.relationship.changed": "correlation.relationship.changed",
	} {
		ev := build(action, eventName)
		if ev["action"] != action || ev["details"] != "destination=otlp" {
			t.Errorf("v8 record %q exported action=%v details=%v, want the action kept", action, ev["action"], ev["details"])
		}
	}
	if ev := build("config-update", "config.change.applied"); ev["action"] != "config.change.applied" {
		t.Errorf("canonical config change exported action=%v", ev["action"])
	}
	for _, eventName := range []string{"", "legacy.audit.action"} {
		ev := build("circuit_breaker_open", eventName)
		if ev["action"] != "action" || ev["details"] != "legacy_action=circuit_breaker_open | destination=otlp" {
			t.Errorf("legacy row (event_name %q) exported action=%v details=%v", eventName, ev["action"], ev["details"])
		}
	}
}
