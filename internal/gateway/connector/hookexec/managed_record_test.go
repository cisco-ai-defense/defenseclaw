// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/configs"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

type managedDecisionRecord struct {
	source, marker, line string
}

var managedRecorderTestMu sync.Mutex

// captureManagedHookDecisions replaces the durable recorder for one test and
// returns the records it received.
func captureManagedHookDecisions(t *testing.T) *[]managedDecisionRecord {
	t.Helper()
	managedRecorderTestMu.Lock()
	records := &[]managedDecisionRecord{}
	previous := managedHookDecisionRecorder
	managedHookDecisionRecorder = func(source, marker, line string) {
		*records = append(*records, managedDecisionRecord{source: source, marker: marker, line: line})
	}
	t.Cleanup(func() {
		managedHookDecisionRecorder = previous
		managedRecorderTestMu.Unlock()
	})
	return records
}

// requireQuietManagedStderr asserts a Secure Client failure's stderr:
// nothing, since it never blocks on a failure and its decision is in the
// durable record.
func requireQuietManagedStderr(t *testing.T, stderr string) {
	t.Helper()
	if stderr != "" {
		t.Fatalf("managed stderr = %q, want nothing", stderr)
	}
}

// requireManagedRecordReason asserts the durable records carry reason.
func requireManagedRecordReason(t *testing.T, records []managedDecisionRecord, reason string) {
	t.Helper()
	for _, record := range records {
		if strings.Contains(record.line, `reason="`+reason+`"`) {
			return
		}
	}
	t.Fatalf("durable records = %+v, want reason %q", records, reason)
}

func requireOneManagedRecord(t *testing.T, records []managedDecisionRecord, marker string, want ...string) {
	t.Helper()
	if len(records) != 1 {
		t.Fatalf("durable records = %+v, want exactly one", records)
	}
	record := records[0]
	if record.marker != marker || !strings.HasPrefix(record.line, marker+" ") {
		t.Fatalf("record marker = %q line = %q, want %q", record.marker, record.line, marker)
	}
	if record.source == "" {
		t.Fatalf("record has no event source: %+v", record)
	}
	for _, field := range want {
		if !strings.Contains(record.line, field) {
			t.Fatalf("record %q lacks %q", record.line, field)
		}
	}
	for _, secret := range []string{"private-payload-marker", "private-response-marker", "tkn", "authenticated-token"} {
		if strings.Contains(record.line, secret) {
			t.Fatalf("record leaked %q: %q", secret, record.line)
		}
	}
}

func runManagedResolverFailure(t *testing.T, reason, failMode string, strict bool) (int, string) {
	t.Helper()
	return runManagedResolverFailureFor(t, reason, failMode, strict, true)
}

// runManagedResolverFailureFor runs a managed resolver failure under the
// Secure Client profile (secureClient) or the standalone one.
func runManagedResolverFailureFor(t *testing.T, reason, failMode string, strict, secureClient bool) (int, string) {
	t.Helper()
	rt := ok(`{"action":"allow"}`)
	var out, errb bytes.Buffer
	home := t.TempDir()
	code := Run(context.Background(), Options{
		Connector:             "claudecode",
		Event:                 "PreToolUse",
		APIAddr:               "127.0.0.1:1",
		Home:                  home,
		HookDir:               filepath.Join(home, "hooks"),
		FailMode:              failMode,
		StrictAvailability:    strict,
		ManagedEnterprise:     true,
		SecureClient:          secureClient,
		ManagedRuntimeFailure: reason,
		Stdin:                 strings.NewReader(`{"tool_input":{"command":"private-payload-marker"}}`),
		Stdout:                &out,
		Stderr:                &errb,
		HTTPClient:            &http.Client{Transport: rt},
	})
	if rt.requests != 0 {
		t.Fatalf("gateway called %d times, want 0", rt.requests)
	}
	return code, errb.String()
}

// Drifted runtime state never fails a Secure Client hook closed, whatever
// its configured mode or strict availability, and every decision leaves one
// durable degraded record of the fail-open.
func TestManagedRuntimeDriftFollowsFailModeWithDurableRecord(t *testing.T) {
	for _, tc := range []struct {
		failMode     string
		strict       bool
		wantCode     int
		wantDecision string
	}{
		{failMode: "open", wantCode: 0, wantDecision: `decision="allow"`},
		{failMode: "closed", wantCode: 0, wantDecision: `decision="allow"`},
		{failMode: "open", strict: true, wantCode: 0, wantDecision: `decision="allow"`},
	} {
		t.Run(tc.failMode+"/strict="+map[bool]string{true: "1", false: "0"}[tc.strict], func(t *testing.T) {
			records := captureManagedHookDecisions(t)
			code, stderr := runManagedResolverFailure(t, ManagedRuntimeDriftReason, tc.failMode, tc.strict)
			if code != tc.wantCode {
				t.Fatalf("code = %d, want %d; stderr=%q", code, tc.wantCode, stderr)
			}
			requireOneManagedRecord(t, *records, managed.MarkerDegraded,
				`connector="claudecode"`,
				`event="PreToolUse"`,
				`reason="`+ManagedRuntimeDriftReason+`"`,
				`fail_mode="open"`,
				tc.wantDecision,
			)
			// The record is the warning: a managed fail-open prints nothing.
			requireQuietManagedStderr(t, stderr)
		})
	}
}

// The standalone profile keeps drifted runtime state closed in every fail
// mode, and still records the decision.
func TestManagedRuntimeDriftStaysClosedForStandalone(t *testing.T) {
	records := captureManagedHookDecisions(t)
	code, stderr := runManagedResolverFailureFor(t, ManagedRuntimeDriftReason, "open", false, false)
	if code != blockExit {
		t.Fatalf("code = %d, want %d; stderr=%q", code, blockExit, stderr)
	}
	requireOneManagedRecord(t, *records, managed.MarkerDegraded,
		`reason="`+ManagedRuntimeDriftReason+`"`,
		`fail_mode="closed"`,
		`decision="block"`,
	)
}

// A boundary resolver failure (invalid runtime state) does not fail a Secure
// Client hook closed either: the call is allowed and the boundary is recorded.
func TestManagedRuntimeBoundaryRecordedOpenForSecureClient(t *testing.T) {
	records := captureManagedHookDecisions(t)
	code, stderr := runManagedResolverFailure(t, managedRuntimeStateInvalidReason, "closed", true)
	if code != 0 {
		t.Fatalf("code = %d, want 0; stderr=%q", code, stderr)
	}
	// Still a boundary record, so the integrity failure stays visible.
	requireOneManagedRecord(t, *records, managed.MarkerBoundary,
		`reason="`+managedRuntimeStateInvalidReason+`"`,
		`fail_mode="open"`,
		`decision="allow"`,
	)
}

// The standalone profile blocks a boundary resolver failure under an open
// fail mode and records the boundary.
func TestManagedRuntimeBoundaryStaysClosedForStandalone(t *testing.T) {
	records := captureManagedHookDecisions(t)
	if code, stderr := runManagedResolverFailureFor(t, managedRuntimeStateInvalidReason, "open", false, false); code != blockExit {
		t.Fatalf("standalone code = %d, want %d; stderr=%q", code, blockExit, stderr)
	}
	requireOneManagedRecord(t, *records, managed.MarkerBoundary,
		`reason="`+managedRuntimeStateInvalidReason+`"`,
		`fail_mode="closed"`,
		`decision="block"`,
	)
}

// The disable sentinel and a missing Home stay closed for a managed hook.
func TestManagedSentinelAndMissingHomeStayClosedWithBoundaryRecord(t *testing.T) {
	for _, tc := range []struct {
		name   string
		home   func(t *testing.T) string
		reason string
	}{
		{name: "missing", home: func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") }, reason: managedRuntimeHomeMissingReason},
		{name: "disabled", home: func(t *testing.T) string {
			home := t.TempDir()
			writeTestFile(t, filepath.Join(home, ".disabled"), "")
			return home
		}, reason: managedRuntimeDisableSentinelReason},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := captureManagedHookDecisions(t)
			home := tc.home(t)
			token := "authenticated-token"
			rt := ok(`{"action":"allow"}`)
			code := Run(context.Background(), Options{
				Connector:                 "codex",
				APIAddr:                   "127.0.0.1:1",
				Home:                      home,
				HookDir:                   filepath.Join(home, "hooks"),
				FailMode:                  "open",
				ManagedEnterprise:         true,
				AuthenticatedManagedToken: &token,
				Stdin:                     strings.NewReader("{}"),
				Stdout:                    &bytes.Buffer{},
				Stderr:                    &bytes.Buffer{},
				HTTPClient:                &http.Client{Transport: rt},
			})
			if code != failClosedExit("codex") || rt.requests != 0 {
				t.Fatalf("code = %d requests = %d, want closed before contact", code, rt.requests)
			}
			requireOneManagedRecord(t, *records, managed.MarkerBoundary, `reason="`+tc.reason+`"`, `decision="block"`)
		})
	}
}

// A managed standalone hook under a closed fail mode blocks an oversized
// payload and records the boundary; an unmanaged hook under an open fail mode
// keeps following it and writes no platform record.
func TestOversizedPayloadManagedClosedModeBlocks(t *testing.T) {
	for _, managedHook := range []bool{true, false} {
		t.Run(map[bool]string{true: "managed", false: "unmanaged"}[managedHook], func(t *testing.T) {
			records := captureManagedHookDecisions(t)
			r := run(t, "codex", ok(`{"action":"allow"}`), func(opts *Options) {
				opts.FailMode = "open"
				if managedHook {
					opts.FailMode = "closed"
				}
				opts.MaxBody = 4
				// The managed standalone profile: a Secure Client hook
				// allows oversized input (TestSecureClientAvailabilityGapsFollowFailMode).
				opts.ManagedEnterprise = managedHook
				if managedHook {
					token := "authenticated-token"
					opts.AuthenticatedManagedToken = &token
				}
				// Over the fixed cap a managed hook always applies.
				opts.Stdin = strings.NewReader(`{"tool_input":"private-payload-marker` + strings.Repeat("x", int(defaultMaxBody)) + `"}`)
			})
			if r.rt.requests != 0 {
				t.Fatalf("oversized payload reached the gateway")
			}
			if !managedHook {
				if r.code != 0 || len(*records) != 0 {
					t.Fatalf("unmanaged oversized: code = %d records = %+v", r.code, *records)
				}
				return
			}
			// Codex gets its own block for the event (here PreToolUse) with
			// exit 0, never a bare exit it would treat as a hook failure.
			want := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"DefenseClaw hook payload too large"}}` + "\n"
			if r.code != 0 || r.stdout != want {
				t.Fatalf("managed oversized code = %d stdout = %q, want %q", r.code, r.stdout, want)
			}
			requireOneManagedRecord(t, *records, managed.MarkerBoundary,
				`reason="`+managedHookOversizedReason+`"`,
				`fail_mode="closed"`,
				`decision="block"`,
			)
		})
	}
}

// A 2xx body with neither an action nor a hook output is no verdict: a
// Secure Client hook follows its fail mode instead of reading it as an
// allow. Every other profile refuses it closed.
func TestHookEchoMissingActionAndOutputFollowsFailMode(t *testing.T) {
	for _, connector := range []string{"cursor", "copilot", "antigravity", "devin", "kiro"} {
		for _, mode := range []string{"open", "closed"} {
			t.Run(connector+"/"+mode, func(t *testing.T) {
				records := captureManagedHookDecisions(t)
				r := run(t, connector, ok(`{"verdict":"private-response-marker"}`), func(opts *Options) {
					opts.FailMode = mode
					opts.ManagedEnterprise = true
					opts.SecureClient = true
					token := "authenticated-token"
					opts.AuthenticatedManagedToken = &token
				})
				// The response failure and the fail-open warning go to the
				// durable record; the agent's stderr carries at most the
				// fixed block sentence.
				if strings.Contains(r.stderr, "missing action and hook output") ||
					strings.Contains(r.stderr, "WARNING hook fail-open") {
					t.Fatalf("stderr = %q carries the managed diagnostic", r.stderr)
				}
				requireManagedRecordReason(t, *records, "missing action and hook output in gateway response")
				sp, _ := specFor(connector)
				if sp.failOpenOnly {
					return
				}
				// A Secure Client hook never fails closed, in either mode.
				requireOneManagedRecord(t, *records, managed.MarkerDegraded, `category="response"`, `decision="allow"`)
			})
		}
	}
	// A valid action without a hook output stays a verdict.
	if r := run(t, "cursor", ok(`{"action":"allow"}`), func(opts *Options) {
		opts.FailMode = "closed"
		opts.SecureClient = true
	}); r.code != 0 || strings.Contains(r.stderr, "missing action") {
		t.Fatalf("cursor allow without hook_output: code = %d stdout = %q stderr = %q", r.code, r.stdout, r.stderr)
	}
	// Outside Secure Client the same body is refused closed in every mode.
	if r := run(t, "cursor", ok(`{"verdict":"private-response-marker"}`), nil); !strings.Contains(r.stderr, "invalid or missing action") ||
		strings.Contains(r.stderr, "WARNING hook fail-open") {
		t.Fatalf("per-user missing action: code = %d stdout = %q stderr = %q", r.code, r.stdout, r.stderr)
	}
}

// A refused credential is recorded as a boundary; the decision still follows
// the fail mode.
func TestManagedGatewayAuthFailureRecordsBoundary(t *testing.T) {
	for _, status := range []int{401, 403} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			records := captureManagedHookDecisions(t)
			r := run(t, "claudecode", &stubRT{status: status, body: "private-response-marker"}, func(opts *Options) {
				opts.FailMode = "open"
				opts.ManagedEnterprise = true
				opts.SecureClient = true
				token := "authenticated-token"
				opts.AuthenticatedManagedToken = &token
			})
			if r.code != 0 {
				t.Fatalf("code = %d, want the open fail mode", r.code)
			}
			requireOneManagedRecord(t, *records, managed.MarkerBoundary, `category="response"`, `decision="allow"`)
		})
	}
	records := captureManagedHookDecisions(t)
	if r := run(t, "claudecode", &stubRT{status: 500}, func(opts *Options) {
		opts.ManagedEnterprise = true
		opts.SecureClient = true
		token := "authenticated-token"
		opts.AuthenticatedManagedToken = &token
	}); r.code != 0 {
		t.Fatalf("5xx code = %d", r.code)
	}
	requireOneManagedRecord(t, *records, managed.MarkerDegraded, `reason="gateway returned HTTP 500"`)
}

// Unmanaged hooks keep their existing diagnostics and write no platform
// record.
func TestUnmanagedFailureWritesNoPlatformRecord(t *testing.T) {
	records := captureManagedHookDecisions(t)
	if r := run(t, "codex", &stubRT{status: 500}, nil); r.code != 0 {
		t.Fatalf("code = %d", r.code)
	}
	if len(*records) != 0 {
		t.Fatalf("unmanaged hook wrote platform records: %+v", *records)
	}
}

func TestManagedRecordEventFieldIsBounded(t *testing.T) {
	records := captureManagedHookDecisions(t)
	recordManagedHookDecision(
		Options{Event: strings.Repeat("e", 4096) + "\n" + `forged="1"`},
		spec{connector: "codex", hookName: "codex-hook"},
		ManagedRuntimeDriftReason, "transport", "open", false,
	)
	if len(*records) != 1 || len((*records)[0].line) > 1024 || strings.Contains((*records)[0].line, "\n") {
		t.Fatalf("unbounded or multi-line record: %+v", *records)
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// captureStandardLogger redirects the standard logger for one test.
func captureStandardLogger(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buffer bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&buffer)
	t.Cleanup(func() { log.SetOutput(previous) })
	return &buffer
}

// A Secure Client hook decision writes its durable record and nothing else:
// the process stderr and the standard logger (the process stderr in a hook)
// stay empty.
func TestManagedHookDecisionWritesNothingExtraToStderr(t *testing.T) {
	for _, tc := range []struct {
		name     string
		reason   string
		failMode string
	}{
		{name: "drift fail-open", reason: ManagedRuntimeDriftReason, failMode: "open"},
		{name: "drift fail-closed", reason: ManagedRuntimeDriftReason, failMode: "closed"},
		{name: "unregistered fail-open", reason: managedSIDUnregisteredReason, failMode: "open"},
		{name: "boundary", reason: managedRuntimeStateInvalidReason, failMode: "open"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := captureManagedHookDecisions(t)
			logged := captureStandardLogger(t)
			_, stderr := runManagedResolverFailure(t, tc.reason, tc.failMode, false)
			if len(*records) != 1 {
				t.Fatalf("durable records = %+v, want one", *records)
			}
			if logged.Len() != 0 {
				t.Fatalf("decision reached the standard logger: %q", logged.String())
			}
			requireQuietManagedStderr(t, stderr)
			for _, marker := range []string{managed.MarkerDegraded, managed.MarkerBoundary} {
				if strings.Contains(stderr, marker) {
					t.Fatalf("stderr carries the resilience record: %q", stderr)
				}
			}
		})
	}
}

// Once a hook entrypoint installs the sinks, resilience events and trust
// advisories raised by managed checks go to the durable recorder only.
func TestInstallManagedHookDiagnosticSinksKeepsManagedChecksOffStderr(t *testing.T) {
	records := captureManagedHookDecisions(t)
	logged := captureStandardLogger(t)
	previousResilience := managed.ReportResilienceEvent
	previousAdvisory := managed.ReportTrustAdvisory
	previousDrift := managed.ReportTrustDrift
	t.Cleanup(func() {
		managed.ReportResilienceEvent = previousResilience
		managed.ReportTrustAdvisory = previousAdvisory
		managed.ReportTrustDrift = previousDrift
		configs.SetOverlayReporter(nil)
		configs.SetIgnoreCustomProvidersPathEnv(false)
	})

	InstallManagedHookDiagnosticSinks()
	managed.EmitResilienceEvent(managed.MarkerAccept, map[string]string{"path": `C:\x`, "reason": "drift accepted"})
	managed.EmitTrustDriftAdvisory(`C:\y`, "managed runtime selector", "extra reader")
	if logged.Len() != 0 {
		t.Fatalf("managed check reached the standard logger: %q", logged.String())
	}
	if len(*records) != 2 ||
		!strings.HasPrefix((*records)[0].line, managed.MarkerAccept+" ") ||
		!strings.HasPrefix((*records)[1].line, managed.TrustDriftAdvisoryMarker+" ") {
		t.Fatalf("durable records = %+v", *records)
	}
	for _, record := range *records {
		if record.source != managedHookDecisionRecordDefaultSource {
			t.Fatalf("record source = %q", record.source)
		}
	}
}

// The hook's sinks also cover the provider overlay: an unreadable overlay is
// recorded durably, and the agent-inherited path override is not opened.
func TestInstallManagedHookDiagnosticSinksCoversProviderOverlay(t *testing.T) {
	records := captureManagedHookDecisions(t)
	t.Cleanup(func() {
		configs.SetOverlayReporter(nil)
		configs.SetIgnoreCustomProvidersPathEnv(false)
	})
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	overlayDir := filepath.Join(home, ".defenseclaw")
	if err := os.MkdirAll(overlayDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(overlayDir, "custom-providers.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEFENSECLAW_CUSTOM_PROVIDERS_PATH", `\\attacker.example\share\custom-providers.json`)

	InstallManagedHookDiagnosticSinks()
	if path := configs.CustomProvidersPath(); path != filepath.Join(overlayDir, "custom-providers.json") {
		t.Fatalf("CustomProvidersPath = %q, want the per-user overlay", path)
	}
	if _, err := configs.LoadProviders(); err != nil {
		t.Fatalf("LoadProviders: %v", err)
	}
	if len(*records) != 1 ||
		!strings.HasPrefix((*records)[0].line, managed.MarkerDegraded+" ") ||
		!strings.Contains((*records)[0].line, "provider_overlay") {
		t.Fatalf("durable records = %+v", *records)
	}
}

// Secure Client transport, response and payload failures print no
// diagnostics and never block, whatever the configured mode, so neither a
// transport error nor remediation advice reaches the agent. The unmanaged
// hook keeps its diagnostics.
func TestSecureClientFailurePathsWriteNothingAndAllow(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rt       *stubRT
		failMode string
		stdin    string
	}{
		{name: "unreachable/open", rt: &stubRT{err: errors.New("dial tcp: refused")}, failMode: "open"},
		{name: "unreachable/closed", rt: &stubRT{err: errors.New("dial tcp: refused")}, failMode: "closed"},
		{name: "auth/open", rt: &stubRT{status: 401}, failMode: "open"},
		{name: "auth/closed", rt: &stubRT{status: 403}, failMode: "closed"},
		{name: "invalid-json/open", rt: ok("not json"), failMode: "open"},
		{name: "oversized/open", rt: ok(`{"action":"allow"}`), failMode: "open", stdin: strings.Repeat("x", int(defaultMaxBody)+1)},
		{name: "oversized/closed", rt: ok(`{"action":"allow"}`), failMode: "closed", stdin: strings.Repeat("x", int(defaultMaxBody)+1)},
	} {
		for _, managedHook := range []bool{true, false} {
			t.Run(tc.name+"/managed="+map[bool]string{true: "1", false: "0"}[managedHook], func(t *testing.T) {
				captureManagedHookDecisions(t)
				r := run(t, "claudecode", tc.rt, func(opts *Options) {
					opts.FailMode = tc.failMode
					opts.ManagedEnterprise = managedHook
					opts.SecureClient = managedHook
					token := "authenticated-token"
					opts.AuthenticatedManagedToken = &token
					opts.Token = token
					if tc.stdin != "" {
						opts.Stdin = strings.NewReader(tc.stdin)
						opts.MaxBody = 8
					}
				})
				if managedHook {
					requireQuietManagedStderr(t, r.stderr)
					if r.code == blockExit {
						t.Fatalf("code = %d, want the Secure Client allow", r.code)
					}
					return
				}
				if !strings.HasPrefix(r.stderr, "defenseclaw: ") {
					t.Fatalf("unmanaged stderr = %q, want its diagnostic", r.stderr)
				}
			})
		}
	}
}
