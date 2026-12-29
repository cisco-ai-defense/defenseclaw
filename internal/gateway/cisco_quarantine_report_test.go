// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentquarantine"
	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/testenv"
	"github.com/google/uuid"
)

func TestAIDQuarantineReportRetriesAndDeduplicatesAcrossRestart(t *testing.T) {
	scope, files, token := aidQuarantineReportFixture(t)
	var requests [][]byte
	status := http.StatusServiceUnavailable
	client := &http.Client{Transport: ciscoRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodPost || req.URL.String() != scope.origin+aidQuarantineStatusPath ||
			req.Header.Get("Content-Type") != "application/json" || req.Header.Get("Authorization") != "Bearer "+token {
			t.Fatal("unexpected quarantine status request")
		}
		body, err := io.ReadAll(req.Body)
		checkAIDQuarantineReport(t, err)
		requests = append(requests, body)
		return &http.Response{StatusCode: status, Body: http.NoBody}, nil
	})}
	credential := func(_ context.Context, current aidQuarantineReportScope) (string, error) {
		if current != scope {
			t.Fatal("status used a different enrollment")
		}
		return token, nil
	}
	open := func() *aidQuarantineReportJournal {
		journal, err := newAIDQuarantineReportJournal(scope, files, credential, client)
		checkAIDQuarantineReport(t, err)
		return journal
	}
	observation := aidQuarantineObservation{
		SurfaceID: avcagentid.ProductSurfaceID(testAvcAgentCMID, "claudecode"), Enabled: true, Revision: 7,
		ObservedAt: time.Date(2026, 12, 24, 6, 30, 0, 0, time.UTC),
		Status:     aidQuarantinePartiallyApplied, LeverOutcomes: map[string]string{"projection": aidQuarantineApplied, "hooks": aidQuarantineUnknown},
	}
	journal := open()
	checkAIDQuarantineReport(t, journal.record(observation))
	testenv.AssertPrivateFile(t, filepath.Join(files.directory, aidQuarantineJournalName))
	checkAIDQuarantineReportError(t, journal.flush(t.Context()), "HTTP 503")
	if len(requests) != 1 {
		t.Fatalf("attempts = %d, want one", len(requests))
	}

	journal = open()
	status = http.StatusNoContent
	checkAIDQuarantineReport(t, journal.flush(t.Context()))
	if len(requests) != 2 || !bytes.Equal(requests[0], requests[1]) {
		t.Fatal("restart did not resend the same immutable result")
	}
	first := decodeAIDQuarantineResult(t, requests[0])
	if first.Sequence != 1 || !reflect.DeepEqual(first.aidQuarantineObservation, observation) {
		t.Fatal("first result differs from the supplied observation")
	}

	journal = open()
	observation.ObservedAt = observation.ObservedAt.Add(time.Minute)
	checkAIDQuarantineReport(t, journal.record(observation))
	checkAIDQuarantineReport(t, journal.flush(t.Context()))
	if len(requests) != 2 {
		t.Fatal("unchanged observation was reported again")
	}
	observation.Status = aidQuarantineApplied
	checkAIDQuarantineReportError(t, journal.record(observation), "invalid quarantine lever outcome")
	observation.LeverOutcomes["hooks"] = aidQuarantineApplied
	checkAIDQuarantineReport(t, journal.record(observation))
	checkAIDQuarantineReport(t, journal.flush(t.Context()))
	if len(requests) != 3 {
		t.Fatal("newly verified outcome was not reported")
	}
	updated := decodeAIDQuarantineResult(t, requests[2])
	if updated.Sequence != 2 || updated.ResultID == first.ResultID || !updated.ObservedAt.Equal(observation.ObservedAt) {
		t.Fatal("changed outcome did not create a new result with the observed time and higher sequence")
	}
	staleOutcome := observation
	staleOutcome.Status = aidQuarantineUnknown
	checkAIDQuarantineReportError(t, journal.record(staleOutcome), "newer observation time")
	staleOutcome.ObservedAt = first.ObservedAt
	checkAIDQuarantineReportError(t, journal.record(staleOutcome), "newer observation time")

	release := observation
	release.Enabled = false
	checkAIDQuarantineReportError(t, journal.record(release), "conflicts with its revision")
	release.Revision++
	checkAIDQuarantineReport(t, journal.record(release))
	checkAIDQuarantineReportError(t, journal.record(observation), "stale revision")
	checkAIDQuarantineReport(t, journal.flush(t.Context()))
	if len(requests) != 4 {
		t.Fatal("new release revision was not reported")
	}
	result := decodeAIDQuarantineResult(t, requests[3])
	if result.SurfaceID != release.SurfaceID || result.Revision != release.Revision ||
		result.Sequence != 1 || result.Enabled || !bytes.Contains(requests[3], []byte(`"enabled":false`)) {
		t.Fatal("release did not report the same target and revision with a new sequence and explicit enabled=false")
	}
}

func TestAIDQuarantineReportFlushesIndependentProducts(t *testing.T) {
	scope, files, token := aidQuarantineReportFixture(t)
	claude := avcagentid.ProductSurfaceID(testAvcAgentCMID, "claudecode")
	codex := avcagentid.ProductSurfaceID(testAvcAgentCMID, "codex")
	statuses := map[string]int{claude: http.StatusServiceUnavailable, codex: http.StatusNoContent}
	counts := make(map[string]int)
	client := &http.Client{Transport: ciscoRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(req.Body)
		checkAIDQuarantineReport(t, err)
		result := decodeAIDQuarantineResult(t, body)
		counts[result.SurfaceID]++
		return &http.Response{StatusCode: statuses[result.SurfaceID], Body: http.NoBody}, nil
	})}
	credential := func(context.Context, aidQuarantineReportScope) (string, error) { return token, nil }
	journal, err := newAIDQuarantineReportJournal(scope, files, credential, client)
	checkAIDQuarantineReport(t, err)
	for _, target := range []string{claude, codex} {
		checkAIDQuarantineReport(t, journal.record(aidQuarantineObservation{
			SurfaceID: target, Enabled: true, Revision: 1, ObservedAt: time.Now(), Status: aidQuarantineUnknown,
		}))
	}
	checkAIDQuarantineReportError(t, journal.flush(t.Context()), "HTTP 503")
	statuses[claude] = http.StatusNoContent
	checkAIDQuarantineReport(t, journal.flush(t.Context()))
	if counts[claude] != 2 || counts[codex] != 1 {
		t.Fatalf("attempts: Claude Code %d, Codex %d; want 2 and 1", counts[claude], counts[codex])
	}
}

func TestAIDQuarantineReportChecksBindingAndRefusesRedirect(t *testing.T) {
	scope, files, correctToken := aidQuarantineReportFixture(t)
	token := avcAgentToken(t, map[string]any{"UCID": "a-different-device"})
	requests := 0
	client := &http.Client{Transport: ciscoRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		if req.URL.String() != scope.origin+aidQuarantineStatusPath {
			t.Fatal("sent status to a different origin")
		}
		return &http.Response{StatusCode: http.StatusTemporaryRedirect, Body: http.NoBody,
			Header: http.Header{"Location": {"https://other.example.test/device/status"}}}, nil
	})}
	credential := func(context.Context, aidQuarantineReportScope) (string, error) { return token, nil }
	journal, err := newAIDQuarantineReportJournal(scope, files, credential, client)
	checkAIDQuarantineReport(t, err)
	observation := aidQuarantineObservation{
		SurfaceID: avcagentid.ProductSurfaceID(testAvcAgentCMID, "codex"), Enabled: true,
		Revision: 1, ObservedAt: time.Now(), Status: aidQuarantineUnknown,
	}
	checkAIDQuarantineReport(t, journal.record(observation))
	checkAIDQuarantineReportError(t, journal.flush(t.Context()), "different device binding")
	if requests != 0 {
		t.Fatal("sent a request with an unrelated device credential")
	}
	token = correctToken
	checkAIDQuarantineReportError(t, journal.flush(t.Context()), "HTTP 307")

	changed := scope
	changed.enrollment.TenantID = "another-tenant"
	_, err = newAIDQuarantineReportJournal(changed, files, credential, client)
	checkAIDQuarantineReportError(t, err, "enrollment binding")
	changed = scope
	changed.origin = "https://other." + strings.TrimPrefix(scope.origin, "https://")
	_, err = newAIDQuarantineReportJournal(changed, files, credential, client)
	checkAIDQuarantineReportError(t, err, "enrollment binding")
	changed.origin = "http://other.example.test"
	_, err = newAIDQuarantineReportJournal(changed, files, credential, client)
	checkAIDQuarantineReportError(t, err, "invalid quarantine report origin")
	changed.origin = "https://other.example.test"
	_, err = newAIDQuarantineReportJournal(changed, files, credential, client)
	checkAIDQuarantineReportError(t, err, "invalid quarantine report origin")

	files.validateFile = func(string) error { return errors.New("untrusted leaf") }
	_, err = newAIDQuarantineReportJournal(scope, files, credential, client)
	checkAIDQuarantineReportError(t, err, "untrusted leaf")
	if requests != 1 {
		t.Fatalf("sent %d requests; want only the one approved origin request", requests)
	}
}

func TestAIDQuarantineReportRejectsUnsafeOrCorruptJournal(t *testing.T) {
	scope, files, token := aidQuarantineReportFixture(t)
	credential := func(context.Context, aidQuarantineReportScope) (string, error) { return token, nil }
	path := filepath.Join(files.directory, aidQuarantineJournalName)
	checkAIDQuarantineReport(t, os.Mkdir(path, 0o700))
	_, err := newAIDQuarantineReportJournal(scope, files, credential, &http.Client{})
	if err == nil {
		t.Fatal("accepted a directory as the journal file")
	}
	checkAIDQuarantineReport(t, os.Remove(path))
	observation := aidQuarantineObservation{
		SurfaceID: avcagentid.ProductSurfaceID(testAvcAgentCMID, "codex"), Enabled: true,
		Revision: 1, ObservedAt: time.Now(), Status: aidQuarantineUnknown,
	}
	custom := files
	custom.protectFile = func(staged string) error {
		if staged == path || filepath.Dir(staged) != files.directory {
			t.Fatalf("unexpected staged journal path %q", staged)
		}
		return errors.New("private journal protection failed")
	}
	journal, err := newAIDQuarantineReportJournal(scope, custom, credential, &http.Client{})
	checkAIDQuarantineReport(t, err)
	checkAIDQuarantineReportError(t, journal.record(observation), "private journal protection failed")
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("journal was published before its protection succeeded")
	}

	journal, err = newAIDQuarantineReportJournal(scope, files, credential, &http.Client{})
	checkAIDQuarantineReport(t, err)
	checkAIDQuarantineReport(t, journal.record(observation))
	checkAIDQuarantineReport(t, os.WriteFile(path, []byte(`{"version":1}`), 0o600))
	checkAIDQuarantineReportError(t, journal.flush(t.Context()), "invalid quarantine report journal")
}

func aidQuarantineReportFixture(t *testing.T) (aidQuarantineReportScope, aidQuarantineReportFiles, string) {
	t.Helper()
	manager, _, _ := newAIDEndpointConfigManager(t)
	files := aidQuarantineReportFiles{
		directory:         testenv.PrivateTempDir(t),
		validateDirectory: safefile.ValidatePrivateDirectory,
		validateFile:      safefile.ValidatePrivateFile,
	}
	scope := aidQuarantineReportScope{
		origin:     manager.Current().CiscoAIDefense.Endpoint,
		enrollment: agentquarantine.Enrollment{TenantID: "verified-tenant", CMID: testAvcAgentCMID},
	}
	return scope, files, avcAgentToken(t, map[string]any{"UCID": testAvcAgentCMID})
}

func decodeAIDQuarantineResult(t *testing.T, body []byte) aidQuarantineResult {
	t.Helper()
	var report aidQuarantineStatusReport
	checkAIDQuarantineReport(t, json.Unmarshal(body, &report))
	if report.Type != "kill_switch_enforcement" {
		t.Fatalf("status type = %q", report.Type)
	}
	_, err := uuid.Parse(report.Enforcement.ResultID)
	checkAIDQuarantineReport(t, err)
	return report.Enforcement
}

func checkAIDQuarantineReport(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func checkAIDQuarantineReportError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want %q", err, want)
	}
}
