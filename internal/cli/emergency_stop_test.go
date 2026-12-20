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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/audit"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/hookcli"
)

func runEmergencyStopCLI(t *testing.T, enterpriseOnly bool, args ...string) (string, error) {
	t.Helper()
	cmd := newEmergencyStopCommand(enterpriseOnly)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestEmergencyStopCLIOSSLifecycleDegradedStatusEventsAndResync(t *testing.T) {
	tmp := t.TempDir()
	savedSC, savedManaged, savedPriv, savedNow, savedOSS, savedGet, savedPoke :=
		emergencyStopSecureClientFn, emergencyStopManagedHostFn, emergencyStopPrivilegedFn,
		emergencyStopNowFn, emergencyStopOSSDataDirFn, emergencyStopGatewayGetFn, emergencyStopGatewayPokeFn
	t.Cleanup(func() {
		emergencyStopSecureClientFn = savedSC
		emergencyStopManagedHostFn = savedManaged
		emergencyStopPrivilegedFn = savedPriv
		emergencyStopNowFn = savedNow
		emergencyStopOSSDataDirFn = savedOSS
		emergencyStopGatewayGetFn = savedGet
		emergencyStopGatewayPokeFn = savedPoke
	})

	now := time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)
	emergencyStopSecureClientFn = func() bool { return false }
	emergencyStopManagedHostFn = func() bool { return false }
	emergencyStopPrivilegedFn = func() bool { return false }
	emergencyStopNowFn = func() time.Time { return now }
	emergencyStopOSSDataDirFn = func() (string, *config.Config, error) {
		return tmp, &config.Config{DataDir: tmp}, nil
	}
	var pokeCount int
	emergencyStopGatewayPokeFn = func(context.Context, bool, *config.Config) error {
		pokeCount++
		return nil
	}
	// Gateway unreachable -> degraded status view.
	emergencyStopGatewayGetFn = func(context.Context, bool, *config.Config, any) error {
		return errors.New("connection refused")
	}

	// 1. Engage connector-scoped deny stop.
	out, err := runEmergencyStopCLI(t, false, "engage", "--mode", "deny", "--connector", "claudecode", "--ttl", "30m", "--reason", "incident-123", "--id", "es-cli-1", "--json")
	if err != nil {
		t.Fatalf("engage failed: %v\n%s", err, out)
	}
	var engageRes emergencyStopActionOutput
	if err := json.Unmarshal([]byte(out), &engageRes); err != nil {
		t.Fatalf("decode engage json: %v\n%s", err, out)
	}
	if !engageRes.OK || engageRes.Epoch != 1 || engageRes.DirectiveID != "es-cli-1" || engageRes.ActiveCount != 1 || !engageRes.GatewayReloaded {
		t.Fatalf("unexpected engage result: %+v", engageRes)
	}
	if pokeCount != 1 {
		t.Fatalf("expected 1 gateway poke, got %d", pokeCount)
	}

	// 2. Degraded status --verbose --json when gateway unreachable.
	out, err = runEmergencyStopCLI(t, false, "status", "--verbose", "--json")
	if err != nil {
		t.Fatalf("status failed: %v\n%s", err, out)
	}
	var stRes emergencyStopStatusOutput
	if err := json.Unmarshal([]byte(out), &stRes); err != nil {
		t.Fatalf("decode status json: %v\n%s", err, out)
	}
	if !stRes.OK || !stRes.Engaged || !stRes.Degraded || stRes.GatewayReachable || stRes.ActiveCount != 1 || !stRes.LatchExisted {
		t.Fatalf("unexpected degraded status: %+v", stRes)
	}
	if len(stRes.Directives) != 1 || stRes.Directives[0].Directive.ID != "es-cli-1" {
		t.Fatalf("expected active directive es-cli-1, got %+v", stRes.Directives)
	}

	// 3. List command prints active directive.
	out, err = runEmergencyStopCLI(t, false, "list")
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if !strings.Contains(out, "es-cli-1") || !strings.Contains(out, "connectors=claudecode") {
		t.Fatalf("unexpected list output: %q", out)
	}

	// 4. Resync advances issuer floor (cannot lower).
	out, err = runEmergencyStopCLI(t, false, "resync", "--issuer", "signed-ops", "--accept-seq", "10", "--json")
	if err != nil {
		t.Fatalf("resync failed: %v\n%s", err, out)
	}
	if _, err := runEmergencyStopCLI(t, false, "resync", "--issuer", "signed-ops", "--accept-seq", "5", "--json"); err == nil {
		t.Fatal("expected resync lowering floor to fail")
	}

	// 5. Release by ID clears active stop & removes latch.
	out, err = runEmergencyStopCLI(t, false, "release", "--id", "es-cli-1", "--reason", "all clear", "--json")
	if err != nil {
		t.Fatalf("release failed: %v\n%s", err, out)
	}
	var relRes emergencyStopActionOutput
	if err := json.Unmarshal([]byte(out), &relRes); err != nil {
		t.Fatalf("decode release json: %v\n%s", err, out)
	}
	if !relRes.OK || relRes.ActiveCount != 0 || len(relRes.ReleasedIDs) != 1 || relRes.ReleasedIDs[0] != "es-cli-1" {
		t.Fatalf("unexpected release result: %+v", relRes)
	}

	// 6. Events reads emergency-stop-* audit rows from audit.db.
	auditDB := filepath.Join(tmp, "audit.db")
	st, err := audit.NewStore(auditDB)
	if err != nil {
		t.Fatalf("open audit store: %v", err)
	}
	if err := st.Init(); err != nil {
		t.Fatalf("init audit store: %v", err)
	}
	if err := st.LogEvent(audit.Event{
		Timestamp: now,
		Action:    string(audit.ActionEmergencyStopEngage),
		Severity:  "CRITICAL",
		Actor:     "gateway.emergency_stop",
		Target:    "es-cli-1",
		Details:   "engaged deny for claudecode",
	}); err != nil {
		t.Fatalf("log audit event: %v", err)
	}
	_ = st.Close()

	out, err = runEmergencyStopCLI(t, false, "events", "--limit", "10", "--json")
	if err != nil {
		t.Fatalf("events failed: %v\n%s", err, out)
	}
	var evRes emergencyStopEventsOutput
	if err := json.Unmarshal([]byte(out), &evRes); err != nil {
		t.Fatalf("decode events json: %v\n%s", err, out)
	}
	if !evRes.OK || len(evRes.Events) != 1 || evRes.Events[0].Action != string(audit.ActionEmergencyStopEngage) {
		t.Fatalf("unexpected events result: %+v", evRes)
	}
}

func TestEmergencyStopCLISecureClientAndManagedPrivilegeRefusals(t *testing.T) {
	savedSC, savedManaged, savedPriv, savedStore, savedGet, savedPoke :=
		emergencyStopSecureClientFn, emergencyStopManagedHostFn, emergencyStopPrivilegedFn,
		emergencyStopManagedStoreFn, emergencyStopGatewayGetFn, emergencyStopGatewayPokeFn
	t.Cleanup(func() {
		emergencyStopSecureClientFn = savedSC
		emergencyStopManagedHostFn = savedManaged
		emergencyStopPrivilegedFn = savedPriv
		emergencyStopManagedStoreFn = savedStore
		emergencyStopGatewayGetFn = savedGet
		emergencyStopGatewayPokeFn = savedPoke
	})

	// Enterprise command must be annotated SecureClientAbsentAnnotation.
	entCmd := newEmergencyStopCommand(true)
	if entCmd.Annotations[hookcli.SecureClientAbsentAnnotation] != "true" {
		t.Fatal("enterprise emergency-stop missing SecureClientAbsentAnnotation")
	}

	// Secure Client host refuses every verb with not_supported_secure_client.
	emergencyStopSecureClientFn = func() bool { return true }
	if _, err := runEmergencyStopCLI(t, false, "engage", "--mode", "deny"); err == nil || !strings.Contains(err.Error(), "not_supported_secure_client") {
		t.Fatalf("expected not_supported_secure_client on OSS cmd, got %v", err)
	}
	if _, err := runEmergencyStopCLI(t, true, "status"); err == nil || !strings.Contains(err.Error(), "not_supported_secure_client") {
		t.Fatalf("expected not_supported_secure_client on enterprise cmd, got %v", err)
	}

	// Non-admin on managed host refuses mutating commands.
	emergencyStopSecureClientFn = func() bool { return false }
	emergencyStopManagedHostFn = func() bool { return true }
	emergencyStopPrivilegedFn = func() bool { return false }
	if _, err := runEmergencyStopCLI(t, false, "engage", "--mode", "deny"); err == nil || !strings.Contains(err.Error(), "administrator") {
		t.Fatalf("expected administrator refusal for standard user on managed host, got %v", err)
	}
	if _, err := runEmergencyStopCLI(t, true, "engage", "--mode", "deny"); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("expected privilege refusal on enterprise command, got %v", err)
	}

	// Admin on managed host succeeds using managed store seam.
	tmp := t.TempDir()
	emergencyStopPrivilegedFn = func() bool { return true }
	emergencyStopManagedStoreFn = func() (emergencystop.Store, string, error) {
		return emergencystop.NewFileStore(emergencystop.FileStoreOptions{
			Layout: emergencystop.OSSLayout(tmp),
		}), filepath.Join(tmp, "audit.db"), nil
	}
	emergencyStopGatewayPokeFn = func(context.Context, bool, *config.Config) error { return nil }
	emergencyStopGatewayGetFn = func(context.Context, bool, *config.Config, any) error { return errors.New("offline") }
	if _, err := runEmergencyStopCLI(t, true, "engage", "--mode", "halt", "--reason", "managed-test"); err != nil {
		t.Fatalf("privileged enterprise engage failed: %v", err)
	}
}

func TestEmergencyStopManagedEventsUsesReadOnlyTrustedStore(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "audit.db")
	st, err := audit.NewStore(dbPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := st.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := st.LogEvent(audit.Event{
		ID:        "evt-es-1",
		Timestamp: time.Now().UTC(),
		Action:    string(audit.ActionEmergencyStopEngage),
		Target:    "emergency-stop",
		Actor:     "gateway.emergency_stop",
		Details:   `action=engage epoch=1 directive_id=es-1 mode=deny reason="cert"`,
		Severity:  "HIGH",
	}); err != nil {
		t.Fatalf("LogEvent: %v", err)
	}
	_ = st.Close()

	prevCheck := managedAuditStoreTrustCheck
	t.Cleanup(func() { managedAuditStoreTrustCheck = prevCheck })
	checked := ""
	managedAuditStoreTrustCheck = func(p string) error {
		checked = p
		return nil
	}

	events, err := loadEmergencyStopAuditEvents(dbPath, true, 10)
	if err != nil {
		t.Fatalf("loadEmergencyStopAuditEvents(managed=true): %v", err)
	}
	if checked != dbPath {
		t.Fatalf("managedAuditStoreTrustCheck called with %q, want %q", checked, dbPath)
	}
	if len(events) != 1 || events[0].Action != string(audit.ActionEmergencyStopEngage) {
		t.Fatalf("unexpected events: %+v", events)
	}
}
