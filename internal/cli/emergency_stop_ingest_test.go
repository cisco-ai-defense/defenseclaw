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
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

var ingestTestNow = time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC)

type ingestTestEnv struct {
	tmp         string
	store       *emergencystop.FileStore
	layout      emergencystop.Layout
	anchorsPath string
	engagePriv  ed25519.PrivateKey
	releasePriv ed25519.PrivateKey
	pokes       int
	// cfg is the config.yaml the ingest verb sees when the managed loader
	// finds none (the test machine): signed_inbox on.
	cfg *config.Config
}

// setupEmergencyStopIngestTest pins every seam the ingest verb reads to a
// managed, privileged, non-Secure-Client host with a temp store and a temp
// trust anchor file holding an engage-only and a release-only key.
func setupEmergencyStopIngestTest(t *testing.T) *ingestTestEnv {
	t.Helper()
	savedSC, savedManaged, savedPriv, savedStore, savedPoke, savedNow, savedAnchors, savedTrust, savedPin :=
		emergencyStopSecureClientFn, emergencyStopManagedHostFn, emergencyStopPrivilegedFn,
		emergencyStopManagedStoreFn, emergencyStopGatewayPokeFn, emergencyStopNowFn,
		emergencyStopAnchorsPathFn, emergencyStopAnchorsTrustFn, enterpriseDiscoveryPinManagedEnv
	savedInboxTrust, savedIngestCtx := emergencyStopInboxTrustFn, emergencyStopIngestContextFn
	t.Cleanup(func() {
		emergencyStopInboxTrustFn = savedInboxTrust
		emergencyStopIngestContextFn = savedIngestCtx
		emergencyStopSecureClientFn = savedSC
		emergencyStopManagedHostFn = savedManaged
		emergencyStopPrivilegedFn = savedPriv
		emergencyStopManagedStoreFn = savedStore
		emergencyStopGatewayPokeFn = savedPoke
		emergencyStopNowFn = savedNow
		emergencyStopAnchorsPathFn = savedAnchors
		emergencyStopAnchorsTrustFn = savedTrust
		enterpriseDiscoveryPinManagedEnv = savedPin
	})

	env := &ingestTestEnv{tmp: t.TempDir(), cfg: &config.Config{}}
	env.cfg.EmergencyStop.SignedInbox = true
	env.layout = emergencystop.OSSLayout(env.tmp)
	env.store = emergencystop.NewFileStore(emergencystop.FileStoreOptions{Layout: env.layout})

	engagePub, engagePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	releasePub, releasePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	env.engagePriv, env.releasePriv = engagePriv, releasePriv
	key := func(id string, pub ed25519.PublicKey, purpose string) emergencystop.SignedAnchorKey {
		pk, kerr := emergencystop.EncodeAnchorPublicKey(pub)
		if kerr != nil {
			t.Fatal(kerr)
		}
		return emergencystop.SignedAnchorKey{
			KeyID: id, Alg: emergencystop.SigAlgEd25519, PublicKey: pk,
			Purposes: []string{purpose}, Issuers: []string{"soc"},
			NotBefore: "2026-01-01T00:00:00Z", NotAfter: "2027-12-31T00:00:00Z",
			Status: emergencystop.KeyStatusActive,
		}
	}
	raw, err := json.MarshalIndent(emergencystop.SignedAnchors{
		Schema: emergencystop.SignedAnchorsSchema,
		Keys: []emergencystop.SignedAnchorKey{
			key("soc-engage", engagePub, emergencystop.KeyPurposeEngage),
			key("soc-release", releasePub, emergencystop.KeyPurposeRelease),
		},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	env.anchorsPath = filepath.Join(env.tmp, "trust", emergencystop.SignedAnchorsFileName)
	writeIngestTestFile(t, env.anchorsPath, raw)

	emergencyStopSecureClientFn = func() bool { return false }
	emergencyStopManagedHostFn = func() bool { return true }
	emergencyStopPrivilegedFn = func() bool { return true }
	emergencyStopManagedStoreFn = func() (emergencystop.Store, string, error) {
		return env.store, filepath.Join(env.tmp, "audit.db"), nil
	}
	emergencyStopGatewayPokeFn = func(context.Context, bool, *config.Config) error {
		env.pokes++
		return nil
	}
	emergencyStopNowFn = func() time.Time { return ingestTestNow }
	emergencyStopAnchorsPathFn = func() (string, error) { return env.anchorsPath, nil }
	emergencyStopAnchorsTrustFn = func(string, string) error { return nil }
	// The temp inbox is owned by the test account, not root.
	emergencyStopInboxTrustFn = func(string, string) error { return nil }
	// No managed config on the test machine: the managed loader returns nil,
	// so the verb sees env.cfg (signed_inbox on) instead. Tests that need
	// the unreadable-config path restore resolveEmergencyStopContext.
	enterpriseDiscoveryPinManagedEnv = func() error { return errors.New("test: no managed deployment") }
	emergencyStopIngestContextFn = func(enterpriseOnly, mutating, allowStandardUserStatus bool) (*emergencyStopContext, error) {
		ectx, err := resolveEmergencyStopContext(enterpriseOnly, mutating, allowStandardUserStatus)
		if err == nil && ectx != nil && ectx.cfg == nil {
			ectx.cfg = env.cfg
		}
		return ectx, err
	}
	return env
}

func writeIngestTestFile(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func ingestTestDirective(id string, action emergencystop.Action, seq, prev uint64, releaseIDs ...string) *emergencystop.Directive {
	p := prev
	d := &emergencystop.Directive{
		Schema:   emergencystop.DirectiveSchema,
		ID:       id,
		Issuer:   "soc",
		Seq:      seq,
		PrevSeq:  &p,
		Action:   action,
		NotAfter: ingestTestNow.Add(time.Hour).Format(time.RFC3339),
		Reason:   "signed ingest test",
	}
	if action == emergencystop.ActionEngage {
		d.Mode = emergencystop.ModeDeny
		d.Scope = emergencystop.Scope{All: true}
	} else {
		d.ReleaseIDs = releaseIDs
	}
	return d
}

func signIngestTestDirective(t *testing.T, d *emergencystop.Directive, priv ed25519.PrivateKey, keyID string) []byte {
	t.Helper()
	raw, err := emergencystop.SignDirective(d, priv, keyID)
	if err != nil {
		t.Fatalf("sign %s: %v", d.ID, err)
	}
	return raw
}

func runEmergencyStopIngestCLI(t *testing.T, enterpriseOnly bool, args ...string) (string, error) {
	t.Helper()
	cmd := newEmergencyStopIngestCommand(enterpriseOnly)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func decodeIngestOutput(t *testing.T, out string) emergencyStopIngestOutput {
	t.Helper()
	var res emergencyStopIngestOutput
	// cobra appends "Error: ..." after the JSON on failure; decode the first value.
	if err := json.NewDecoder(strings.NewReader(out)).Decode(&res); err != nil {
		t.Fatalf("decode ingest json: %v\n%s", err, out)
	}
	return res
}

func TestEmergencyStopIngestInboxAndFileLifecycle(t *testing.T) {
	env := setupEmergencyStopIngestTest(t)

	// 1. A signed engage dropped in the inbox is applied and archived.
	writeIngestTestFile(t, filepath.Join(env.layout.InboxDir, "001-engage.json"),
		signIngestTestDirective(t, ingestTestDirective("es-ingest-1", emergencystop.ActionEngage, 1, 0), env.engagePriv, "soc-engage"))
	out, err := runEmergencyStopIngestCLI(t, true, "--inbox", "--json")
	if err != nil {
		t.Fatalf("ingest --inbox: %v\n%s", err, out)
	}
	res := decodeIngestOutput(t, out)
	if !res.OK || res.Source != "inbox" || res.Applied != 1 || res.Rejected != 0 || !res.GatewayReloaded ||
		len(res.Receipts) != 1 || res.Receipts[0].DirectiveID != "es-ingest-1" || res.AnchorsPath != env.anchorsPath {
		t.Fatalf("unexpected inbox result: %+v", res)
	}
	if env.pokes != 1 {
		t.Fatalf("expected one gateway poke, got %d", env.pokes)
	}
	if entries, _ := os.ReadDir(env.layout.InboxDir); len(entries) != 0 {
		t.Fatalf("inbox should be empty after the drain, got %d entries", len(entries))
	}
	if _, err := os.Stat(filepath.Join(env.layout.StateDir, emergencystop.InboxReceiptFileName)); err != nil {
		t.Fatalf("inbox-receipt.json missing: %v", err)
	}

	// 2. The engage-only key cannot release (key purpose separation).
	forged := filepath.Join(env.tmp, "forged-release.json")
	writeIngestTestFile(t, forged,
		signIngestTestDirective(t, ingestTestDirective("es-ingest-rel-x", emergencystop.ActionRelease, 2, 1, "es-ingest-1"), env.engagePriv, "soc-engage"))
	out, err = runEmergencyStopIngestCLI(t, true, "--file", forged, "--json")
	if err == nil {
		t.Fatalf("engage-only key release must be refused\n%s", out)
	}
	res = decodeIngestOutput(t, out)
	if res.OK || res.Code != emergencystop.ErrKeyPurpose.Error() || res.Rejected != 1 {
		t.Fatalf("unexpected forged release result: %+v", res)
	}

	// 3. The release key releases it from a file; the file is left in place.
	release := filepath.Join(env.tmp, "release.json")
	writeIngestTestFile(t, release,
		signIngestTestDirective(t, ingestTestDirective("es-ingest-rel-1", emergencystop.ActionRelease, 2, 1, "es-ingest-1"), env.releasePriv, "soc-release"))
	out, err = runEmergencyStopIngestCLI(t, true, "--file", release)
	if err != nil {
		t.Fatalf("ingest --file release: %v\n%s", err, out)
	}
	if !strings.Contains(out, "applied") || !strings.Contains(out, "es-ingest-rel-1") {
		t.Fatalf("unexpected text output: %q", out)
	}
	if _, err := os.Stat(release); err != nil {
		t.Fatalf("--file must not move the operator's file: %v", err)
	}
	st, _, err := env.store.LoadState()
	if err != nil || st.Floors["soc"] != 2 || len(st.ActiveDirectives) != 0 {
		t.Fatalf("unexpected state after release: err=%v %+v", err, st)
	}

	// 4. Replaying the release is refused.
	out, err = runEmergencyStopIngestCLI(t, true, "--file", release, "--json")
	if err == nil || decodeIngestOutput(t, out).Code != emergencystop.ErrReplay.Error() {
		t.Fatalf("replayed release must be refused with EMERGENCY_STOP_REPLAY, err=%v\n%s", err, out)
	}
}

func TestEmergencyStopIngestRefusals(t *testing.T) {
	env := setupEmergencyStopIngestTest(t)

	if _, err := runEmergencyStopIngestCLI(t, true); err == nil || !strings.Contains(err.Error(), "exactly one of --file or --inbox") {
		t.Fatalf("no source: got %v", err)
	}
	if _, err := runEmergencyStopIngestCLI(t, true, "--inbox", "--file", "x.json"); err == nil || !strings.Contains(err.Error(), "exactly one of --file or --inbox") {
		t.Fatalf("both sources: got %v", err)
	}

	emergencyStopSecureClientFn = func() bool { return true }
	if _, err := runEmergencyStopIngestCLI(t, true, "--inbox"); err == nil || !strings.Contains(err.Error(), "not_supported_secure_client") {
		t.Fatalf("Secure Client: want not_supported_secure_client, got %v", err)
	}
	emergencyStopSecureClientFn = func() bool { return false }

	emergencyStopPrivilegedFn = func() bool { return false }
	if _, err := runEmergencyStopIngestCLI(t, true, "--inbox"); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("unprivileged enterprise ingest: want privilege refusal, got %v", err)
	}
	if _, err := runEmergencyStopIngestCLI(t, false, "--inbox"); err == nil || !strings.Contains(err.Error(), "administrator") {
		t.Fatalf("standard user on managed host: want administrator refusal, got %v", err)
	}
	emergencyStopPrivilegedFn = func() bool { return true }

	emergencyStopManagedHostFn = func() bool { return false }
	emergencyStopOSSDataDirFnSaved := emergencyStopOSSDataDirFn
	t.Cleanup(func() { emergencyStopOSSDataDirFn = emergencyStopOSSDataDirFnSaved })
	emergencyStopOSSDataDirFn = func() (string, *config.Config, error) { return env.tmp, nil, nil }
	if _, err := runEmergencyStopIngestCLI(t, false, "--inbox"); err == nil || !strings.Contains(err.Error(), "not_supported_unmanaged") {
		t.Fatalf("per-user install: want not_supported_unmanaged, got %v", err)
	}
	emergencyStopManagedHostFn = func() bool { return true }

	// Missing trust anchors: --file fails, --inbox drains into rejected/.
	emergencyStopAnchorsPathFn = func() (string, error) { return filepath.Join(env.tmp, "absent.json"), nil }
	file := filepath.Join(env.layout.InboxDir, "001.json")
	writeIngestTestFile(t, file,
		signIngestTestDirective(t, ingestTestDirective("es-ingest-noanchor", emergencystop.ActionEngage, 1, 0), env.engagePriv, "soc-engage"))
	out, err := runEmergencyStopIngestCLI(t, true, "--file", file, "--json")
	if err == nil || decodeIngestOutput(t, out).Code != emergencystop.ErrAnchorsMissing.Error() {
		t.Fatalf("--file without anchors: want EMERGENCY_STOP_ANCHORS_MISSING, err=%v\n%s", err, out)
	}
	out, err = runEmergencyStopIngestCLI(t, true, "--inbox", "--json")
	if err != nil {
		t.Fatalf("--inbox without anchors should still drain: %v\n%s", err, out)
	}
	res := decodeIngestOutput(t, out)
	if res.Rejected != 1 || res.Applied != 0 || res.Code != emergencystop.ErrAnchorsMissing.Error() {
		t.Fatalf("unexpected anchorless drain: %+v", res)
	}
	if _, existed, _ := env.store.LoadState(); existed {
		t.Fatal("refused directives must not create state.json")
	}

	// An explicit --anchors overrides the default path.
	writeIngestTestFile(t, file,
		signIngestTestDirective(t, ingestTestDirective("es-ingest-flag", emergencystop.ActionEngage, 1, 0), env.engagePriv, "soc-engage"))
	if out, err := runEmergencyStopIngestCLI(t, true, "--file", file, "--anchors", env.anchorsPath); err != nil {
		t.Fatalf("--anchors override: %v\n%s", err, out)
	}
}

func TestEmergencyStopInboxRefusalHonorsSignedInboxSwitch(t *testing.T) {
	env := setupEmergencyStopIngestTest(t)
	anchorsErr := errors.New("anchors broken")

	// An unreadable or malformed config.yaml cannot confirm the opt-in
	// switch: the inbox fails closed, whatever the anchors say.
	for _, aerr := range []error{nil, anchorsErr} {
		err := emergencyStopInboxRefusal(nil, aerr)
		if !errors.Is(err, emergencystop.ErrSignedInboxDisabled) || !strings.Contains(err.Error(), "config.yaml could not be loaded") {
			t.Fatalf("no config (anchors err %v): want a fail-closed ErrSignedInboxDisabled, got %v", aerr, err)
		}
	}
	off := &config.Config{}
	if err := emergencyStopInboxRefusal(off, nil); !errors.Is(err, emergencystop.ErrSignedInboxDisabled) {
		t.Fatalf("signed_inbox false: want ErrSignedInboxDisabled, got %v", err)
	}
	on := &config.Config{}
	on.EmergencyStop.SignedInbox = true
	if err := emergencyStopInboxRefusal(on, nil); err != nil {
		t.Fatalf("signed_inbox true: want nil, got %v", err)
	}

	// With signed_inbox off, a dropped envelope is archived as refused and
	// never applied.
	writeIngestTestFile(t, filepath.Join(env.layout.InboxDir, "001.json"),
		signIngestTestDirective(t, ingestTestDirective("es-ingest-off", emergencystop.ActionEngage, 1, 0), env.engagePriv, "soc-engage"))
	ectx := &emergencyStopContext{managed: true, store: env.store, cfg: off, actor: "root"}
	out, err := runEmergencyStopIngest(context.Background(), ectx, "", true, "")
	if err != nil || out.Rejected != 1 || out.Applied != 0 || out.Code != emergencystop.ErrSignedInboxDisabled.Error() {
		t.Fatalf("disabled inbox drain: err=%v %+v", err, out)
	}
	if _, existed, _ := env.store.LoadState(); existed {
		t.Fatal("a disabled inbox must not create state.json")
	}
	rejected, _ := os.ReadDir(filepath.Join(env.layout.StateDir, emergencystop.InboxRejectedDirName))
	if len(rejected) != 2 {
		t.Fatalf("rejected/ should hold the envelope and its receipt, got %d entries", len(rejected))
	}
}

// An unreadable or malformed config.yaml must never open the signed inbox:
// the drain archives every entry as refused and applies nothing.
func TestEmergencyStopIngestInboxFailsClosedWhenConfigUnreadable(t *testing.T) {
	env := setupEmergencyStopIngestTest(t)
	// The real context resolver: the managed config loader fails on the test
	// machine (enterpriseDiscoveryPinManagedEnv errors), so cfg is nil.
	emergencyStopIngestContextFn = resolveEmergencyStopContext

	writeIngestTestFile(t, filepath.Join(env.layout.InboxDir, "001.json"),
		signIngestTestDirective(t, ingestTestDirective("es-ingest-nocfg", emergencystop.ActionEngage, 1, 0), env.engagePriv, "soc-engage"))
	out, err := runEmergencyStopIngestCLI(t, true, "--inbox", "--json")
	if err != nil {
		t.Fatalf("a refused drain is a handled outcome: %v\n%s", err, out)
	}
	res := decodeIngestOutput(t, out)
	if res.Applied != 0 || res.Rejected != 1 || res.Code != emergencystop.ErrSignedInboxDisabled.Error() {
		t.Fatalf("unreadable config must refuse the inbox: %+v", res)
	}
	if len(res.Receipts) != 1 || !strings.Contains(res.Receipts[0].Error, "config.yaml could not be loaded") {
		t.Fatalf("receipt must name the unreadable config: %+v", res.Receipts)
	}
	if _, existed, _ := env.store.LoadState(); existed {
		t.Fatal("a refused inbox must not create state.json")
	}
	if env.pokes != 0 {
		t.Fatalf("a refused inbox must not poke the gateway, got %d pokes", env.pokes)
	}

	// A malformed config surfaces the same way through runEmergencyStopIngest.
	writeIngestTestFile(t, filepath.Join(env.layout.InboxDir, "002.json"),
		signIngestTestDirective(t, ingestTestDirective("es-ingest-badcfg", emergencystop.ActionEngage, 1, 0), env.engagePriv, "soc-engage"))
	ectx := &emergencyStopContext{managed: true, store: env.store, cfg: nil, actor: "root"}
	direct, err := runEmergencyStopIngest(context.Background(), ectx, "", true, "")
	if err != nil || direct.Applied != 0 || direct.Rejected != 1 || direct.Code != emergencystop.ErrSignedInboxDisabled.Error() {
		t.Fatalf("nil config drain: err=%v %+v", err, direct)
	}
}

// The managed inbox drain checks the inbox folder before it reads an entry:
// one a standard user could write is refused and nothing is applied.
func TestEmergencyStopIngestInboxRejectsUntrustedFolder(t *testing.T) {
	env := setupEmergencyStopIngestTest(t)
	entry := filepath.Join(env.layout.InboxDir, "001.json")
	writeIngestTestFile(t, entry,
		signIngestTestDirective(t, ingestTestDirective("es-ingest-untrusted", emergencystop.ActionEngage, 1, 0), env.engagePriv, "soc-engage"))

	var checked []string
	emergencyStopInboxTrustFn = func(path, label string) error {
		checked = append(checked, path)
		return errors.New("owner uid 1000 is not trusted for " + label)
	}
	out, err := runEmergencyStopIngestCLI(t, true, "--inbox", "--json")
	if err == nil || !strings.Contains(err.Error(), "inbox trust check failed") {
		t.Fatalf("untrusted inbox: want a trust failure, err=%v\n%s", err, out)
	}
	if len(checked) != 1 || checked[0] != env.layout.InboxDir {
		t.Fatalf("trust check paths %v, want the inbox folder", checked)
	}
	if res := decodeIngestOutput(t, out); res.OK || res.Applied != 0 {
		t.Fatalf("untrusted inbox result %+v", res)
	}
	if _, statErr := os.Stat(entry); statErr != nil {
		t.Fatalf("an untrusted inbox must not be drained: %v", statErr)
	}
	if _, existed, _ := env.store.LoadState(); existed {
		t.Fatal("an untrusted inbox must not create state.json")
	}

	// The production check refuses a world-writable inbox folder.
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(env.layout.InboxDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := managed.ValidateTrustedRuntimeDir(env.layout.InboxDir, "emergency-stop inbox"); err == nil {
		t.Fatal("managed.ValidateTrustedRuntimeDir accepted a world-writable inbox")
	}
}

// The guardian routes only entries of the watched signed inbox to a drain.
func TestEmergencyStopInboxEventPath(t *testing.T) {
	inbox := filepath.Join(t.TempDir(), "emergency-stop", "inbox")
	if !emergencyStopInboxEventPath(filepath.Join(inbox, "001.json"), inbox) {
		t.Fatal("an inbox entry must route to the drain")
	}
	for _, name := range []string{
		filepath.Join(filepath.Dir(inbox), "state.json"),         // the state dir: the guardian kick
		filepath.Join(inbox, "nested", "001.json"),               // not an inbox entry
		filepath.Join(filepath.Dir(inbox), "inbox-receipt.json"), // the drain's own receipt
		"",
	} {
		if emergencyStopInboxEventPath(name, inbox) {
			t.Fatalf("%q must not route to the drain", name)
		}
	}
	if emergencyStopInboxEventPath(filepath.Join(inbox, "001.json"), "") {
		t.Fatal("no watched inbox (signed_inbox off) routes nothing")
	}
}
