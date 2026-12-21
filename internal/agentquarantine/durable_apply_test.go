// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

func TestDirectiveApplyRetainsReleaseAndOtherProductAcrossRestart(t *testing.T) {
	enrollment := Enrollment{TenantID: "tenant", CMID: "endpoint1"}
	files := testApplyFiles(t)
	applier := reconciledTestApplier(t, files, enrollment)
	claude := testVerifiedDirective(enrollment, "claudecode", 1, true)
	codex := testVerifiedDirective(enrollment, "codex", 1, true)
	applyAndCheckReceipt(t, applier, enrollment, claude)
	applyAndCheckReceipt(t, applier, enrollment, codex)
	if got := readAppliedProjection(t, files); !got.ClaudeCode || !got.Codex {
		t.Fatalf("engaged projection = %+v", got)
	}

	release := testVerifiedDirective(enrollment, "claudecode", 2, false)
	applyAndCheckReceipt(t, applier, enrollment, release)
	restarted := reconciledTestApplier(t, files, enrollment)
	for _, invalid := range []Directive{
		claude,
		testVerifiedDirective(enrollment, "claudecode", 2, true),
		testVerifiedDirective(Enrollment{TenantID: enrollment.TenantID, CMID: "endpoint2"}, "claudecode", 3, true),
		testVerifiedDirective(Enrollment{TenantID: "different", CMID: enrollment.CMID}, "claudecode", 3, true),
	} {
		if receipt, err := restarted.ApplyVerified(invalid); err == nil || receipt != (DirectiveReceipt{}) {
			t.Fatalf("invalid update yielded %+v, %v", receipt, err)
		}
	}
	applyAndCheckReceipt(t, restarted, enrollment, release)
	if got := readAppliedProjection(t, files); got.ClaudeCode || !got.Codex || got.Cursor || got.Copilot {
		t.Fatalf("restarted projection = %+v", got)
	}
}

func TestDirectiveApplyReconcilesFailedPublicationBeforeReceipt(t *testing.T) {
	enrollment := Enrollment{TenantID: "tenant", CMID: "endpoint1"}
	files := testApplyFiles(t)
	applier := reconciledTestApplier(t, files, enrollment)
	engage := testVerifiedDirective(enrollment, "cursor", 1, true)
	applyAndCheckReceipt(t, applier, enrollment, engage)

	broken := files
	publicationFailure := errors.New("cannot set projection ownership")
	broken.protectProjection = func(string) error { return publicationFailure }
	release := testVerifiedDirective(enrollment, "cursor", 2, false)
	if receipt, err := openTestApplier(t, broken, enrollment).ApplyVerified(release); !errors.Is(err, publicationFailure) || receipt != (DirectiveReceipt{}) {
		t.Fatalf("partial apply returned %+v, %v", receipt, err)
	}
	if got := readAppliedProjection(t, files); !got.Cursor {
		t.Fatalf("failed publication changed the last verified projection: %+v", got)
	}

	restarted := openTestApplier(t, files, enrollment)
	if receipt, err := restarted.ApplyVerified(engage); err == nil || receipt != (DirectiveReceipt{}) {
		t.Fatalf("failed publication lost its persisted revision: %+v, %v", receipt, err)
	}
	if err := restarted.ReconcileVerified(); err != nil {
		t.Fatal(err)
	}
	if got := readAppliedProjection(t, files); got.Cursor {
		t.Fatalf("reconciliation did not publish release: %+v", got)
	}
	applyAndCheckReceipt(t, restarted, enrollment, release)
}

func TestDirectiveApplyRequiresMatchingReadback(t *testing.T) {
	enrollment := Enrollment{TenantID: "tenant", CMID: "endpoint1"}
	files := testApplyFiles(t)
	reconciledTestApplier(t, files, enrollment)
	readbackFailure := errors.New("projection rejected by installed ownership policy")
	broken := files
	broken.validateProjection = func(path string) error {
		if filepath.Base(path) == HookProjectionName {
			return readbackFailure
		}
		return files.validateProjection(path)
	}
	directive := testVerifiedDirective(enrollment, "copilot", 1, true)
	if receipt, err := openTestApplier(t, broken, enrollment).ApplyVerified(directive); !errors.Is(err, readbackFailure) || receipt != (DirectiveReceipt{}) {
		t.Fatalf("unverified readback returned %+v, %v", receipt, err)
	}
	applyAndCheckReceipt(t, openTestApplier(t, files, enrollment), enrollment, directive)
}

func TestDirectiveApplySerializesDuplicateAndSiblingUpdates(t *testing.T) {
	enrollment := Enrollment{TenantID: "tenant", CMID: "endpoint1"}
	files := testApplyFiles(t)
	applier := reconciledTestApplier(t, files, enrollment)
	codex := testVerifiedDirective(enrollment, "codex", 1, true)
	cursor := testVerifiedDirective(enrollment, "cursor", 1, true)
	commands := []Directive{codex, cursor, cursor, codex}
	var workers sync.WaitGroup
	for _, directive := range commands {
		workers.Go(func() {
			got, err := applier.ApplyVerified(directive)
			want := DirectiveReceipt{SurfaceID: directive.SurfaceID, Revision: directive.Revision, Engaged: directive.Engaged}
			if err != nil || got != want {
				t.Errorf("apply yielded %+v, %v, want %+v", got, err, want)
			}
		})
	}
	workers.Wait()
	if got := readAppliedProjection(t, files); !got.Codex || !got.Cursor || got.Copilot || got.ClaudeCode {
		t.Fatalf("concurrent projection = %+v", got)
	}
}

func TestDirectiveApplyReconcilesFirstEnrollmentToClearBeforeApply(t *testing.T) {
	enrollment := Enrollment{TenantID: "tenant", CMID: "endpoint1"}
	files := testApplyFiles(t)
	applier := openTestApplier(t, files, enrollment)
	engage := testVerifiedDirective(enrollment, "codex", 1, true)
	if receipt, err := applier.ApplyVerified(engage); err == nil || receipt != (DirectiveReceipt{}) {
		t.Fatalf("uninitialized apply returned %+v, %v", receipt, err)
	}
	if err := applier.ReconcileVerified(); err != nil {
		t.Fatal(err)
	}
	if got := readAppliedProjection(t, files); got != (HookProjection{Version: hookProjectionVersion}) {
		t.Fatalf("initial projection = %+v", got)
	}
	applyAndCheckReceipt(t, applier, enrollment, engage)
}

func TestDirectiveApplyRefusesInitializationOverProjectionWithoutRevisionState(t *testing.T) {
	enrollment := Enrollment{TenantID: "tenant", CMID: "endpoint1"}
	for _, fixture := range []struct {
		name string
		file string
		json string
	}{
		{"active legacy projection", LegacyHookProjectionName, `{"version":1,"claude_code":true,"codex":false}`},
		{"active current projection", HookProjectionName, `{"version":2,"claude_code":false,"codex":false,"cursor":true,"copilot":false}`},
		{"released current projection", HookProjectionName, `{"version":2,"claude_code":false,"codex":false,"cursor":false,"copilot":false}`},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			files := testApplyFiles(t)
			path := filepath.Join(files.projectionDir, fixture.file)
			if err := os.WriteFile(path, []byte(fixture.json), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := safefile.ProtectFile(path); err != nil {
				t.Fatal(err)
			}
			applier := openTestApplier(t, files, enrollment)
			if err := applier.ReconcileVerified(); !errors.Is(err, ErrQuarantineStateRecoveryRequired) {
				t.Fatalf("startup result = %v, want explicit recovery", err)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != fixture.json {
				t.Fatalf("startup changed existing projection: %s, %v", got, err)
			}
			if _, err := files.LoadState(); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("startup created private state: %v", err)
			}
			if fixture.file == LegacyHookProjectionName {
				if _, err := os.Lstat(filepath.Join(files.projectionDir, HookProjectionName)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("startup published a replacement for legacy projection: %v", err)
				}
			}
		})
	}
}

func TestDirectiveApplySwitchEnrollmentRepairsInterruptedClearAndRefusesOldWriter(t *testing.T) {
	previous := Enrollment{TenantID: "tenant1", CMID: "endpoint1"}
	current := Enrollment{TenantID: "tenant2", CMID: "endpoint2"}
	files := testApplyFiles(t)
	old := reconciledTestApplier(t, files, previous)
	oldEngage := testVerifiedDirective(previous, "codex", 4, true)
	applyAndCheckReceipt(t, old, previous, oldEngage)

	newApplier := openTestApplier(t, files, current)
	if err := newApplier.ReconcileVerified(); err == nil {
		t.Fatal("ordinary startup re-bound another enrollment's projection")
	}
	if err := newApplier.SwitchVerifiedEnrollment(Enrollment{TenantID: "unrelated", CMID: previous.CMID}); err == nil {
		t.Fatal("enrollment transition accepted the wrong predecessor")
	}
	if got := readAppliedProjection(t, files); !got.Codex {
		t.Fatalf("unverified transition changed the projection: %+v", got)
	}

	broken := files
	failure := errors.New("cannot publish the all-clear projection")
	broken.protectProjection = func(string) error { return failure }
	if err := openTestApplier(t, broken, current).SwitchVerifiedEnrollment(previous); !errors.Is(err, failure) {
		t.Fatalf("interrupted enrollment transition: %v", err)
	}
	if got := readAppliedProjection(t, files); !got.Codex {
		t.Fatalf("failed publication changed the previous projection: %+v", got)
	}
	newEngage := testVerifiedDirective(current, "copilot", 1, true)
	if receipt, err := newApplier.ApplyVerified(newEngage); err == nil || receipt != (DirectiveReceipt{}) {
		t.Fatalf("pending enrollment applied a directive: %+v, %v", receipt, err)
	}
	if receipt, err := old.ApplyVerified(oldEngage); err == nil || receipt != (DirectiveReceipt{}) {
		t.Fatalf("old enrollment re-published after the new binding was persisted: %+v, %v", receipt, err)
	}

	restarted := reconciledTestApplier(t, files, current)
	if got := readAppliedProjection(t, files); got != (HookProjection{Version: hookProjectionVersion}) {
		t.Fatalf("restarted enrollment did not clear the old projection: %+v", got)
	}
	if err := old.ReconcileVerified(); err == nil {
		t.Fatal("old enrollment could reconcile after the transition")
	}
	if receipt, err := restarted.ApplyVerified(oldEngage); err == nil || receipt != (DirectiveReceipt{}) {
		t.Fatalf("old directive was accepted by the new enrollment: %+v, %v", receipt, err)
	}
	applyAndCheckReceipt(t, restarted, current, newEngage)
	if err := restarted.SwitchVerifiedEnrollment(previous); err != nil {
		t.Fatalf("transition retry did not reconcile the current enrollment: %v", err)
	}
	if got := readAppliedProjection(t, files); !got.Copilot || got.Codex || got.Cursor || got.ClaudeCode {
		t.Fatalf("old projection carried over or retry cleared a current directive: %+v", got)
	}
}

func TestDirectiveApplyChecksInstalledPrivateStatePolicy(t *testing.T) {
	enrollment := Enrollment{TenantID: "tenant", CMID: "endpoint1"}
	files := testApplyFiles(t)
	reconciledTestApplier(t, files, enrollment)
	rejected := errors.New("unexpected installed private state owner")
	files.validatePrivateState = func(string) error { return rejected }
	engage := testVerifiedDirective(enrollment, "codex", 1, true)
	if receipt, err := openTestApplier(t, files, enrollment).ApplyVerified(engage); !errors.Is(err, rejected) || receipt != (DirectiveReceipt{}) {
		t.Fatalf("untrusted private state yielded receipt %+v, error %v", receipt, err)
	}
	if got := readAppliedProjection(t, files); got.Codex {
		t.Fatalf("rejected private state reached the hook projection: %+v", got)
	}
}

func TestProvisionedDirectiveStoreRequiresDurableWriter(t *testing.T) {
	binding := testProvisionedDirectiveFiles(t)
	binding.WriteDurablePublished = nil
	if store, err := NewProvisionedDirectiveStore(binding); store != nil || err == nil {
		t.Fatalf("constructed a quarantine store without its durable writer: %v, %v", store, err)
	}
}

func TestProvisionedDirectiveStoreDoesNotPublishUnprotectedProjection(t *testing.T) {
	binding := testProvisionedDirectiveFiles(t)
	wantErr := errors.New("projection protection failed")
	var protectionErr error
	binding.ProtectProjection = func(path string) error {
		if protectionErr != nil {
			return protectionErr
		}
		return safefile.ProtectFile(path)
	}
	files := openTestApplyFiles(t, binding)
	enrollment := Enrollment{TenantID: "tenant", CMID: "endpoint1"}
	applier := reconciledTestApplier(t, files, enrollment)
	directive := testVerifiedDirective(enrollment, "codex", 1, true)

	protectionErr = wantErr
	if receipt, err := applier.ApplyVerified(directive); receipt != (DirectiveReceipt{}) || !errors.Is(err, wantErr) {
		t.Fatalf("apply with failed protection returned %+v, %v", receipt, err)
	}
	if got := readAppliedProjection(t, files); got.Codex {
		t.Fatalf("projection changed despite failed protection: %+v", got)
	}
	protectionErr = nil
	applyAndCheckReceipt(t, applier, enrollment, directive)
	if got := readAppliedProjection(t, files); !got.Codex {
		t.Fatalf("projection did not change after retry: %+v", got)
	}
}

func testProvisionedDirectiveFiles(t *testing.T) ProvisionedDirectiveFiles {
	t.Helper()
	private := t.TempDir()
	preparePrivateApplyTestDirectory(t, private)
	if err := safefile.ProtectDirectory(private); err != nil {
		t.Fatal(err)
	}
	return ProvisionedDirectiveFiles{
		PrivateDirectory: private, ProjectionDirectory: t.TempDir(),
		ValidateDirectory: func(path string) error {
			f, err := safefile.OpenDirectoryNoFollow(path)
			if err != nil {
				return err
			}
			return f.Close()
		},
		ValidatePrivateState: safefile.ValidatePrivateFile,
		ProtectProjection:    safefile.ProtectFile, ValidateProjection: safefile.ValidatePrivateFile,
		WriteDurablePublished: configwrite.WriteFileDurablePublished,
	}
}

func testApplyFiles(t *testing.T) protectedApplyFiles {
	t.Helper()
	return openTestApplyFiles(t, testProvisionedDirectiveFiles(t))
}

func openTestApplyFiles(t *testing.T, binding ProvisionedDirectiveFiles) protectedApplyFiles {
	t.Helper()
	store, err := NewProvisionedDirectiveStore(binding)
	if err != nil {
		t.Fatal(err)
	}
	return store.(protectedApplyFiles)
}

func testVerifiedDirective(enrollment Enrollment, product string, revision uint64, engaged bool) Directive {
	return Directive{
		TenantID: enrollment.TenantID, SurfaceID: avcagentid.ProductSurfaceID(enrollment.CMID, product), Revision: revision, Engaged: engaged,
	}
}

func applyAndCheckReceipt(t *testing.T, applier *DirectiveApplier, enrollment Enrollment, directive Directive) {
	t.Helper()
	if applier.enrollment != enrollment {
		t.Fatal("test applier bound to the wrong enrollment")
	}
	got, err := applier.ApplyVerified(directive)
	want := DirectiveReceipt{SurfaceID: directive.SurfaceID, Revision: directive.Revision, Engaged: directive.Engaged}
	if err != nil || got != want {
		t.Fatalf("apply returned %+v, %v, want %+v", got, err, want)
	}
}

func openTestApplier(t *testing.T, store VerifiedDirectiveStore, enrollment Enrollment) *DirectiveApplier {
	t.Helper()
	applier, err := NewDirectiveApplier(store, enrollment)
	if err != nil {
		t.Fatal(err)
	}
	return applier
}

func reconciledTestApplier(t *testing.T, store VerifiedDirectiveStore, enrollment Enrollment) *DirectiveApplier {
	t.Helper()
	applier := openTestApplier(t, store, enrollment)
	if err := applier.ReconcileVerified(); err != nil {
		t.Fatal(err)
	}
	return applier
}

func readAppliedProjection(t *testing.T, files protectedApplyFiles) HookProjection {
	t.Helper()
	got, err := files.ReadProjection()
	if err != nil {
		t.Fatalf("read %s: %v", filepath.Join(files.projectionDir, HookProjectionName), err)
	}
	return got
}
