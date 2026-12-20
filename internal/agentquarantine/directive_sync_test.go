// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSyncVerifiedRetriesTheSameReceiptAfterRestart(t *testing.T) {
	enrollment := Enrollment{TenantID: "tenant", CMID: "endpoint1"}
	files := testApplyFiles(t)
	applier := reconciledTestApplier(t, files, enrollment)
	claude := testVerifiedDirective(enrollment, "claudecode", 4, true)
	codex := testVerifiedDirective(enrollment, "codex", 1, true)
	snapshot := []Directive{claude, codex}
	source := func(_ context.Context, scope Enrollment) ([]Directive, error) {
		if scope != enrollment {
			t.Fatalf("source received enrollment %+v", scope)
		}
		return snapshot, nil
	}

	var reports []DirectiveReceipt
	failed := errors.New("receipt request lost")
	reporter := func(_ context.Context, scope Enrollment, receipt DirectiveReceipt) error {
		if scope != enrollment {
			t.Fatalf("reporter received enrollment %+v", scope)
		}
		reports = append(reports, receipt)
		if got := readAppliedProjection(t, files); !got.ClaudeCode {
			t.Fatalf("receipt preceded publication: %+v", got)
		}
		if len(reports) == 1 {
			return failed
		}
		return nil
	}
	if err := applier.SyncVerified(t.Context(), source, reporter); !errors.Is(err, failed) {
		t.Fatalf("sync returned %v, want report failure", err)
	}
	if len(reports) != 2 || reports[0] != (DirectiveReceipt{SurfaceID: claude.SurfaceID, Revision: 4, Engaged: true}) ||
		reports[1] != (DirectiveReceipt{SurfaceID: codex.SurfaceID, Revision: 1, Engaged: true}) {
		t.Fatalf("reported receipts = %+v", reports)
	}

	// The successful report removed Codex from the source. Claude must be
	// offered again with the same revision, even across a process restart.
	snapshot = []Directive{claude}
	restarted := reconciledTestApplier(t, files, enrollment)
	if err := restarted.SyncVerified(t.Context(), source, reporter); err != nil {
		t.Fatal(err)
	}
	if len(reports) != 3 || reports[2] != reports[0] {
		t.Fatalf("retry changed the receipt: %+v", reports)
	}
	if got := readAppliedProjection(t, files); !got.ClaudeCode || !got.Codex {
		t.Fatalf("retry lost an enrolled product's projection: %+v", got)
	}
}

func TestSyncVerifiedFetchesOnlyForReconciledEnrollment(t *testing.T) {
	oldEnrollment := Enrollment{TenantID: "tenant", CMID: "endpoint1"}
	newEnrollment := Enrollment{TenantID: "tenant", CMID: "endpoint2"}
	files := testApplyFiles(t)
	old := openTestApplier(t, files, oldEnrollment)
	var fetched []Enrollment
	source := func(_ context.Context, scope Enrollment) ([]Directive, error) {
		fetched = append(fetched, scope)
		return nil, nil
	}
	reporter := func(context.Context, Enrollment, DirectiveReceipt) error {
		t.Fatal("reported a receipt without a directive")
		return nil
	}
	if err := old.SyncVerified(t.Context(), source, reporter); err == nil {
		t.Fatal("sync succeeded before startup reconciliation")
	}
	if err := old.ReconcileVerified(); err != nil {
		t.Fatal(err)
	}
	current := openTestApplier(t, files, newEnrollment)
	if err := current.SwitchVerifiedEnrollment(oldEnrollment); err != nil {
		t.Fatal(err)
	}
	if err := old.SyncVerified(t.Context(), source, reporter); err == nil {
		t.Fatal("sync used the former enrollment")
	}
	if err := current.SyncVerified(t.Context(), source, reporter); err != nil {
		t.Fatal(err)
	}
	if len(fetched) != 1 || fetched[0] != newEnrollment {
		t.Fatalf("fetches used unexpected enrollments: %+v", fetched)
	}
}

func TestSyncVerifiedRejectsInvalidSetBeforePublishing(t *testing.T) {
	enrollment := Enrollment{TenantID: "tenant", CMID: "endpoint1"}
	for _, test := range []struct {
		name    string
		target  Enrollment
		product string
	}{
		{"different tenant", Enrollment{TenantID: "other", CMID: "endpoint1"}, "codex"},
		{"different device", Enrollment{TenantID: "tenant", CMID: "endpoint2"}, "codex"},
		{"duplicate product", enrollment, "claudecode"},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := testApplyFiles(t)
			applier := reconciledTestApplier(t, files, enrollment)
			source := func(context.Context, Enrollment) ([]Directive, error) {
				return []Directive{
					testVerifiedDirective(enrollment, "claudecode", 1, true),
					testVerifiedDirective(test.target, test.product, 2, true),
				}, nil
			}
			reporter := func(context.Context, Enrollment, DirectiveReceipt) error {
				t.Fatal("reported a receipt from a rejected source result")
				return nil
			}
			if err := applier.SyncVerified(t.Context(), source, reporter); err == nil {
				t.Fatal("sync accepted a bad source result")
			}
			if got := readAppliedProjection(t, files); got.ClaudeCode || got.Codex {
				t.Fatalf("rejected source result changed the projection: %+v", got)
			}
		})
	}
}

func TestSyncVerifiedCancellationBeforeAndAfterPublication(t *testing.T) {
	enrollment := Enrollment{TenantID: "tenant", CMID: "endpoint1"}
	for _, afterPublication := range []bool{false, true} {
		name := "before publication"
		if afterPublication {
			name = "after publication"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			files := testApplyFiles(t)
			reconciledTestApplier(t, files, enrollment)
			if afterPublication {
				validateProjection := files.validateProjection
				files.validateProjection = func(path string) error {
					err := validateProjection(path)
					if err == nil && filepath.Base(path) == HookProjectionName {
						cancel()
					}
					return err
				}
			}
			applier := openTestApplier(t, files, enrollment)
			directive := testVerifiedDirective(enrollment, "cursor", 1, true)
			source := func(context.Context, Enrollment) ([]Directive, error) {
				if !afterPublication {
					cancel()
				}
				return []Directive{directive}, nil
			}
			reporter := func(context.Context, Enrollment, DirectiveReceipt) error {
				t.Fatal("started a report after cancellation")
				return nil
			}
			if err := applier.SyncVerified(ctx, source, reporter); !errors.Is(err, context.Canceled) {
				t.Fatalf("sync returned %v, want cancellation", err)
			}
			if got := readAppliedProjection(t, files); got.Cursor != afterPublication {
				t.Fatalf("projection incorrectly changed after cancellation: %+v", got)
			}
		})
	}
}

func TestSyncVerifiedCancellationWhileWaitingToApply(t *testing.T) {
	enrollment := Enrollment{TenantID: "tenant", CMID: "endpoint1"}
	files := testApplyFiles(t)
	applier := reconciledTestApplier(t, files, enrollment)
	directive := testVerifiedDirective(enrollment, "cursor", 1, true)
	deadline, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	ctx, cancel := context.WithCancel(deadline)
	defer cancel()

	sourceEntered := make(chan struct{})
	returnSource := make(chan struct{})
	checkedBeforeApply := make(chan struct{})
	sourceReturned := false
	checksAfterSource := 0
	observed := syncAdmissionContext{Context: ctx, afterErr: func() {
		if sourceReturned {
			checksAfterSource++
			if checksAfterSource == 2 {
				close(checkedBeforeApply)
			}
		}
	}}
	reported := false
	done := make(chan error, 1)
	go func() {
		done <- applier.SyncVerified(observed, func(sourceCtx context.Context, _ Enrollment) ([]Directive, error) {
			close(sourceEntered)
			select {
			case <-returnSource:
			case <-sourceCtx.Done():
				return nil, sourceCtx.Err()
			}
			sourceReturned = true
			return []Directive{directive}, nil
		}, func(context.Context, Enrollment, DirectiveReceipt) error {
			reported = true
			return nil
		})
	}()
	select {
	case <-sourceEntered:
	case <-deadline.Done():
		t.Fatal("sync did not reach its verified source")
	}
	applier.mu.Lock()
	close(returnSource)
	select {
	case <-checkedBeforeApply:
		// Sync has read a live context at its admission check. Cancel
		// while the shared lock still prevents it from applying.
		cancel()
	case <-deadline.Done():
		applier.mu.Unlock()
		t.Fatal("sync did not reach the apply admission check")
	}
	applier.mu.Unlock()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("sync returned %v, want cancellation", err)
		}
	case <-deadline.Done():
		t.Fatal("sync did not finish after releasing the apply lock")
	}
	if got := readAppliedProjection(t, files); got.Cursor || reported {
		t.Fatalf("canceled sync published or reported: projection=%+v reported=%t", got, reported)
	}
}

type syncAdmissionContext struct {
	context.Context
	afterErr func()
}

func (c syncAdmissionContext) Err() error {
	err := c.Context.Err()
	c.afterErr()
	return err
}
