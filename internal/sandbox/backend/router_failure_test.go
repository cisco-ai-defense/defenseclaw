// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package backend

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRouterReportsBackendFailureWhilePeerRuns(t *testing.T) {
	osb, bx := newFake("openshell", ""), newFake("box", "box-")
	bxStarted, bxExited := make(chan struct{}), make(chan struct{})
	osb.run = func(context.Context) error {
		<-bxStarted
		return errors.New("OpenShell worker failed")
	}
	bx.run = func(ctx context.Context) error {
		close(bxStarted)
		<-ctx.Done()
		close(bxExited)
		return nil
	}
	r, shared := router(t, "box", osb, bx)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "OpenShell worker failed") {
			t.Fatalf("router lost the backend failure: %v", err)
		}
	case <-time.After(3 * time.Second):
		cancel()
		<-done
		t.Fatal("router hid a backend failure until external cancellation")
	}
	select {
	case <-bxExited:
		if shared.closed != 1 {
			t.Fatalf("feed closed %d times after peer exit", shared.closed)
		}
	default:
		t.Fatal("router returned before the peer stopped")
	}
}
