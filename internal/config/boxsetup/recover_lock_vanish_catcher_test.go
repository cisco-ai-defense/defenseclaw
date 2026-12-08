// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package boxsetup

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
)

type recoveryLockWaitContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

// cfgtxn calls Done only after its first lock attempt finds the writer lock
// busy. This signal keeps the interleaving independent of scheduler timing.
func (c *recoveryLockWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestBoxRecoverDoesNotReportJournalRemovedWhileWaitingForWriterLock(t *testing.T) {
	in := setupInput(t, false)
	journalPath := seedRecoveryJournal(t, in, []byte(sourceV9))
	before, err := os.ReadFile(in.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := cfgtxn.Begin(context.Background(), in.ConfigPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	waitCtx := &recoveryLockWaitContext{Context: ctx, waiting: make(chan struct{})}
	type outcome struct {
		recovered bool
		err       error
	}
	done := make(chan outcome, 1)
	go func() {
		recovered, recoverErr := Recover(waitCtx, in)
		done <- outcome{recovered: recovered, err: recoverErr}
	}()
	select {
	case <-waitCtx.waiting:
	case got := <-done:
		t.Fatalf("Recover returned before writer released its lock: %+v", got)
	case <-ctx.Done():
		t.Fatalf("Recover did not reach the held writer lock: %v", ctx.Err())
	}
	if err := os.Remove(journalPath); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got.err != nil || got.recovered {
			t.Fatalf("missing journal after lock: recovered=%t err=%v", got.recovered, got.err)
		}
	case <-ctx.Done():
		t.Fatalf("Recover did not finish after writer released its lock: %v", ctx.Err())
	}
	if got, err := os.ReadFile(in.ConfigPath); err != nil || string(got) != string(before) {
		t.Fatalf("journal disappearance changed config: %v", err)
	}
	if _, err := os.Lstat(journalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal disappearance recreated a journal: %v", err)
	}
}
