// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package emergencystop

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
)

// A FIFO planted where the store reads (receipt.json, a history entry, the
// latch) is refused at once: the O_NONBLOCK open never waits for a writer.
func TestStoreReadsRefusePlantedFIFOWithoutHanging(t *testing.T) {
	dir := t.TempDir()
	store := NewFileStore(FileStoreOptions{Layout: OSSLayout(dir)})
	layout := store.Layout()
	if err := store.mkdir(layout.HistoryDir, false); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{layout.ReceiptPath, filepath.Join(layout.HistoryDir, "epoch-000000000001-x.json")} {
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
	}
	type result struct{ receiptErr, boundedErr error }
	done := make(chan result, 1)
	go func() {
		var r result
		_, _, r.receiptErr = store.ReadReceipt()
		_, _ = store.ReadHistoryAfter(0)
		_, r.boundedErr = readRegularBounded(layout.ReceiptPath, MaxStateBytes)
		done <- r
	}()
	select {
	case r := <-done:
		if r.receiptErr == nil || r.boundedErr == nil {
			t.Fatalf("a FIFO was accepted: receipt=%v bounded=%v", r.receiptErr, r.boundedErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a store read blocked on a planted FIFO")
	}

	latchFIFO := filepath.Join(t.TempDir(), "latch")
	if err := syscall.Mkfifo(latchFIFO, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	held := make(chan bool, 1)
	go func() { held <- latch.Held(latchFIFO, "codex", time.Now(), latch.Options{}) }()
	select {
	case h := <-held:
		if !h {
			t.Fatal("a FIFO latch must fail closed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the latch read blocked on a planted FIFO")
	}
}
