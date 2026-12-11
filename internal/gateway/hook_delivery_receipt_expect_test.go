// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
)

// The per-user hook asks for its receipt with Expect: 100-continue and keeps
// the request body open. The proposal must reach the hook without waiting for
// the receipt read: from Go 1.27 net/http locks the request body to write the
// response header of such a request, and a read already waiting on the body
// held that lock until the hook gave up at its answer budget and failed open
// (rel-1-0-10 GAP-0088).
func TestHookDeliveryProposalIsNotHeldByTheReceiptRead(t *testing.T) {
	const proposal = `{"action":"allow"}`
	receipts := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
			t.Errorf("full duplex: %v", err)
			return
		}
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusEarlyHints)
		delivery := &hookDeliveryReceipt{reader: bufio.NewReader(r.Body)}
		receipts <- delivery.offer(w, func() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, proposal)
		})
	}))
	defer server.Close()

	// Drive HTTP/1.1 directly. The Go client may close the request body
	// instead of sending it when a final Connection: close response beats
	// its Expect: 100-continue timer. This test controls when the body is
	// sent so it can check the server's proposal-before-receipt ordering.
	conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	hints, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("read receipt capability: %v", err)
	}
	defer hints.Body.Close()
	if hints.StatusCode != http.StatusEarlyHints {
		t.Fatalf("receipt capability status = %d, want %d", hints.StatusCode, http.StatusEarlyHints)
	}
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("read proposal before sending receipt: %v", err)
	}
	defer resp.Body.Close()
	answer := make([]byte, len(proposal))
	if _, err := io.ReadFull(resp.Body, answer); resp.StatusCode != http.StatusOK || string(answer) != proposal || err != nil {
		t.Fatalf("proposal = %d %q, %v", resp.StatusCode, answer, err)
	}
	if took := time.Since(started); took > time.Second {
		t.Fatalf("proposal took %v", took)
	}
	ack := hookexec.HookDeliveryReceiptAck
	if _, err := fmt.Fprintf(conn, "%x\r\n%s\r\n0\r\n\r\n", len(ack), ack); err != nil {
		t.Fatal(err)
	}
	select {
	case line := <-receipts:
		if line != hookexec.HookDeliveryReceiptAck {
			t.Fatalf("receipt = %q", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the receipt was not read")
	}
	confirmed, err := io.ReadAll(resp.Body)
	if err != nil || string(confirmed) != hookexec.HookDeliveryConfirmed {
		t.Fatalf("confirmation = %q, %v", confirmed, err)
	}
}
