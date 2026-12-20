// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
)

func row(count int64) EnforcementReport {
	return EnforcementReport{Epoch: 1, Mode: "contain", Layer: "process", Connector: "claudecode", Outcome: OutcomeFrozen, Count: count}
}

func TestQueueBoundedTo256RowsAndReportsDrops(t *testing.T) {
	q := Queue{Path: t.TempDir() + "/emergency-enforcement-queue.json"}
	for i := 1; i <= MaxQueueRows+10; i++ {
		if err := q.Enqueue(context.Background(), row(int64(i))); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := q.load()
	if err != nil || len(doc.Rows) != MaxQueueRows || doc.Dropped != 10 {
		t.Fatalf("rows=%d dropped=%d err=%v", len(doc.Rows), doc.Dropped, err)
	}
	if doc.Rows[0].Report.Count != 11 {
		t.Fatalf("oldest rows must be dropped first; head count %d", doc.Rows[0].Report.Count)
	}
	var got []EnforcementReport
	sent, err := q.Flush(context.Background(), func(_ context.Context, r EnforcementReport) error {
		got = append(got, r)
		return nil
	})
	if err != nil || sent != MaxQueueRows+1 {
		t.Fatalf("sent %d err %v", sent, err)
	}
	if got[0].Outcome != OutcomeDropped || got[0].Count != 10 {
		t.Fatalf("first delivered row must report the drop count: %+v", got[0])
	}
	if got[1].Count != 11 || got[len(got)-1].Count != MaxQueueRows+10 {
		t.Fatal("rows must be delivered in order")
	}
	if _, err := os.Stat(q.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a flushed queue leaves no file")
	}
}

func TestQueueFlushStopsAtFirstFailureAndKeepsOrder(t *testing.T) {
	q := Queue{Path: t.TempDir() + "/q.json"}
	_ = q.Enqueue(context.Background(), row(1), row(2), row(3))
	calls := 0
	sent, err := q.Flush(context.Background(), func(_ context.Context, r EnforcementReport) error {
		calls++
		if r.Count == 2 {
			return errors.New("gateway down")
		}
		return nil
	})
	if err == nil || sent != 1 || calls != 2 {
		t.Fatalf("sent %d calls %d err %v", sent, calls, err)
	}
	doc, _ := q.load()
	if len(doc.Rows) != 2 || doc.Rows[0].Report.Count != 2 {
		t.Fatalf("remaining %+v", doc.Rows)
	}
}

func TestQueueDropsRejectedRows(t *testing.T) {
	q := Queue{Path: t.TempDir() + "/q.json"}
	_ = q.Enqueue(context.Background(), row(1), row(2))
	sent, err := q.Flush(context.Background(), func(_ context.Context, r EnforcementReport) error {
		if r.Count == 1 {
			return ErrRejected
		}
		return nil
	})
	if err != nil || sent != 1 || q.Len() != 0 {
		t.Fatalf("sent %d err %v len %d", sent, err, q.Len())
	}
}

func TestQueueDeliverQueuesWhileGatewayIsDown(t *testing.T) {
	q := Queue{Path: t.TempDir() + "/q.json"}
	down := func(context.Context, EnforcementReport) error { return errors.New("connection refused") }
	sent, queued, err := q.Deliver(context.Background(), down, []EnforcementReport{row(1), row(2)})
	if err == nil || sent != 0 || queued != 2 || q.Len() != 2 {
		t.Fatalf("sent %d queued %d err %v len %d", sent, queued, err, q.Len())
	}
	var got []int64
	up := func(_ context.Context, r EnforcementReport) error { got = append(got, r.Count); return nil }
	sent, queued, err = q.Deliver(context.Background(), up, []EnforcementReport{row(3)})
	if err != nil || sent != 3 || queued != 0 || !reflect.DeepEqual(got, []int64{1, 2, 3}) {
		t.Fatalf("sent %d queued %d err %v got %v", sent, queued, err, got)
	}
}

func TestQueueRowShapeMatchesGatewayReport(t *testing.T) {
	// The gateway decodes with DisallowUnknownFields: only its nine fields.
	raw, _ := json.Marshal(EnforcementReport{Epoch: 1, DirectiveID: "es-a", Mode: "contain", Layer: "process",
		Connector: "codex", Outcome: "frozen", Count: 2, Summary: "s", DirectiveIDs: []string{"es-a"}})
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	want := map[string]bool{"epoch": true, "directive_id": true, "mode": true, "layer": true, "connector": true,
		"outcome": true, "count": true, "summary": true, "directive_ids": true}
	for k := range fields {
		if !want[k] {
			t.Fatalf("field %q is unknown to the gateway", k)
		}
	}
	if len(fields) != len(want) {
		t.Fatalf("fields %v", fields)
	}
}

func TestQueueCorruptFileIsReplaced(t *testing.T) {
	q := Queue{Path: t.TempDir() + "/q.json"}
	if err := os.WriteFile(q.Path, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := q.Enqueue(context.Background(), row(1)); err != nil {
		t.Fatal(err)
	}
	doc, err := q.load()
	if err != nil || len(doc.Rows) != 1 || doc.Dropped != 1 {
		t.Fatalf("doc %+v err %v", doc, err)
	}
}
