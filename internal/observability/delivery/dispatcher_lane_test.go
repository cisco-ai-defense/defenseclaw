// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package delivery_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/observability/delivery"
)

type laneAdapter struct{ fakeAdapter }

func (*laneAdapter) BatchLane(identity delivery.RoutingIdentity) string { return identity.Bucket }

type panicLaneAdapter struct{ fakeAdapter }

func (*panicLaneAdapter) BatchLane(delivery.RoutingIdentity) string { panic("lane panic") }

func bucketPayload(t *testing.T, id, bucket string) delivery.Payload {
	t.Helper()
	eventName := "model.response"
	if bucket == "ai.discovery" {
		eventName = "ai.discovery.completed"
	}
	result, err := delivery.NewPayload([]byte(`{"id":"`+id+`"}`), delivery.RoutingIdentity{
		RecordID: id, Bucket: bucket, Signal: "logs", EventName: eventName,
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// laneBatches holds the first delivery on a gate payload until the rest are
// queued, so the remaining batches are formed from one deterministic queue.
func laneBatches(t *testing.T, adapter delivery.Adapter, fake *fakeAdapter) [][]string {
	t.Helper()
	release := make(chan struct{})
	fake.started = make(chan struct{}, 1)
	fake.release = release
	dispatcher, err := delivery.NewDispatcher(testConfig("lanes"), adapter)
	if err != nil {
		t.Fatal(err)
	}
	dispatcher.Activate()
	if result := dispatcher.Enqueue(bucketPayload(t, "gate", "model.io")); !result.Accepted() {
		t.Fatalf("enqueue gate = %+v", result)
	}
	<-fake.started
	for _, item := range [][2]string{
		{"a1", "ai.discovery"}, {"a2", "ai.discovery"}, {"m1", "model.io"}, {"a3", "ai.discovery"},
	} {
		if result := dispatcher.Enqueue(bucketPayload(t, item[0], item[1])); !result.Accepted() {
			t.Fatalf("enqueue %s = %+v", item[0], result)
		}
	}
	close(release)
	closeDispatcher(t, dispatcher)
	var batches [][]string
	for _, attempt := range fake.snapshot() {
		batches = append(batches, attempt.ids)
	}
	return batches
}

func TestDispatcherBatchesHoldOneLane(t *testing.T) {
	adapter := &laneAdapter{}
	got := laneBatches(t, adapter, &adapter.fakeAdapter)
	want := [][]string{{"gate"}, {"a1", "a2"}, {"m1"}, {"a3"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("batches = %v, want %v", got, want)
	}
}

func TestDispatcherWithoutLanesKeepsMixedBatches(t *testing.T) {
	adapter := &fakeAdapter{}
	got := laneBatches(t, adapter, adapter)
	want := [][]string{{"gate"}, {"a1", "a2", "m1", "a3"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("batches = %v, want %v", got, want)
	}
}

// TestDispatcherLaneFragmentsShareOneScheduledDelay sends the fragments of one
// collected window without restarting the scheduled delay for each lane.
func TestDispatcherLaneFragmentsShareOneScheduledDelay(t *testing.T) {
	const delay = 500 * time.Millisecond
	adapter := &laneAdapter{}
	config := testConfig("lane-delay")
	config.ScheduledDelay = delay
	dispatcher, err := delivery.NewDispatcher(config, adapter)
	if err != nil {
		t.Fatal(err)
	}
	dispatcher.Activate()
	start := time.Now()
	for _, item := range [][2]string{
		{"a1", "ai.discovery"}, {"m1", "model.io"}, {"a2", "ai.discovery"}, {"m2", "model.io"},
	} {
		if result := dispatcher.Enqueue(bucketPayload(t, item[0], item[1])); !result.Accepted() {
			t.Fatalf("enqueue %s = %+v", item[0], result)
		}
	}
	deadline := start.Add(3 * delay)
	for len(adapter.snapshot()) < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	elapsed := time.Since(start)
	closeDispatcher(t, dispatcher)
	var got [][]string
	for _, attempt := range adapter.snapshot() {
		got = append(got, attempt.ids)
	}
	if want := [][]string{{"a1"}, {"m1"}, {"a2"}, {"m2"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("batches after %s = %v, want %v", elapsed, got, want)
	}
	if elapsed >= 3*delay {
		t.Fatalf("four lane fragments took %s, want one scheduled delay (%s)", elapsed, delay)
	}
}

func TestDispatcherLanePanicDeliversOnePayloadPerBatch(t *testing.T) {
	adapter := &panicLaneAdapter{}
	got := laneBatches(t, adapter, &adapter.fakeAdapter)
	want := [][]string{{"gate"}, {"a1"}, {"a2"}, {"m1"}, {"a3"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("batches = %v, want %v", got, want)
	}
}
