// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package acquire

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

type brokeredFileAccessSource struct {
	*stubSource
	event   plane.Event
	enabled bool
}

func (s *brokeredFileAccessSource) EnableFileDropAccess() { s.enabled = true }

func (s *brokeredFileAccessSource) Start(context.Context) error {
	coverage := s.Coverage()
	coverage.FileDropAccess = s.enabled
	s.setCoverage(coverage)
	event := s.event
	if s.enabled {
		event.FileAccess, event.FileDevice, event.FileInode = plane.FileAccessWrite, 12, 35
		event.NativeStartTicks = 617
	}
	s.events <- event
	return nil
}

func eventTestHelper(t *testing.T, acquirer Acquirer) *Helper {
	t.Helper()
	server := NewServer(ServerConfig{})
	server.acquirer = acquirer
	return &Helper{dialer: func(ctx context.Context) (net.Conn, error) {
		client, peer := net.Pipe()
		go func() { defer peer.Close(); server.handle(ctx, peer) }()
		return client, nil
	}}
}

func TestFileDropEventStreamOptInAndLegacyFallback(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name               string
		selected, supports bool
	}{
		{name: "ordinary stream", supports: true},
		{name: "file-drop stream", selected: true, supports: true},
		{name: "helper without file-drop stream", selected: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			want := plane.Event{Kind: plane.KindFileRead, PID: 20, Path: "/watched/note.txt", At: time.Unix(10, 20), UID: intPtr(501)}
			stub := newStubSource(plane.Coverage{Mechanism: "fixture"})
			var source plane.Source = stub
			if test.supports {
				source = &brokeredFileAccessSource{stubSource: stub, event: want}
			} else {
				stub.events <- want
			}
			helper := eventTestHelper(t, stubAcquirer{source: source})
			client := helper.PlaneSource([]string{"/ignored-caller-home"}).(plane.FileDropSource)
			if test.selected {
				client.EnableFileDropAccess()
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := client.Start(ctx); err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			enhanced := test.selected && test.supports
			if got := client.Coverage().FileDropAccess; got != enhanced {
				t.Fatalf("file-drop coverage is %t, want %t", got, enhanced)
			}
			if enhanced {
				want.FileAccess, want.FileDevice, want.FileInode = plane.FileAccessWrite, 12, 35
				want.NativeStartTicks = 617
			}
			select {
			case got := <-client.Events():
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("event = %+v, want %+v", got, want)
				}
			case <-ctx.Done():
				t.Fatal("timed out reading file event")
			}
		})
	}
}

func TestFileDropProcessNativeBirthWireOptional(t *testing.T) {
	base := procprobe.Process{PID: 25, StartedAt: time.Unix(10, 20)}
	for _, ticks := range []uint64{0, 617} {
		base.NativeStartTicks = ticks
		if ticks != 0 {
			base.EffectiveUID = intPtr(501)
		}
		encoded, err := json.Marshal(encodeProcess(base))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(encoded, []byte(`"native_start_ticks"`)) != (ticks != 0) {
			t.Fatalf("unexpected native birth field in process row %s", encoded)
		}
		var row wireProcess
		if err := json.Unmarshal(encoded, &row); err != nil {
			t.Fatal(err)
		}
		got := decodeProcess(row)
		if got.NativeStartTicks != ticks || !got.StartedAt.Equal(base.StartedAt) ||
			!reflect.DeepEqual(got.EffectiveUID, base.EffectiveUID) {
			t.Fatalf("native birth did not survive the broker: %+v", got)
		}
	}
}
