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

package gateway

import (
	"context"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/substrate/registry"
)

func wsFrame(op byte, masked bool, payload []byte) []byte {
	b := []byte{0x80 | op}
	m := byte(0)
	if masked {
		m = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		b = append(b, m|byte(n))
	case n < 1<<16:
		b = append(b, m|126, byte(n>>8), byte(n))
	default:
		b = append(b, m|127, 0, 0, 0, 0, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	if masked {
		b = append(b, 1, 2, 3, 4)
	}
	return append(b, payload...)
}

const (
	wsTestRequest  = "GET /v1/port/3000 HTTP/1.1\r\nHost: actor.invalid\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
	wsTestResponse = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
)

// TestGAP0832PingsDoNotHoldAStreamOpen: a stream whose peer only sends
// keepalive pings is closed at idle_close; one that carries data stays.
func TestGAP0832PingsDoNotHoldAStreamOpen(t *testing.T) {
	old := substrateStreamIdleTick
	substrateStreamIdleTick = 5 * time.Millisecond
	t.Cleanup(func() { substrateStreamIdleTick = old })
	run := func(op byte) (closed bool) {
		var mu sync.Mutex
		var rows []string
		// The live config keeps admitting the port, so only idle_close can end it.
		allow := config.SubstrateInteractiveConfig{PortForward: config.SubstratePortForwardConfig{Ports: "3000"}}
		st := &substrateState{audit: func(_ context.Context, _, _ string, d map[string]any) {
			mu.Lock()
			defer mu.Unlock()
			rows = append(rows, d["event"].(string))
		}, cfg: SubstrateConfig{Interactive: func() config.SubstrateInteractiveConfig { return allow }}}
		reg := registry.Registration{Atespace: "tix", Name: "a", UID: "0001", RelayStreams: "mcp,port,tls"}
		s, status, reason := (&APIServer{}).substrateStreamOpen(st, tixStreamReq(true), reg, "port/3000")
		if status != 200 {
			t.Fatalf("open %d %s", status, reason)
		}
		s.idle = 80 * time.Millisecond
		s.last.Store(time.Now().UnixNano())
		gw, relaySide := net.Pipe()
		c := s.wrap(gw)
		defer c.Close()
		defer relaySide.Close()
		go func() { _, _ = io.Copy(io.Discard, relaySide) }()
		if _, err := c.Write([]byte(wsTestRequest)); err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			if _, err := relaySide.Write([]byte(wsTestResponse)); err != nil {
				return
			}
			tk := time.NewTicker(10 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tk.C:
					if _, err := relaySide.Write(wsFrame(op, false, []byte("keepalive"))); err != nil {
						return
					}
				}
			}
		}()
		buf := make([]byte, 64<<10)
		deadline := time.Now().Add(600 * time.Millisecond)
		for time.Now().Before(deadline) {
			_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			if _, err := c.Read(buf); err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				break
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if why, _ := s.ended.Load().(string); why != "" && why != "idle_close" {
			t.Fatalf("op %x: ended %q, not by idle_close", op, why)
		}
		return slices.Contains(rows, "substrate.port.idle")
	}
	if !run(0x9) {
		t.Fatal("GAP-0832: a stream with only keepalive pings was never closed at idle_close")
	}
	if run(0x2) {
		t.Fatal("a stream that carries data frames was closed as idle")
	}
}
