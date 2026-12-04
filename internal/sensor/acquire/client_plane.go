// Copyright 2026 Cisco Systems, Inc. and its affiliates
// Copyright (c) 2026 Mike Storm. All rights reserved.
//
// Derived from ShadowClaw -- Universal Shadow AI Detector, by Mike Storm,
// Distinguished Engineer, CCIE Security 13847. Reimplemented in Go and
// absorbed into the DefenseClaw gateway; see NOTICE for the modifications.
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

package acquire

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
)

// helperPlaneSource is Plane C delivered over the broker.
//
// It holds one long-lived connection: the helper writes a coverage frame,
// then events, and a fresh coverage frame whenever its coverage changes,
// until either side goes away. A source serves one stream; the
// sensor service reports the plane down when it ends and starts a fresh
// source (GAP-1418), so the gap shows in status instead of being papered
// over here.
type helperPlaneSource struct {
	helper         *Helper
	buffer         *plane.Buffer
	fileDropAccess bool

	mu       sync.Mutex
	coverage plane.Coverage
	conn     net.Conn
	closed   bool
	wg       sync.WaitGroup
}

// EnableFileDropAccess requests the optional metadata on the next Start.
func (s *helperPlaneSource) EnableFileDropAccess() { s.fileDropAccess = true }

// Start opens the subscription and reads the coverage frame.
func (s *helperPlaneSource) Start(ctx context.Context) error {
	op := OpEvents
	if s.fileDropAccess {
		op = OpEventsWithFileAccess
	}
	conn, coverage, err := s.openStream(ctx, op)
	if op == OpEventsWithFileAccess && errors.Is(err, errHelperLacksOp) {
		// Old helpers and other acquisition backends still serve Plane C.
		conn, coverage, err = s.openStream(ctx, OpEvents)
	}
	if err != nil {
		return err
	}

	s.mu.Lock()
	s.conn = conn
	s.coverage = coverage
	s.mu.Unlock()

	s.wg.Add(1)
	go func() { defer s.wg.Done(); s.drain(ctx, conn) }()
	return nil
}

func (s *helperPlaneSource) openStream(ctx context.Context, op string) (net.Conn, plane.Coverage, error) {
	conn, err := s.helper.dialer(ctx)
	if err != nil {
		return nil, plane.Coverage{}, err
	}
	// The handshake waits up to responseDeadline for a helper that is still
	// starting; a caller that gives up must not be held for it.
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	if err := writeFrame(conn, Request{
		Version: protocolVersion, Op: op,
	}, requestDeadline); err != nil {
		_ = conn.Close()
		return nil, plane.Coverage{}, err
	}
	var header Response
	if err := readFrame(conn, &header, responseDeadline); err != nil {
		_ = conn.Close()
		return nil, plane.Coverage{}, fmt.Errorf("acquire: read event stream header: %w", err)
	}
	if header.Error != "" {
		_ = conn.Close()
		if header.Error == errUnsupportedOperation {
			return nil, plane.Coverage{}, fmt.Errorf("%w: %s", errHelperLacksOp, op)
		}
		return nil, plane.Coverage{}, fmt.Errorf("acquire: helper refused the event stream: %s", header.Error)
	}
	var frame eventStreamFrame
	if err := json.Unmarshal(header.Body, &frame); err != nil || frame.Coverage == nil {
		_ = conn.Close()
		return nil, plane.Coverage{}, errors.New("acquire: helper opened an event stream without stating its coverage")
	}
	return conn, decodeCoverage(*frame.Coverage), nil
}

// drain reads event frames until the stream ends. A coverage-only frame
// replaces the coverage the helper stated: its backend changed mid-stream
// (Tetragon fell back to cn_proc, or came back), and the stream itself goes
// on.
func (s *helperPlaneSource) drain(ctx context.Context, conn net.Conn) {
	defer s.buffer.Close()
	for {
		if ctx.Err() != nil {
			return
		}
		var response Response
		// No read deadline: a quiet host legitimately produces no events for
		// a long time, and treating silence as failure would drop a working
		// stream precisely when there is nothing to report.
		_ = conn.SetReadDeadline(time.Time{})
		if err := readFrame(conn, &response, 0); err != nil {
			return
		}
		if response.Error != "" {
			return
		}
		var frame eventStreamFrame
		if err := json.Unmarshal(response.Body, &frame); err != nil {
			continue
		}
		if frame.Coverage != nil {
			// The coverage of the helper source changed mid-stream: the
			// Tetragon backend fell back to cn_proc or came back, or a
			// reader fell behind (GAP-1473).
			coverage := decodeCoverage(*frame.Coverage)
			s.mu.Lock()
			s.coverage = coverage
			s.mu.Unlock()
		}
		switch {
		case frame.Event != nil:
			s.buffer.Push(decodeEvent(*frame.Event))
		case frame.PolicyEvent != nil:
			// The member names the owner; the event cannot claim another.
			event := decodeEvent(*frame.PolicyEvent)
			event.PolicyOwner, event.Kind = plane.PolicyOwnerCustomer, plane.KindPolicyEvent
			s.buffer.Push(event)
		case frame.ImageDigest != nil:
			// The member names the kind: only the image digest fields of
			// an earlier exec, never a process event (GAP-0067).
			wire := frame.ImageDigest
			s.buffer.Push(plane.Event{
				Kind: plane.KindImageDigest, PID: wire.PID, At: decodeEvent(*wire).At,
				ImageSHA256: wire.ImageSHA256, ImageVersion: wire.ImageVersion,
				ImageDigestState: plane.DigestState(wire.ImageDigestState),
			})
		}
	}
}

// Events is the delivery channel.
func (s *helperPlaneSource) Events() <-chan plane.Event { return s.buffer.Events() }

// Coverage reports what the helper said it was delivering, annotated so an
// operator can see the acquisition ran out of process.
func (s *helperPlaneSource) Coverage() plane.Coverage {
	s.mu.Lock()
	defer s.mu.Unlock()
	coverage := s.coverage
	if coverage.Mechanism != "" {
		coverage.Mechanism += " (via the sensor helper)"
	}
	// The gateway's own buffer for the helper's stream, in the words every
	// source uses (GAP-0071, cowork-1-0-8 GAP-0072).
	return plane.WithBufferDrops(coverage, s.buffer.Dropped(), plane.HelperStreamBuffer)
}

// Close ends the subscription.
func (s *helperPlaneSource) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	conn := s.conn
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	s.wg.Wait()
	return nil
}
