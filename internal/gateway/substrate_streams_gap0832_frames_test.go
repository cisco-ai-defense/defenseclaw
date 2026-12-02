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

import "testing"

// TestGAP0832FramesCountOnlyData: the head and data frames count as
// activity, control frames (ping, pong, close) do not, wherever the reads
// split a header; a stream it cannot follow counts every byte.
func TestGAP0832FramesCountOnlyData(t *testing.T) {
	feedSplit := func(f *wsFrames, b []byte) bool {
		any := false
		for i := range b { // one byte at a time: every header split
			any = f.feed(b[i:i+1]) || any
		}
		return any
	}
	for _, split := range []bool{false, true} {
		feed := func(f *wsFrames, b []byte) bool {
			if split {
				return feedSplit(f, b)
			}
			return f.feed(b)
		}
		rd := wsFrames{response: true}
		if !feed(&rd, []byte(wsTestResponse)) {
			t.Fatal("the upgrade answer is activity")
		}
		for _, fr := range [][]byte{wsFrame(0x9, false, []byte("ka")), wsFrame(0xa, false, nil), wsFrame(0x9, false, make([]byte, 125))} {
			if feed(&rd, fr) {
				t.Fatalf("split=%v: a control frame %x counted as data", split, fr[:2])
			}
		}
		for _, fr := range [][]byte{wsFrame(0x2, false, []byte("data")), wsFrame(0x1, false, make([]byte, 300)), wsFrame(0x2, false, make([]byte, 70000)), wsFrame(0x2, false, nil)} {
			if !feed(&rd, fr) {
				t.Fatalf("split=%v: a data frame of %d bytes did not count", split, len(fr))
			}
		}
		if feed(&rd, wsFrame(0x9, false, nil)) {
			t.Fatalf("split=%v: a ping after data counted", split)
		}
		wr := wsFrames{}
		if !feed(&wr, []byte(wsTestRequest)) || feed(&wr, wsFrame(0x9, true, []byte("x"))) || !feed(&wr, wsFrame(0x2, true, []byte("abc"))) {
			t.Fatalf("split=%v: the client direction (masked frames) is misread", split)
		}
	}
	// Streams it cannot follow count every byte, as before.
	notUpgraded := wsFrames{response: true}
	notUpgraded.feed([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\n"))
	if !notUpgraded.feed(wsFrame(0x9, false, nil)) {
		t.Fatal("after a non-101 answer every byte must count")
	}
	// A control frame longer than 125 bytes or without FIN cannot hide
	// the data after it as control payload.
	for _, bad := range [][]byte{{0x89, 0x7f, 0x40, 0, 0, 0, 0, 0, 0, 0}, {0x89, 126, 0x01, 0x00}, {0x09, 0x00}} {
		f := wsFrames{response: true}
		f.feed([]byte(wsTestResponse))
		f.feed(bad)
		if !f.feed(wsFrame(0x2, false, []byte("data"))) || !f.feed(wsFrame(0x9, false, nil)) {
			t.Fatalf("after the bad control frame %x the stream must count every byte", bad)
		}
	}
	reserved := wsFrames{response: true}
	reserved.feed([]byte(wsTestResponse))
	if !reserved.feed([]byte{0x83, 0x00}) || !reserved.feed(wsFrame(0x9, false, nil)) {
		t.Fatal("after a reserved opcode every byte must count")
	}
}
