// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package plane

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestESOpenFileDropAccess(t *testing.T) {
	t.Parallel()
	uid := 501
	for _, test := range []struct {
		name        string
		flags       int32
		mode        uint32
		truncated   bool
		invalidTime bool
		disabled    bool
		access      FileAccess
	}{
		{name: "read-only regular file", flags: 1, mode: 0o100600, access: FileAccessRead},
		{name: "read-write open supplies no file-drop evidence", flags: 3, mode: 0o100600},
		{name: "write-only open supplies no file-drop evidence", flags: 2, mode: 0o100600},
		{name: "no mode evidence", flags: 0, mode: 0o100600},
		{name: "directory", flags: 1, mode: 0o040700},
		{name: "path truncated", flags: 1, mode: 0o100600, truncated: true},
		{name: "no source time", flags: 1, mode: 0o100600, invalidTime: true},
		{name: "opt out", flags: 1, mode: 0o100600, disabled: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			message := esMessage{EventType: esEventTypeNotifyOpen, Time: "2026-09-09T22:15:04.123456789Z", Event: json.RawMessage(fmt.Sprintf(`{
				"open": {"fflag": %d, "file": {"path": "/test/note.txt", "path_truncated": %t,
				"stat": {"st_mode": %d, "st_dev": 2, "st_ino": 40}}}}`, test.flags, test.truncated, test.mode))}
			message.Process.AuditToken.EUID = &uid
			if test.invalidTime {
				message.Time = ""
			}
			var pathAllowed func(string, int) bool
			if !test.disabled {
				pathAllowed = func(path string, _ int) bool { return esWithinFileDropRoots([]string{"/test/"}, path) }
			}
			event, ok := translateES(message, []string{"/test/"}, nil, pathAllowed)
			if !ok || event.Kind != KindFileRead || event.FileAccess != test.access {
				t.Fatalf("unexpected event: %+v, accepted %v", event, ok)
			}
			if test.access != "" && (event.FileDevice != 2 || event.FileInode != 40) {
				t.Fatalf("file identity missing: %+v", event)
			}
		})
	}
}

func TestESWriteAndReadOutsideTacticPaths(t *testing.T) {
	t.Parallel()
	uid, other := 501, 502
	for _, test := range []struct {
		name        string
		path        string
		eventType   int
		flags       int32
		mode        uint32
		truncated   bool
		invalidTime bool
		off         bool
		owner       *int
		access      FileAccess
	}{
		{name: "native write", path: "/private/tmp/drop/note.txt", eventType: 33, mode: 0o100600, owner: &uid, access: FileAccessWrite},
		{name: "read intent", path: "/private/tmp/drop/note.txt", eventType: 10, flags: 1, mode: 0o100600, owner: &uid, access: FileAccessRead},
		{name: "bare write open", path: "/private/tmp/drop/note.txt", eventType: 10, flags: 2, mode: 0o100600, owner: &uid},
		{name: "outside watched scope", path: "/private/tmp/drop-other/note.txt", eventType: 33, mode: 0o100600, owner: &uid},
		{name: "path truncated", path: "/private/tmp/drop/note.txt", eventType: 33, mode: 0o100600, owner: &uid, truncated: true},
		{name: "no source time", path: "/private/tmp/drop/note.txt", eventType: 33, mode: 0o100600, owner: &uid, invalidTime: true},
		{name: "not regular", path: "/private/tmp/drop/fifo", eventType: 33, mode: 0o010600, owner: &uid},
		{name: "wrong effective uid", path: "/private/tmp/drop/note.txt", eventType: 33, mode: 0o100600, owner: &other},
		{name: "no effective uid", path: "/private/tmp/drop/note.txt", eventType: 33, mode: 0o100600},
		{name: "disabled", path: "/private/tmp/drop/note.txt", eventType: 33, mode: 0o100600, owner: &uid, off: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			file := fmt.Sprintf(`{"path": %q, "path_truncated": %t, "stat": {"st_mode": %d, "st_dev": 2, "st_ino": 40}}`,
				test.path, test.truncated, test.mode)
			payload := fmt.Sprintf(`{"write": {"target": %s}}`, file)
			if test.eventType == 10 {
				payload = fmt.Sprintf(`{"open": {"fflag": %d, "file": %s}}`, test.flags, file)
			}
			message := esMessage{EventType: test.eventType, Time: "2026-09-09T22:15:04.123456789Z", Event: json.RawMessage(payload)}
			message.Process.AuditToken.EUID = test.owner
			if test.invalidTime {
				message.Time = ""
			}
			var pathAllowed func(string, int) bool
			if !test.off {
				pathAllowed = func(path string, actor int) bool {
					return actor == uid && esWithinFileDropRoots([]string{"/private/tmp/drop"}, path)
				}
			}
			event, ok := translateES(message, []string{"/test/"}, nil, pathAllowed)
			if test.access == "" {
				if ok || event.Kind != "" || event.Path != "" {
					t.Fatalf("unexpected out-of-scope event: %+v", event)
				}
				return
			}
			wantEvidence := FileAccessEvidence("")
			if test.access == FileAccessWrite {
				wantEvidence = FileAccessEvidenceESWrite
			}
			if !ok || event.Kind != KindFileAccess || event.FileAccess != test.access || event.FileAccessEvidence != wantEvidence ||
				event.FileDevice != 2 || event.FileInode != 40 {
				t.Fatalf("unexpected supplemental file evidence: %+v", event)
			}
		})
	}
}
