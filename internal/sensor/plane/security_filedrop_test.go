// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package plane

import (
	"encoding/xml"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSecurityFileDropAuditAccess(t *testing.T) {
	t.Parallel()
	const (
		validPath = `C:\Users\alice\Workspace\handoff.txt`
		validSID  = "S-1-5-21-1-2-3-1001"
		validTime = "2026-11-28T19:30:03.456Z"
	)
	for _, tc := range []struct {
		name, provider, objectType, path, mask, sid, at string
		want                                            FileAccess
	}{
		{"read data", securityAuditingProvider, "File", validPath, "0x120089", validSID, validTime, FileAccessRead},
		{"write data", securityAuditingProvider, "File", validPath, "0x2", validSID, validTime, FileAccessWrite},
		{"append data", securityAuditingProvider, "File", validPath, "0x4", validSID, validTime, FileAccessWrite},
		{"write and append data", securityAuditingProvider, "File", validPath, "0x6", validSID, validTime, FileAccessWrite},
		{"mixed directions", securityAuditingProvider, "File", validPath, "0x3", validSID, validTime, ""},
		{"object attribute read", securityAuditingProvider, "File", validPath, "0x80", validSID, validTime, ""},
		{"object attribute write", securityAuditingProvider, "File", validPath, "0x100", validSID, validTime, ""},
		{"delete and write", securityAuditingProvider, "File", validPath, "0x10002", validSID, validTime, ""},
		{"missing numeric access mask", securityAuditingProvider, "File", validPath, "", validSID, validTime, ""},
		{"different provider", "AnotherProvider", "File", validPath, "0x2", validSID, validTime, ""},
		{"registry key", securityAuditingProvider, "Key", validPath, "0x2", validSID, validTime, ""},
		{"outside watched scope", securityAuditingProvider, "File", `C:\Users\unwatched\handoff.txt`, "0x2", validSID, validTime, ""},
		{"prefix collision", securityAuditingProvider, "File", `C:\Users\alice2\handoff.txt`, "0x2", validSID, validTime, ""},
		{"case-sensitive scope", securityAuditingProvider, "File", `C:\Users\Alice\handoff.txt`, "0x2", validSID, validTime, ""},
		{"root itself", securityAuditingProvider, "File", `C:\Users\alice`, "0x2", validSID, validTime, ""},
		{"Git internals", securityAuditingProvider, "File", `C:\Users\alice\.Git\index`, "0x2", validSID, validTime, ""},
		{"unknown SID", securityAuditingProvider, "File", validPath, "0x2", nullSID, validTime, ""},
		{"malformed SID", securityAuditingProvider, "File", validPath, "0x2", "S-1-not-a-sid", validTime, ""},
		{"missing native timestamp", securityAuditingProvider, "File", validPath, "0x2", validSID, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := securityFileDropXML(tc.provider, tc.objectType, tc.path, tc.mask, tc.sid, tc.at)
			record, err := decodeSecurityXML(raw)
			if err != nil {
				t.Fatal(err)
			}
			event, ok := translateSecurityRecord(record)
			if !ok {
				t.Fatal("baseline Plane C record was rejected")
			}
			if event.FileAccess != "" || event.FileAccessEvidence != "" {
				t.Fatalf("baseline Plane C reported an opt-in attribute: %+v", event)
			}
			addSecurityFileDropAccess(record, &event, []string{`C:\Users\alice`})
			if event.FileAccess != tc.want {
				t.Fatalf("FileAccess = %q; want %q", event.FileAccess, tc.want)
			}
			if tc.want != "" {
				if event.FileAccessEvidence != FileAccessEvidenceAuditPath || event.FileDevice != 0 ||
					event.FileInode != 0 || event.UserSID != validSID || event.PID != 0x1a4 ||
					event.Path != validPath || !event.At.Equal(time.Date(2026, 11, 28, 19, 30, 3, 456_000_000, time.UTC)) {
					t.Fatalf("incorrect scope or provenance: %+v", event)
				}
			} else if event.FileAccessEvidence != "" {
				t.Fatalf("rejected observation still supplied evidence: %+v", event)
			}
		})
	}
}

func TestSecurityFileDropAuditPathRejectsUnsafeForms(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		`C:\`, `C:relative.txt`, `C:\Users\alice\..\other.txt`,
		`C:\Users\alice\.\item.txt`, `C:\Users\alice\folder\`,
		`C:\Users\alice\file.txt:ads`, `C:\Users\alice\NUL.txt`,
		`C:\Users\alice\lpt².dat`, `C:\Users\alice\COM1`,
		`C:\Users\alice\part.\item.txt`, `C:\Users\alice\part \item.txt`,
		`C:\Users\alice\a/b.txt`, `C:\Users\alice\a*.txt`,
		`\\server\share\user\item.txt`, `\\?\C:\Users\alice\item.txt`,
		`\\.\C:\Users\alice\item.txt`, `\Device\HarddiskVolume1\Users\alice\item.txt`,
		"C:\\Users\\alice\\item\x00.txt",
	} {
		if _, ok := AuditFileDropPath(path); ok {
			t.Errorf("accepted unsafe path %q", path)
		}
	}
	if got, ok := AuditFileDropPath(`C:\Users\Alice\workspace with spaces\.Hidden.txt`); !ok || got != `C:\Users\Alice\workspace with spaces\.Hidden.txt` {
		t.Fatalf("unexpected canonical path: %q, %t", got, ok)
	}
}

func TestSecurityFileDropAuditPathRequiresProcessAndObjectServer(t *testing.T) {
	t.Parallel()
	raw := securityFileDropXML(securityAuditingProvider, "File", `C:\Users\alice\note.txt`,
		"0x2", "S-1-5-21-1-2-3-1001", "2026-11-28T19:30:03.456Z")
	for _, change := range [][2]string{
		{"0x1a4", "0x100000001"},
		{"0x1a4", "0x0"},
		{">Security</Data>", ">Other</Data>"},
	} {
		record, err := decodeSecurityXML(strings.Replace(raw, change[0], change[1], 1))
		if err != nil {
			t.Fatal(err)
		}
		event, ok := translateSecurityRecord(record)
		if !ok {
			t.Fatal("baseline Plane C record was rejected")
		}
		addSecurityFileDropAccess(record, &event, []string{`C:\Users\alice`})
		if event.FileAccess != "" || event.FileAccessEvidence != "" {
			t.Errorf("reported opt-in access after replacing %q with %q: %+v", change[0], change[1], event)
		}
	}
}

func TestSecurityReaderFileDropAuditAccessIsOptIn(t *testing.T) {
	t.Parallel()
	for _, enabled := range []bool{false, true} {
		log := &fakeSecurityLog{signal: []fakeSecurityRecord{{id: 1, xml: securityFileDropXML(
			securityAuditingProvider, "File", `C:\Users\alice\note.txt`, "0x2", "S-1-5-21-1-2-3-1001",
			"2026-11-28T19:30:03.456Z",
		)}}}
		reader := newSecurityReader(log.open, NewBuffer(), 0)
		t.Cleanup(reader.close)
		if enabled {
			reader.fileDropRoots = []string{`C:\Users\alice`}
		}
		if err := reader.openAll(); err != nil {
			t.Fatal(err)
		}
		reader.pollOnce()
		select {
		case event := <-reader.buffer.Events():
			if event.Kind != KindFileWrite || (event.FileAccessEvidence == FileAccessEvidenceAuditPath) != enabled {
				t.Fatalf("enabled=%t: %+v", enabled, event)
			}
		default:
			t.Fatalf("enabled=%t: Security event was not delivered", enabled)
		}
	}
}

func securityFileDropXML(provider, objectType, path, mask, sid, at string) string {
	var pathXML strings.Builder
	_ = xml.EscapeText(&pathXML, []byte(path))
	return fmt.Sprintf(`<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
		<System><Provider Name="%s"/><EventID>4663</EventID><EventRecordID>1</EventRecordID>
		<TimeCreated SystemTime="%s"/></System><EventData>
		<Data Name="ObjectServer">Security</Data><Data Name="ObjectType">%s</Data>
		<Data Name="ObjectName">%s</Data><Data Name="ProcessId">0x1a4</Data>
		<Data Name="SubjectUserSid">%s</Data><Data Name="AccessMask">%s</Data>
		<Data Name="AccessList">%%%%4417</Data></EventData></Event>`,
		provider, at, objectType, pathXML.String(), sid, mask)
}
