// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package plane

import (
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const securityAuditingProvider = "Microsoft-Windows-Security-Auditing"

// addSecurityFileDropAccess adds qualified 4663 data-access evidence. Unlike
// the broader tactic classification, this requires the numeric AccessMask
// for a single data direction. The Security log names an object path and
// account, but it does not distinguish regular files from directories,
// identify the file across replacement, or prove a transfer.
func addSecurityFileDropAccess(record securityRecord, event *Event, roots []string) {
	if record.EventID != eventObjectAccessed || record.Provider.Name != securityAuditingProvider ||
		record.data("ObjectServer") != "Security" || record.data("ObjectType") != "File" ||
		event.PID <= 0 || !securityFileDropSID(event.UserSID) {
		return
	}
	pid, ok := parseSecurityUint32(record.data("ProcessId"))
	if !ok || pid != uint64(event.PID) {
		return
	}
	const readData = 0x1
	mask, ok := parseSecurityUint32(record.data("AccessMask"))
	if !ok || mask&(accessDelete|accessDeleteChild) != 0 {
		return
	}
	var access FileAccess
	switch mask & (readData | accessWriteData | accessAppendData) {
	case readData:
		access = FileAccessRead
	case accessWriteData, accessAppendData, accessWriteData | accessAppendData:
		access = FileAccessWrite
	default:
		return
	}
	// Baseline Plane C uses receipt time when a timestamp is missing. A
	// handoff ordering must use the event's own timestamp.
	at, err := time.Parse(time.RFC3339Nano, record.Created.SystemTime)
	if err != nil || at.IsZero() {
		return
	}
	path, ok := AuditFileDropPath(event.Path)
	if !ok || !slices.ContainsFunc(roots, func(root string) bool {
		return len(path) > len(root) && path[len(root)] == '\\' && strings.HasPrefix(path, root)
	}) {
		return
	}
	event.FileAccess = access
	event.FileAccessEvidence = FileAccessEvidenceAuditPath
}

// AuditFileDropPath validates a drive-qualified path without resolving or
// opening it. Fold only the drive letter because NTFS directories can contain
// case-sensitive names. The caller checks that the configured drive is fixed.
func AuditFileDropPath(path string) (string, bool) {
	if len(path) < 4 || len(path) > 4096 || path[1:3] != `:\` ||
		(path[0] < 'A' || path[0] > 'Z') && (path[0] < 'a' || path[0] > 'z') ||
		strings.ContainsAny(path[3:], `/:*?<>"|`) || strings.ContainsFunc(path, unicode.IsControl) {
		return "", false
	}
	for component := range strings.SplitSeq(path[3:], `\`) {
		name := strings.ToLower(component)
		if name == "" || name == ".git" || component != strings.TrimRight(component, " .") ||
			securityFileDropReservedName(name) {
			return "", false
		}
	}
	return strings.ToUpper(path[:1]) + path[1:], true
}

func securityFileDropReservedName(component string) bool {
	base, _, _ := strings.Cut(component, ".")
	base = strings.TrimRight(base, " ")
	switch base {
	case "con", "prn", "aux", "nul", "conin$", "conout$", "clock$":
		return true
	}
	if len(base) < 4 || base[:3] != "com" && base[:3] != "lpt" {
		return false
	}
	port := base[3:]
	return len(port) == 1 && port[0] >= '0' && port[0] <= '9' ||
		port == "¹" || port == "²" || port == "³"
}

func securityFileDropSID(sid string) bool {
	if !strings.HasPrefix(sid, "S-1-") || len(sid) > 184 {
		return false
	}
	parts := strings.Split(sid[4:], "-")
	if len(parts) < 2 || len(parts) > 16 {
		return false
	}
	if _, err := strconv.ParseUint(parts[0], 10, 48); err != nil {
		return false
	}
	for _, part := range parts[1:] {
		if _, err := strconv.ParseUint(part, 10, 32); err != nil {
			return false
		}
	}
	return true
}
