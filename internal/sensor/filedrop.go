// Copyright 2026 Cisco Systems, Inc. and its affiliates
// Copyright (c) 2026 Mike Storm. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"crypto/sha256"
	"path/filepath"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/sensor/tactics"
)

const maxFileDropWrites = 4096

type fileDropKey struct {
	uid      int
	sid      string
	evidence plane.FileAccessEvidence
	device   int64
	inode    uint64
	path     [sha256.Size]byte
}

type fileDropWrite struct {
	session fileDropSession
	actor   fileDropSession
	at      time.Time
}

// observeFileDrop correlates two authorized Plane C observations. The
// original path is used only in memory for matching and is never opened or
// added to a finding. Path-only audit evidence is a distinct, weaker match.
func (h *hostPlane) observeFileDrop(event plane.Event) {
	if event.At.IsZero() || (event.Outcome != "" && event.Outcome != plane.OutcomeObserved) {
		return
	}
	lineage, attributed := h.fileDropLineage(event.PID, event.ExecID)
	if !attributed || lineage.session == (fileDropSession{}) {
		return
	}
	instance := lineage.ActorInstance
	start := instance.Start
	if start.IsZero() {
		start = instance.Born
	}
	if instance.ID == 0 || start.IsZero() || event.At.Before(start) {
		return
	}
	key, ok := qualifiedFileDropKey(event, lineage)
	if !ok || (!h.fileDropBrokered && h.worktrees.Suppresses(event)) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	previous, known := h.fileDrops[key]
	actor := lineage.nativeActor(event.PID)
	switch event.FileAccess {
	case plane.FileAccessWrite:
		if (known && !event.At.After(previous.at)) || (!known && len(h.fileDrops) >= maxFileDropWrites) {
			return
		}
		if h.fileDrops == nil {
			h.fileDrops = make(map[fileDropKey]fileDropWrite)
		}
		h.fileDrops[key] = fileDropWrite{session: lineage.session, actor: actor, at: event.At}
	case plane.FileAccessRead:
		if !known || previous.session == lineage.session || (actor.ticks != 0 && previous.actor == actor) ||
			!event.At.After(previous.at) ||
			event.At.Sub(previous.at) > h.window {
			return
		}
		match := fileDropObservation(event.FileAccessEvidence)
		for _, fragment := range fileDropCachePaths {
			if strings.Contains(event.Path, fragment) {
				match.Confidence = .6
				break
			}
		}
		event.Path = ""
		// The relationship belongs to the reader's finding. It is neither
		// an ordered chain stage nor evidence that any bytes were transferred.
		h.recordFileDropLocked(event, lineage, match, event.At)
	}
}

func qualifiedFileDropKey(event plane.Event, lineage fileDropLineage) (fileDropKey, bool) {
	key := fileDropKey{evidence: event.FileAccessEvidence}
	switch event.FileAccessEvidence {
	case plane.FileAccessEvidenceAuditPath:
		// Audit records are replayable by the reader and identify a PID,
		// not a process birth. Require a native birth and the root SID.
		path, ok := plane.AuditFileDropPath(event.Path)
		if !ok || lineage.ActorInstance.Start.IsZero() || event.UserSID == "" ||
			!strings.EqualFold(event.UserSID, lineage.SessionRoot.UserSID) {
			return key, false
		}
		key.sid = strings.ToUpper(event.UserSID)
		key.path = sha256.Sum256([]byte(path))
	case plane.FileAccessEvidenceKernelIO, plane.FileAccessEvidenceESWrite, "":
		if event.FileDevice == 0 || event.FileInode == 0 || event.UID == nil || *event.UID <= 0 ||
			lineage.SessionRoot.UID == nil || *lineage.SessionRoot.UID != *event.UID || !fileDropPath(event.Path) {
			return key, false
		}
		if event.FileAccessEvidence == plane.FileAccessEvidenceKernelIO {
			if lineage.actorTicks != 0 {
				if event.NativeStartTicks != lineage.actorTicks {
					return key, false
				}
			} else if event.StartNS <= 0 || !lineage.ActorInstance.Start.Equal(time.Unix(0, event.StartNS)) {
				return key, false
			}
		}
		if event.FileAccessEvidence == plane.FileAccessEvidenceESWrite {
			if event.FileAccess != plane.FileAccessWrite {
				return key, false
			}
			// Endpoint Security writes and read-capable opens describe the
			// same file through different events.
			key.evidence = ""
		} else if event.FileAccessEvidence == "" && event.FileAccess != plane.FileAccessRead {
			return key, false
		}
		key.uid, key.device, key.inode = *event.UID, event.FileDevice, event.FileInode
		// Require the same pathname as an additional guard against reuse
		// of a device and inode after a file is removed.
		key.path = sha256.Sum256([]byte(event.Path))
	default:
		return key, false
	}
	return key, true
}

func fileDropObservation(evidence plane.FileAccessEvidence) tactics.Match {
	match := tactics.Match{SignalID: "agent_shared_channel_use_local", Confidence: 1}
	switch evidence {
	case plane.FileAccessEvidenceAuditPath:
		match.Title = "agent sessions accessed the same audited path"
		match.Detail = "a distinct agent session was previously observed using write access at the same path"
		match.Confidence = .6
	case plane.FileAccessEvidenceKernelIO:
		match.Title = "agent sessions modified and read the same file"
		match.Detail = "the source received a modification before a read of the same file by a distinct agent session"
	default:
		match.Title = "an agent session opened a file another session wrote"
		match.Detail = "a distinct agent session was observed writing the same file before this read-capable open"
	}
	return match
}

var fileDropCachePaths = []string{
	"/.cache/", "/.npm/", "/.cargo/registry/", "/.gem/", "/.m2/", "/.nuget/packages/", "/go/pkg/mod/",
}

func fileDropPath(path string) bool {
	if len(path) > 4096 || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
		return false
	}
	path = filepath.ToSlash(path)
	for _, prefix := range []string{"/dev", "/proc", "/sys", "/var/run", "/private/var/run"} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return false
		}
	}
	return !strings.Contains(path+"/", "/.git/")
}
