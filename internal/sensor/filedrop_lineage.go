// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"github.com/defenseclaw/defenseclaw/internal/sensor/agentchain"
	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

// fileDropSession names a session across polls. Linux compares a PID and
// procfs birth tick. Other platforms use the host tracker's instance ID.
type fileDropSession struct {
	instance uint64
	pid      int
	ticks    uint64
}

type fileDropLineage struct {
	agentchain.Lineage
	session          fileDropSession
	actorTicks       uint64
	rootTicks        uint64
	sessionRootTicks uint64
}

func (l fileDropLineage) nativeActor(pid int) fileDropSession {
	if l.actorTicks != 0 {
		return fileDropSession{pid: pid, ticks: l.actorTicks}
	}
	return fileDropSession{}
}

type nativeFileDropIdentity struct {
	ticks uint64
	uid   int
}

type nativeFileDropAnchor struct {
	identity nativeFileDropIdentity
	session  fileDropSession
}

// The tracker admits only identities verified by the current Linux poll.
// Anchors remember the last verified session for still-visible processes.
type nativeFileDropSnapshot struct {
	identities map[int]nativeFileDropIdentity
	anchors    map[int]nativeFileDropAnchor
	lineage    *agentchain.Tracker
}

func newNativeFileDropSnapshot(processes []procprobe.Process, previous *nativeFileDropSnapshot) *nativeFileDropSnapshot {
	identities := make(map[int]nativeFileDropIdentity, len(processes))
	for _, process := range processes {
		if _, seen := identities[process.PID]; seen {
			identities[process.PID] = nativeFileDropIdentity{}
		} else if process.PID > 0 && process.NativeStartTicks != 0 && !process.StartedAt.IsZero() &&
			process.EffectiveUID != nil && *process.EffectiveUID > 0 {
			identities[process.PID] = nativeFileDropIdentity{ticks: process.NativeStartTicks, uid: *process.EffectiveUID}
		} else {
			identities[process.PID] = nativeFileDropIdentity{}
		}
	}
	rows := make([]agentchain.ProcessRow, 0, len(identities))
	for _, process := range processes {
		identity := identities[process.PID]
		if identity.ticks == 0 {
			continue
		}
		ppid := process.PPID
		parent := identities[ppid]
		if ppid == process.PID || parent.ticks == 0 || parent.ticks > identity.ticks || parent.uid != identity.uid {
			ppid = 0
		}
		rows = append(rows, agentchain.ProcessRow{
			PID: process.PID, PPID: ppid, Name: process.Name, Cmdline: process.Cmdline,
			Start: process.StartedAt, UID: process.EffectiveUID,
		})
	}
	tracker := agentchain.NewTracker()
	tracker.ObserveProcessTable(rows)
	anchors := make(map[int]nativeFileDropAnchor)
	if previous != nil {
		for pid, anchor := range previous.anchors {
			if identity, seen := identities[pid]; seen && (identity.ticks == 0 || identity == anchor.identity) {
				anchors[pid] = anchor
			}
		}
	}
	// Preserve session membership for a still-verified actor when a parent
	// exits or the actor is reparented. A reused PID learns a fresh session.
	for _, row := range rows {
		if _, anchored := anchors[row.PID]; anchored {
			continue
		}
		if lineage, ok := tracker.Lineage(row.PID, ""); ok {
			pid := lineage.SessionRoot.PID
			session := fileDropSession{pid: pid, ticks: identities[pid].ticks}
			if anchor, anchored := anchors[pid]; anchored {
				session = anchor.session
			}
			anchors[row.PID] = nativeFileDropAnchor{identity: identities[row.PID], session: session}
		}
	}
	return &nativeFileDropSnapshot{identities: identities, anchors: anchors, lineage: tracker}
}

func (h *hostPlane) fileDropLineage(pid int, execID string) (fileDropLineage, bool) {
	if !h.nativeFileDropOn {
		lineage, ok := h.tracker.Lineage(pid, execID)
		return fileDropLineage{Lineage: lineage, session: fileDropSession{instance: lineage.SessionInstance}}, ok
	}
	snapshot := h.nativeFileDrops.Load()
	if snapshot == nil {
		return fileDropLineage{}, false
	}
	lineage, ok := snapshot.lineage.Lineage(pid, "")
	if !ok {
		return fileDropLineage{}, false
	}
	actor := snapshot.identities[pid]
	root := snapshot.identities[lineage.RootPID]
	session := snapshot.identities[lineage.SessionRoot.PID]
	if actor.ticks == 0 || root.ticks == 0 || session.ticks == 0 ||
		actor.uid != root.uid || actor.uid != session.uid {
		return fileDropLineage{}, false
	}
	// The process tracker is rebuilt every poll, so its numeric instance
	// IDs cannot be used across polls by these observations.
	lineage.ActorInstance.ID = actor.ticks
	return fileDropLineage{
		Lineage: lineage, actorTicks: actor.ticks, rootTicks: root.ticks,
		sessionRootTicks: session.ticks, session: snapshot.anchors[pid].session,
	}, true
}
