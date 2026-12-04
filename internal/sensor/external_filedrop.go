// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/netprobe"
	"github.com/defenseclaw/defenseclaw/internal/sensor/plane"
	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
	"github.com/defenseclaw/defenseclaw/internal/sensor/tactics"
)

const (
	externalDNSFreshness = 2 * time.Minute
	maxExternalChannels  = 4096
)

type externalAccount struct {
	uid int
	sid string
}

type externalChannel struct {
	account externalAccount
	domain  string
}

type externalReach struct {
	session fileDropSession
	actor   fileDropSession
	at      time.Time
}

// externalChannelTracker holds the two most recent distinct sessions for each
// account and domain, so a repeat from the newest session cannot hide a pair.
// Poll owns all accesses.
type externalChannelTracker map[externalChannel][2]externalReach

func externalFileDropSelected(options Options) bool {
	return !options.SecureClient && options.Config.DNSCapture &&
		options.Config.EffectiveFileDropDetection() && slices.Contains(options.Config.EffectivePlanes(), "b")
}

func (s *Service) externalFileDropEnabled() bool {
	return s.planeBOn && s.hostPlane != nil && s.hostPlane.enableFileDropDetection &&
		s.dnsCache != nil && s.dnsCache.TracksEvidence()
}

// externalFileDropPeers consumes real established socket rows before they are
// combined with kernel observations. The merge discards process births and
// treats its input as established, so it cannot attest an external reach.
func (s *Service) externalFileDropPeers(connections []netprobe.Connection, now time.Time) map[int]map[string]bool {
	if !s.externalFileDropEnabled() {
		return nil
	}
	_, _, running, _ := s.hostPlane.stats()
	if !running {
		return nil
	}
	var peers map[int]map[string]bool
	count := 0
	for _, connection := range connections {
		if connection.PID <= 0 || connection.PID == s.selfPID || connection.RemotePort <= 0 ||
			connection.State != netprobe.StateEstablished || !connection.Public() {
			continue
		}
		domain, known := s.dnsCache.LookupFresh(connection.RemoteIP.String(), now, externalDNSFreshness)
		if !known || !tactics.PublicDropDomain(domain) {
			continue
		}
		if peers == nil {
			peers = make(map[int]map[string]bool)
		}
		domains := peers[connection.PID]
		if domains == nil {
			domains = make(map[string]bool)
			peers[connection.PID] = domains
		}
		if !domains[domain] {
			domains[domain] = true
			count++
			if count == maxExternalChannels {
				break
			}
		}
	}
	return peers
}

func (s *Service) observeExternalFileDrops(
	ctx context.Context, now time.Time, before []procprobe.Process, peers map[int]map[string]bool, sanctioned map[string]bool,
) {
	if len(peers) == 0 {
		return
	}
	// TCP table rows carry a PID only. Check that the actor and session root
	// have the same native birth and account in samples on both sides.
	after, _, err := s.processesForPoll(ctx)
	if err != nil {
		return
	}
	remaining := make(map[int]procprobe.Process, len(after))
	for _, process := range after {
		remaining[process.PID] = process
	}
	stable := make(map[int]procprobe.Process, len(before))
	for _, process := range before {
		current, known := remaining[process.PID]
		account := externalProcessAccount(process)
		if known && account != (externalAccount{}) && account == externalProcessAccount(current) &&
			!process.StartedAt.IsZero() && !process.StartedAt.After(now) && sameExternalBirth(process, current) {
			stable[process.PID] = process
		}
	}
	if s.externalChannels == nil {
		s.externalChannels = make(externalChannelTracker)
	}
	window := s.options.Config.EffectiveChainWindow()
	for key, reaches := range s.externalChannels {
		if now.Sub(reaches[0].at) > window {
			delete(s.externalChannels, key)
		}
	}
	// Match against the preceding polls. Refreshing an established socket
	// below must not hide its previous reach from another session in this
	// poll, and row order does not establish connection order.
	pending := make(externalChannelTracker)
	for _, process := range before {
		domains := peers[process.PID]
		if len(domains) == 0 || stable[process.PID].PID == 0 {
			continue
		}
		lineage, ok := s.hostPlane.fileDropLineage(process.PID, "")
		account := externalProcessAccount(process)
		root := stable[lineage.SessionRoot.PID]
		if !ok || lineage.session == (fileDropSession{}) || lineage.ActorInstance.ID == 0 ||
			root.PID == 0 || account != externalProcessAccount(root) || !externalBirthMatchesLineage(lineage, process, root) {
			continue
		}
		var matched bool
		reach := externalReach{session: lineage.session, actor: lineage.nativeActor(process.PID), at: now}
		for domain := range domains {
			if sanctioned[domain] {
				continue
			}
			key := externalChannel{account: account, domain: domain}
			if s.externalChannels.matches(key, reach, window) {
				matched = true
			}
			pending.remember(key, reach)
		}
		if matched {
			// Host DNS supplies an address association. The signal omits the
			// name, prior process details, and payload or transfer direction.
			match := tactics.Match{
				SignalID: "agent_shared_channel_use_external", Confidence: .5,
				Title:  "agent sessions connected to addresses associated with one cataloged drop service",
				Detail: "recent host DNS associated both sessions' connection addresses with the same cataloged domain",
			}
			s.hostPlane.mu.Lock()
			s.hostPlane.recordFileDropLocked(plane.Event{PID: process.PID}, lineage, match, now)
			s.hostPlane.mu.Unlock()
		}
	}
	for key, reaches := range pending {
		if reaches[1].session != (fileDropSession{}) {
			s.externalChannels.remember(key, reaches[1])
		}
		s.externalChannels.remember(key, reaches[0])
	}
}

func sameExternalBirth(before, after procprobe.Process) bool {
	if before.NativeStartTicks != 0 || after.NativeStartTicks != 0 {
		return before.NativeStartTicks == after.NativeStartTicks
	}
	return before.StartedAt.Equal(after.StartedAt)
}

func externalBirthMatchesLineage(lineage fileDropLineage, actor, sessionRoot procprobe.Process) bool {
	if lineage.actorTicks != 0 {
		return actor.NativeStartTicks == lineage.actorTicks && sessionRoot.NativeStartTicks == lineage.sessionRootTicks
	}
	return lineage.ActorInstance.Start.Equal(actor.StartedAt) &&
		sessionRoot.StartedAt.UnixNano() == lineage.SessionRoot.StartNS
}

func externalProcessAccount(process procprobe.Process) externalAccount {
	if process.UserSID != "" {
		return externalAccount{sid: strings.ToUpper(process.UserSID)}
	}
	if process.EffectiveUID != nil && *process.EffectiveUID > 0 {
		return externalAccount{uid: *process.EffectiveUID}
	}
	return externalAccount{}
}

func (t externalChannelTracker) matches(key externalChannel, reach externalReach, window time.Duration) bool {
	for _, earlier := range t[key] {
		if earlier.session != (fileDropSession{}) && earlier.session != reach.session &&
			(reach.actor.ticks == 0 || earlier.actor != reach.actor) &&
			earlier.at.Before(reach.at) && reach.at.Sub(earlier.at) <= window {
			return true
		}
	}
	return false
}

func (t externalChannelTracker) remember(key externalChannel, reach externalReach) {
	reaches, known := t[key]
	if (!known && len(t) >= maxExternalChannels) || reaches[0].at.After(reach.at) {
		return
	}
	if reaches[0].session != reach.session {
		reaches[1] = reaches[0]
	}
	reaches[0] = reach
	t[key] = reaches
}
