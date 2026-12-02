// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"testing"
)

// verdictTableReq is one tool call of a verdict table: the tool and its input.
type verdictTableReq struct {
	tool string
	args map[string]any
}

func verdictTableBash(cmd string) verdictTableReq {
	return verdictTableReq{tool: "Bash", args: map[string]any{"command": cmd}}
}

func (r verdictTableReq) key() string {
	raw, _ := json.Marshal(r.args) // map keys sort, so equal inputs give one key
	return r.tool + " " + string(raw)
}

// verdictTableMaxWorkers bounds the calls in flight: past it the audit stores
// only queue more writers.
const verdictTableMaxWorkers = 8

// verdictTableAnswers answers each distinct call of reqs once with call, several
// calls at a time (GOMAXPROCS, at most verdictTableMaxWorkers), and returns the
// lookup of those answers, which fails the test for a call it was not given.
// The verdict tables of these tests make thousands of whole hook calls (a
// handler call, its evaluation and its audit writes). One at a time they kept
// under one CPU of a 4-vCPU hosted runner busy, and under -race one table
// passed the time a CI shard has (595 s). The handlers serve concurrent
// calls as the gateway does, every call has its own session, and each
// answer is still checked on the test goroutine.
func verdictTableAnswers(t *testing.T, reqs []verdictTableReq, call func(tool string, args map[string]any) map[string]string) func(tool string, args map[string]any) map[string]string {
	t.Helper()
	index := map[string]int{}
	var distinct []verdictTableReq
	for _, r := range reqs {
		if _, ok := index[r.key()]; !ok {
			index[r.key()] = len(distinct)
			distinct = append(distinct, r)
		}
	}
	answers := make([]map[string]string, len(distinct))
	workers := min(runtime.GOMAXPROCS(0), verdictTableMaxWorkers, len(distinct))
	next := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				answers[i] = call(distinct[i].tool, distinct[i].args)
			}
		}()
	}
	for i := range distinct {
		next <- i
	}
	close(next)
	wg.Wait()
	return func(tool string, args map[string]any) map[string]string {
		t.Helper()
		i, ok := index[verdictTableReq{tool: tool, args: args}.key()]
		if !ok {
			t.Fatalf("%s %v: no answer (the call is missing from the table)", tool, args)
		}
		return answers[i]
	}
}

// verdictTableConnectors are the connectors fx12Cred4Call sends to.
// det111Handlers builds a server (its own audit store and rule pack) for each
// of the 11 connectors of shapeParityConnectors; under -race that took about
// 13 s per tier, most of a small table. A table that asks three connectors
// builds those three, in the order of shapeParityConnectors, so openclaw is
// still the last server built and leaves the live generation det111Handlers
// leaves.
var verdictTableConnectors = []string{"claudecode", "codex", "openclaw"}

// verdictTableHandlers is det111Handlers for verdictTableConnectors.
func verdictTableHandlers(t *testing.T, p gap0437Pack) map[string]http.HandlerFunc {
	t.Helper()
	handlers, _ := det111HandlersOf(t, p, verdictTableConnectors)
	return handlers
}

// verdictTableTiers are the tiers of gap0437Packs. A table split by tier has
// a test for each, so one test is a small part of a CI shard.
var verdictTableTiers = []string{"default", "strict", "permissive", "managed", "managed-strict"}

// verdictTablePack is the pack of gap0437Packs named tier.
func verdictTablePack(t *testing.T, tier string) gap0437Pack {
	t.Helper()
	for _, p := range gap0437Packs {
		if p.name == tier {
			return p
		}
	}
	t.Fatalf("no tier %q in gap0437Packs", tier)
	return gap0437Pack{}
}

// A tier added to gap0437Packs needs its test in every table split by tier,
// and verdictTableConnectors keep the order and the last connector of
// shapeParityConnectors.
func TestVerdictTableTiersAndConnectorsFollowTheProbe(t *testing.T) {
	var tiers []string
	for _, p := range gap0437Packs {
		tiers = append(tiers, p.name)
	}
	if !slices.Equal(tiers, verdictTableTiers) {
		t.Errorf("gap0437Packs tiers %v, the tables split by tier test %v: add the tests of the new tier", tiers, verdictTableTiers)
	}
	last := -1
	for _, conn := range verdictTableConnectors {
		i := slices.Index(shapeParityConnectors, conn)
		if i <= last {
			t.Errorf("verdictTableConnectors %v: %s is not in shapeParityConnectors order", verdictTableConnectors, conn)
		}
		last = i
	}
	if last != len(shapeParityConnectors)-1 {
		t.Errorf("verdictTableConnectors %v must end with %s, the last server det111Handlers builds", verdictTableConnectors, shapeParityConnectors[len(shapeParityConnectors)-1])
	}
}
