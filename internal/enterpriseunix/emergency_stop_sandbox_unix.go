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

//go:build !windows

package enterpriseunix

import (
	"context"
	"sort"
	"sync"
)

// EmergencyStopSandboxesOnHost is EmergencyStopSandboxes on this host's
// production environment (NewEnv).
func EmergencyStopSandboxesOnHost(ctx context.Context, goos, productVersion string, opts EmergencyStopSandboxesOptions) (EmergencyStopSandboxesResult, error) {
	env, err := NewEnv(goos, productVersion)
	if err != nil {
		return EmergencyStopSandboxesResult{}, err
	}
	return env.EmergencyStopSandboxes(ctx, opts), nil
}

// EmergencyStopSandboxes stops the running sandboxes of every account the
// stop covers (opts.Covers), each through its sandbox daemon, a bounded
// number at once and each within its bound. An account whose daemon
// reports nothing running is left as it is; one whose daemon cannot say is
// stopped as if a sandbox ran. ctx bounds the whole fan-out; an account it
// did not reach in time is reported failed.
func (e *Env) EmergencyStopSandboxes(ctx context.Context, opts EmergencyStopSandboxesOptions) EmergencyStopSandboxesResult {
	ops := e.sandboxOps()
	per := opts.PerAccount
	if per <= 0 {
		per = stopSandboxesTimeout
	}
	parallel := opts.Parallel
	if parallel <= 0 {
		parallel = 4
	}
	var covered []SandboxAccount
	for _, a := range ops.Accounts(ctx) {
		if opts.Covers != nil {
			var groups []string
			known := false
			if opts.NeedGroups {
				if g, err := ops.Groups(ctx, a); err == nil {
					groups, known = g, true
				}
			}
			if !opts.Covers(EmergencyStopAccount{Name: a.Name, UID: a.UID}, groups, known) {
				continue
			}
		}
		covered = append(covered, a)
	}
	results := make([]EmergencyStopSandboxAccount, len(covered))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, a := range covered {
		results[i].UID = a.UID
		if err := ctx.Err(); err != nil {
			results[i].Error = "the Emergency Stop sandbox fan-out ran out of time before this account: " + err.Error()
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			results[i].Error = "the Emergency Stop sandbox fan-out ran out of time before this account: " + ctx.Err().Error()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			actx, cancel := context.WithTimeout(ctx, per)
			defer cancel()
			if st, err := ops.Status(actx, a); err == nil && st.busy() == 0 {
				results[i].Idle = true
				return
			}
			stopped, err := ops.StopSandboxes(actx, a)
			results[i].Stopped = stopped
			if err != nil {
				results[i].Error = err.Error()
			}
		}()
	}
	wg.Wait()
	out := EmergencyStopSandboxesResult{Accounts: results}
	for _, r := range results {
		out.Stopped += len(r.Stopped)
		if r.Error != "" {
			out.Failed++
		}
	}
	sort.Slice(out.Accounts, func(i, j int) bool { return out.Accounts[i].UID < out.Accounts[j].UID })
	return out
}
