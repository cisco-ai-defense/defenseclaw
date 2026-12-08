// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"bytes"
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/defenseclaw/defenseclaw/internal/psparse"
	"github.com/defenseclaw/defenseclaw/internal/shellparse"
)

type analyzeScopeEntry struct {
	input       Input
	twinCommand string
	facts       Facts
	capture     redirectTargetCapture
	scopeID     uint64
}

const analyzeScopeEntries = 32

var analyzeScope struct {
	active  atomic.Int64
	nextID  atomic.Uint64
	mu      sync.Mutex
	entries []analyzeScopeEntry
}

// BeginCallScope opens a per-hook-call detection front-end scope spanning
// shellparse (POSIX/Bash AST), psparse (PowerShell AST), and actionfacts
// (Analyze / analyzeWithRedirectTargets). Within one hook call, each distinct
// shell/PowerShell command is parsed once and identical actionfacts.Input
// analyses are reused instead of recomputed 10-15 times across actionfacts,
// hookpaths, effects, and gateway readers.
//
// Calling end evicts all entries created by this scope (clearing all per-call
// state when the last active scope closes), so nothing persists across hook
// calls.
func BeginCallScope() (end func()) {
	endShell := shellparse.BeginCallScope()
	endPS := psparse.BeginCallScope()
	id := analyzeScope.nextID.Add(1)
	analyzeScope.active.Add(1)
	var done atomic.Bool
	return func() {
		if !done.CompareAndSwap(false, true) {
			return
		}
		analyzeScope.mu.Lock()
		if analyzeScope.active.Add(-1) == 0 {
			clear(analyzeScope.entries)
			analyzeScope.entries = analyzeScope.entries[:0]
		} else {
			kept := analyzeScope.entries[:0]
			for _, e := range analyzeScope.entries {
				if e.scopeID != id {
					kept = append(kept, e)
				}
			}
			clear(analyzeScope.entries[len(kept):])
			analyzeScope.entries = kept
		}
		analyzeScope.mu.Unlock()
		endPS()
		endShell()
	}
}

func analyzeScopeActive() bool {
	return analyzeScope.active.Load() > 0
}

func curlCapabilitiesEqual(a, b []CurlCapability) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Executable != b[i].Executable ||
			a[i].Digest != b[i].Digest ||
			a[i].Version != b[i].Version ||
			a[i].Connector != b[i].Connector ||
			a[i].SessionID != b[i].SessionID ||
			a[i].Generation != b[i].Generation ||
			!slices.Equal(a[i].Protocols, b[i].Protocols) ||
			!slices.Equal(a[i].Features, b[i].Features) {
			return false
		}
	}
	return true
}

func cloneCurlCapabilities(src []CurlCapability) []CurlCapability {
	if len(src) == 0 {
		return nil
	}
	out := make([]CurlCapability, len(src))
	for i := range src {
		out[i] = src[i]
		out[i].Protocols = slices.Clone(src[i].Protocols)
		out[i].Features = slices.Clone(src[i].Features)
	}
	return out
}

// analyzeInputEqual reports whether a and b produce identical analyzeReading
// output. CredentialWalkBudget and ClientSearchCredentialReads are excluded
// because analyze attaches them after analyzeReading returns.
func analyzeInputEqual(a, b Input) bool {
	return a.Tool == b.Tool &&
		a.Command == b.Command &&
		a.CWD == b.CWD &&
		a.ToolResourceIdentity == b.ToolResourceIdentity &&
		a.ActiveHome == b.ActiveHome &&
		a.ActiveShell == b.ActiveShell &&
		a.CurrentWindowsDrive == b.CurrentWindowsDrive &&
		a.StandInCWD == b.StandInCWD &&
		a.DialectHint == b.DialectHint &&
		a.WindowsHookHost == b.WindowsHookHost &&
		a.WindowsPowerShellShell == b.WindowsPowerShellShell &&
		a.MovedWindowsShellCWD == b.MovedWindowsShellCWD &&
		a.PowerShellLauncherBody == b.PowerShellLauncherBody &&
		a.FloorRaiseOnly == b.FloorRaiseOnly &&
		a.SemicolonStatementsPartial == b.SemicolonStatementsPartial &&
		a.SpawnApart == b.SpawnApart &&
		a.folderUnknown == b.folderUnknown &&
		a.ActiveAgentFilesUncertain == b.ActiveAgentFilesUncertain &&
		a.ActiveAgentFilesCaseInsensitiveUncertain == b.ActiveAgentFilesCaseInsensitiveUncertain &&
		a.StraightLineFunctions == b.StraightLineFunctions &&
		a.LoopBindsStraightLine == b.LoopBindsStraightLine &&
		a.CredentialLineageHMACKey == b.CredentialLineageHMACKey &&
		bytes.Equal(a.Args, b.Args) &&
		slices.Equal(a.Argv, b.Argv) &&
		slices.Equal(a.ActiveAgentFiles, b.ActiveAgentFiles) &&
		slices.Equal(a.ActiveAgentFilesCaseInsensitive, b.ActiveAgentFilesCaseInsensitive) &&
		curlCapabilitiesEqual(a.CurlCapabilities, b.CurlCapabilities) &&
		maps.Equal(a.ActiveStateTreeNames, b.ActiveStateTreeNames) &&
		maps.Equal(a.ClientResolvedTargets, b.ClientResolvedTargets) &&
		slices.Equal(a.ClientWorkingDirectories, b.ClientWorkingDirectories) &&
		maps.Equal(a.ClientNativeFileContents, b.ClientNativeFileContents)
}

func clipFactsForScope(f Facts) Facts {
	// Clip top-level slices so any caller append allocates a fresh backing
	// array and never overwrites cached slice memory.
	f.Commands = slices.Clip(f.Commands)
	f.Paths = slices.Clip(f.Paths)
	f.Network = slices.Clip(f.Network)
	f.DataFlows = slices.Clip(f.DataFlows)
	f.ActiveAgentFiles = slices.Clip(f.ActiveAgentFiles)
	f.ActiveAgentFilesCaseInsensitive = slices.Clip(f.ActiveAgentFilesCaseInsensitive)
	return f
}

func cloneCredentialPathResult(src *credentialPathResult) *credentialPathResult {
	if src == nil {
		return nil
	}
	// src is a freshly constructed pending result from analyzeReading before
	// budget/client attachment or once.Do resolution.
	return &credentialPathResult{
		pending:  src.pending,
		words:    src.words,
		cwd:      src.cwd,
		home:     src.home,
		commands: src.commands,
		paths:    src.paths,
		twin:     src.twin,
	}
}

func cloneRedirectTargetCapture(c redirectTargetCapture) redirectTargetCapture {
	c.spans = slices.Clone(c.spans)
	return c
}

func analyzeScopeLookup(input Input, twinCommand string) (Facts, redirectTargetCapture, bool) {
	if !analyzeScopeActive() {
		return Facts{}, redirectTargetCapture{}, false
	}
	analyzeScope.mu.Lock()
	defer analyzeScope.mu.Unlock()
	for i := len(analyzeScope.entries) - 1; i >= 0; i-- {
		e := &analyzeScope.entries[i]
		if e.twinCommand == twinCommand && analyzeInputEqual(e.input, input) {
			f := e.facts
			f.credentialPaths = cloneCredentialPathResult(e.facts.credentialPaths)
			return f, cloneRedirectTargetCapture(e.capture), true
		}
	}
	return Facts{}, redirectTargetCapture{}, false
}

func analyzeScopeStore(input Input, twinCommand string, facts Facts, capture redirectTargetCapture) {
	if !analyzeScopeActive() {
		return
	}
	scopeID := analyzeScope.nextID.Load()
	// Snapshot mutable slice/map fields of input so caller edits never corrupt
	// the cached key, and store a pristine pending credentialPaths copy.
	storedInput := input
	storedInput.CredentialWalkBudget = nil
	storedInput.ClientSearchCredentialReads = nil
	storedInput.Args = bytes.Clone(input.Args)
	storedInput.Argv = slices.Clone(input.Argv)
	storedInput.ActiveAgentFiles = slices.Clone(input.ActiveAgentFiles)
	storedInput.ActiveAgentFilesCaseInsensitive = slices.Clone(input.ActiveAgentFilesCaseInsensitive)
	storedInput.ActiveStateTreeNames = maps.Clone(input.ActiveStateTreeNames)
	storedInput.ClientResolvedTargets = maps.Clone(input.ClientResolvedTargets)
	storedInput.ClientWorkingDirectories = slices.Clone(input.ClientWorkingDirectories)
	storedInput.CurlCapabilities = cloneCurlCapabilities(input.CurlCapabilities)
	storedInput.ClientNativeFileContents = maps.Clone(input.ClientNativeFileContents)

	storedFacts := clipFactsForScope(facts)
	storedFacts.credentialPaths = cloneCredentialPathResult(facts.credentialPaths)
	storedCapture := cloneRedirectTargetCapture(capture)

	analyzeScope.mu.Lock()
	defer analyzeScope.mu.Unlock()
	if analyzeScope.active.Load() == 0 {
		return
	}
	for i := range analyzeScope.entries {
		e := &analyzeScope.entries[i]
		if e.twinCommand == twinCommand && analyzeInputEqual(e.input, storedInput) {
			return
		}
	}
	if len(analyzeScope.entries) >= analyzeScopeEntries {
		copy(analyzeScope.entries, analyzeScope.entries[1:])
		analyzeScope.entries = analyzeScope.entries[:len(analyzeScope.entries)-1]
	}
	analyzeScope.entries = append(analyzeScope.entries, analyzeScopeEntry{
		input:       storedInput,
		twinCommand: twinCommand,
		facts:       storedFacts,
		capture:     storedCapture,
		scopeID:     scopeID,
	})
}
