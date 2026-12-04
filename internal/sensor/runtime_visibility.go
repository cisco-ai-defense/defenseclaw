// Copyright 2026 Cisco Systems, Inc. and its affiliates
// Copyright (c) 2026 Mike Storm. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package sensor

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
	"github.com/defenseclaw/defenseclaw/internal/sensor/tactics"
)

const maxRuntimeInstances = 1024

// RuntimeInstance is an informational observation of an OS process instance.
// Labels are from a fixed vocabulary. No command lines, executable paths,
// usernames or application-supplied identities are retained.
type RuntimeInstance struct {
	PID       int       `json:"pid"`
	StartedAt time.Time `json:"started_at"`
	LastSeen  time.Time `json:"last_seen"`
	Name      string    `json:"name"`
	Basis     string    `json:"basis"`
}

// RuntimeVisibility is Plane D's bounded local snapshot. Entered and Left
// describe what changed across polls, using native process birth times for
// identity. Left does not claim an exact process exit time.
type RuntimeVisibility struct {
	Observed  []RuntimeInstance         `json:"observed"`
	Entered   []RuntimeInstance         `json:"entered,omitempty"`
	Left      []RuntimeInstance         `json:"left,omitempty"`
	Partial   bool                      `json:"partial"`
	Lifecycle *RuntimeLifecycleSnapshot `json:"lifecycle,omitempty"`
}

type runtimeTracker struct {
	seen map[procprobe.ProcKey]RuntimeInstance
}

func (t *runtimeTracker) observe(now time.Time, processes []procprobe.Process, skipped int, readErr error) *RuntimeVisibility {
	result := &RuntimeVisibility{
		Observed: make([]RuntimeInstance, 0),
		Partial:  skipped > 0 || readErr != nil,
	}
	if readErr != nil {
		return result
	}

	current := make(map[procprobe.ProcKey]RuntimeInstance)
	for _, process := range processes {
		name, basis := runtimeLabel(process)
		if name == "" {
			continue
		}
		key := process.Key()
		if key.PID <= 0 || key.Start == 0 {
			result.Partial = true
			continue
		}
		if _, duplicate := current[key]; duplicate {
			continue
		}
		if len(current) >= maxRuntimeInstances {
			result.Partial = true
			continue
		}
		instance := RuntimeInstance{
			PID: process.PID, StartedAt: process.StartedAt.UTC(), LastSeen: now.UTC(),
			Name: name, Basis: basis,
		}
		current[key] = instance
		result.Observed = append(result.Observed, instance)
		if _, existing := t.seen[key]; !existing {
			result.Entered = append(result.Entered, instance)
		}
	}
	for key, instance := range t.seen {
		if _, present := current[key]; present {
			continue
		}
		if !result.Partial {
			result.Left = append(result.Left, instance)
		} else if len(current) < maxRuntimeInstances {
			// An omitted row cannot establish an exit. Keep the last instance
			// for the next comparison when there is room.
			current[key] = instance
		}
	}
	t.seen = current
	for _, rows := range [][]RuntimeInstance{result.Observed, result.Entered, result.Left} {
		slices.SortFunc(rows, func(a, b RuntimeInstance) int {
			return cmp.Or(cmp.Compare(a.PID, b.PID), a.StartedAt.Compare(b.StartedAt))
		})
	}
	return result
}

var pythonRuntimeName = regexp.MustCompile(`^python(?:[0-9]+(?:\.[0-9]+)*)?$`)
var rubyRuntimeName = regexp.MustCompile(`^ruby(?:[0-9]+(?:\.[0-9]+)*)?$`)

func runtimeLabel(process procprobe.Process) (name, basis string) {
	executable := runtimeBasename(process.Name)
	if harness := knownHarness(executable); harness != "" {
		return harness, "executable"
	}
	family := runtimeFamily(executable)
	if family == "" {
		return "", ""
	}
	if family == "java" || family == "dotnet" {
		return family, "interpreter"
	}

	// The process probe supplies a space-joined command, so restrict matching
	// to entry positions. This is a recognition hint: the original argument
	// boundaries are unavailable. Option operands and later arguments are
	// not used as names.
	if len(process.Cmdline) <= 4096 {
		fields := strings.Fields(process.Cmdline)
		if len(fields) >= 2 && runtimeFamily(runtimeBasename(fields[0])) == family {
			entry := fields[1]
			if family == "python" && entry == "-m" && len(fields) >= 3 {
				switch fields[2] {
				case "langgraph", "crewai", "aider", "smolagents":
					return fields[2], "module"
				}
			}
			if !strings.HasPrefix(entry, "-") && !strings.Contains(entry, "://") &&
				!strings.ContainsAny(entry, "\"'?#&=") {
				script := runtimeBasename(entry)
				for _, ext := range []string{".js", ".mjs", ".cjs", ".py", ".rb"} {
					script = strings.TrimSuffix(script, ext)
				}
				if harness := knownHarness(script); harness != "" {
					return harness, "script"
				}
			}
		}
	}
	return family, "interpreter"
}

func runtimeBasename(name string) string {
	name = strings.ToLower(tactics.BaseName(name))
	for _, suffix := range []string{".exe", ".cmd", ".bat", ".com", ".ps1"} {
		if strings.HasSuffix(name, suffix) {
			return strings.TrimSuffix(name, suffix)
		}
	}
	return name
}

func runtimeFamily(name string) string {
	switch {
	case pythonRuntimeName.MatchString(name):
		return "python"
	case rubyRuntimeName.MatchString(name):
		return "ruby"
	}
	switch name {
	case "node", "nodejs":
		return "node"
	case "bun", "deno", "java", "dotnet":
		return name
	default:
		return ""
	}
}

func knownHarness(name string) string {
	switch name {
	case "aider", "amp", "claude", "codex", "copilot", "crewai", "crush",
		"cursor", "cursor-agent", "devin", "goose", "hermes", "kiro-cli", "langgraph",
		"opencode", "smolagents":
		return name
	default:
		return ""
	}
}
