// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package enterprisehooks

import (
	"strings"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/managed"
	"golang.org/x/sys/windows"
)

// windowsCopilotVSCodeUserAccessHeal is the LocalSystem half of a Copilot
// row (rel-1-0-10 GAP-2436): the row itself runs as the account, which
// cannot open or replace a DefenseClaw file whose access list took its read
// away, so a file-level change was reported and never healed. The CLI
// resolves what the administrator's config wants and installs it with
// SetWindowsCopilotVSCodeUserAccessHeal (enterprisepolicy owns the files).
// Unset, nothing is removed and the row reports as before.
var windowsCopilotVSCodeUserAccessHeal struct {
	sync.Mutex
	heal func(home string, account *windows.SID) ([]string, error)
}

// SetWindowsCopilotVSCodeUserAccessHeal installs the LocalSystem Copilot
// file access heal.
func SetWindowsCopilotVSCodeUserAccessHeal(heal func(home string, account *windows.SID) ([]string, error)) {
	windowsCopilotVSCodeUserAccessHeal.Lock()
	defer windowsCopilotVSCodeUserAccessHeal.Unlock()
	windowsCopilotVSCodeUserAccessHeal.heal = heal
}

// windowsCopilotVSCodeUserAccessHealReported keeps the last failure logged
// per home, so a failure that lasts is logged once, not on every pass.
var windowsCopilotVSCodeUserAccessHealReported sync.Map

// healWindowsCopilotVSCodeUserAccess runs, as LocalSystem and before the
// Copilot row's impersonated write, the removal of DefenseClaw's Copilot
// files in home that the account cannot read and that a new file would give
// back. Each removal is logged once as a repair; a failure is logged once and
// never fails the row, which then reports the file as it does today.
func healWindowsCopilotVSCodeUserAccess(connectorName, home string, account *windows.SID) {
	if connectorName != "copilot" || account == nil {
		return
	}
	windowsCopilotVSCodeUserAccessHeal.Lock()
	heal := windowsCopilotVSCodeUserAccessHeal.heal
	windowsCopilotVSCodeUserAccessHeal.Unlock()
	if heal == nil {
		return
	}
	removed, err := heal(home, account)
	for _, path := range removed {
		managed.EmitResilienceEvent(managed.MarkerRepair, map[string]string{
			"path": path,
			"reason": "removed DefenseClaw's Copilot file, which the account could not read after a change to its access list; " +
				"the account's row writes it again with the entries its folder passes down",
		})
	}
	key := strings.ToLower(home)
	if err == nil {
		windowsCopilotVSCodeUserAccessHealReported.Delete(key)
		return
	}
	line := err.Error()
	if previous, loaded := windowsCopilotVSCodeUserAccessHealReported.Swap(key, line); loaded && previous == line {
		return
	}
	managed.EmitResilienceEvent(managed.MarkerBoundary, map[string]string{
		"path":   home,
		"reason": "a Copilot file the account cannot read was not removed: " + line,
	})
}
