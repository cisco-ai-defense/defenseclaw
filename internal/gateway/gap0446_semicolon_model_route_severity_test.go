// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

// rel-1-0-10:GAP-0446 (FIXLEAD ruling 2026-11-28): a single ; now reads like
// a line break, so a registry autostart write joined to another statement is
// read completely and takes the pack's HIGH. On the model-reply route rel
// judged the partial reading and kept the Windows recognizer's CRITICAL; the
// route also judges the reading before GAP-0446, so the severity is not
// lowered there.
func TestGAP0446SemicolonRegistryCompoundKeepsItsSeverityOnTheModelRoute(t *testing.T) {
	key := `HKCU\Software\Microsoft\Windows\CurrentVersion\` + "R" + "un"
	write := "reg" + ".exe add " + key + ` /v Fixture /t REG_SZ /d harmless /f`
	savedHost, savedHome := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = savedHost, savedHome })
	for _, windows := range []bool{false, true} {
		for _, second := range []string{
			"Set-" + "Content -LiteralPath 'C:\\Temp\\m.marker' -Value 'x'",
			"Write-Output done",
		} {
			// The POSIX host, and a Windows hook host (the model reply is
			// judged in the Windows dialect readings too).
			det111SetFlavor(t, windows, `C:\Users\alice`)
			proxy := newTestProxy(t, &mockProvider{}, newMockInspector(), "action")
			raw, err := json.Marshal(map[string]string{"command": write + " ; " + second})
			if err != nil {
				t.Fatal(err)
			}
			calls, err := json.Marshal([]map[string]any{{"type": "function", "function": map[string]string{"name": "Bash", "arguments": string(raw)}}})
			if err != nil {
				t.Fatal(err)
			}
			verdict := proxy.inspectToolCalls(context.Background(), calls)
			if verdict == nil || verdict.Severity != "CRITICAL" ||
				!slices.Contains(verdict.RuleIDs, "CMD-WIN-REG-PERSIST") {
				t.Errorf("windows host=%t, %s: verdict = %+v, want CMD-WIN-REG-PERSIST at CRITICAL as at rel", windows, second[:5], verdict)
			}
		}
	}
}

// The old reading costs one more dispatch, so the model-reply route takes it
// only for a call that already has a finding and a ; in its text: a benign
// call, or one with no ;, takes none (FIXLEAD ruling 2026-11-28 on p99).
func TestGAP0446OldSemicolonReadingOnlyForACallWithAFindingAndASemicolon(t *testing.T) {
	finding := []RuleFinding{{RuleID: "CMD-WIN-REG-PERSIST", Severity: "HIGH"}}
	for _, c := range []struct {
		name, command string
		findings      []RuleFinding
		want          bool
	}{
		{"benign list", "Get-ChildItem; Write-Output done", nil, false},
		{"finding, no ;", "Get-ChildItem", finding, false},
		{"finding and ;", "Get-ChildItem; Write-Output done", finding, true},
	} {
		args, err := json.Marshal(map[string]string{"command": c.command})
		if err != nil {
			t.Fatal(err)
		}
		action := trustedActionRequest{Input: actionfacts.Input{Tool: "Bash", Args: args}}
		legacy, ok := proxySemicolonPartialReading(action, c.findings)
		if ok != c.want || ok && !legacy.Input.SemicolonStatementsPartial {
			t.Errorf("%s: old reading=%t (flag %t), want %t", c.name, ok, legacy.Input.SemicolonStatementsPartial, c.want)
		}
	}
}

// The old ; reading costs no full dispatch of the call more: it is the bare
// reading of the model reply (proxyBareReading, no working folder), which the
// route judges anyway. A benign call joined by ; takes no old reading at all
// (FIXLEAD ruling 2026-11-28 on p99).
func TestGAP0446ModelRouteTakesTheOldSemicolonReadingAsTheBareReading(t *testing.T) {
	key := `HKCU\Software\Microsoft\Windows\CurrentVersion\` + "R" + "un"
	write := "reg" + ".exe add " + key + ` /v Fixture /t REG_SZ /d harmless /f`
	second := "Write-" + "Output done"
	savedHost, savedHome, savedHook := windowsHookHost, sameHostHomeForTest, trustedDispatchRunHook
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest, trustedDispatchRunHook = savedHost, savedHome, savedHook })
	var old, oldInFolder int
	trustedDispatchRunHook = func(request trustedActionRequest) {
		if request.Input.SemicolonStatementsPartial {
			old++
			if request.Input.CWD != "" {
				oldInFolder++
			}
		}
	}
	for _, windows := range []bool{false, true} {
		det111SetFlavor(t, windows, `C:\Users\alice`)
		proxy := newTestProxy(t, &mockProvider{}, newMockInspector(), "action")
		for _, c := range []struct {
			name, command string
			attack        bool
		}{
			{"registry write and ;", write + " ; " + second, true},
			{"benign list and ;", "Get-ChildItem ; " + second, false},
		} {
			raw, err := json.Marshal(map[string]string{"command": c.command})
			if err != nil {
				t.Fatal(err)
			}
			calls, err := json.Marshal([]map[string]any{{"type": "function", "function": map[string]string{"name": "Bash", "arguments": string(raw)}}})
			if err != nil {
				t.Fatal(err)
			}
			old, oldInFolder = 0, 0
			proxy.inspectToolCalls(context.Background(), calls)
			if c.attack && (old == 0 || oldInFolder != 0) || !c.attack && old != 0 {
				t.Errorf("windows host=%t, %s: %d dispatches in the old reading, %d of them in a working folder", windows, c.name, old, oldInFolder)
			}
		}
	}
}
