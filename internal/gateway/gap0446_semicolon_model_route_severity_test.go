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
