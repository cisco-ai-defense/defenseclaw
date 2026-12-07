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

package gateway

import (
	"fmt"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandboxreg"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
)

func TestRequireSandboxHiddenSlotWithStoppedCallerRegistrationIsUnattributed(t *testing.T) {
	useSandboxAvailability(t, sandboxDevicesUsable)
	oldHolder, oldAccount := sandboxSlotHolder, sandboxAccountNow
	sandboxSlotHolder = func(int) (int, bool) { return -1, true }
	sandboxAccountNow = func(int) (string, error) { return "sandbox-holder", nil }
	t.Cleanup(func() { sandboxSlotHolder, sandboxAccountNow = oldHolder, oldAccount })
	hook := requireSandboxHooks[0]
	api, _ := requireSandboxTestAPI(t, config.OpenShellWhenUnavailableAlert, hook.connector)
	auth, err := api.sandboxAuth()
	if err != nil {
		t.Fatal(err)
	}
	callerID, err := sandboxreg.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.store.Create(1001, sandboxreg.Registration{ID: callerID, SubjectKey: "fixture", Connector: hook.connector}); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.store.Bind(1001, callerID, sandboxrelay.BindRequest{
		V: 1, SandboxName: "caller-old", SandboxID: "caller-old-id", BindingID: "sb_00000000000000000000000000000001",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.store.Report(1001, callerID, false); err != nil {
		t.Fatal(err)
	}
	otherID, err := sandboxreg.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.store.Create(5002, sandboxreg.Registration{ID: otherID, SubjectKey: "fixture", Connector: hook.connector}); err != nil {
		t.Fatal(err)
	}
	holder, known, err := sandboxSlotRegisteredOther(api, 1001)
	if err != nil || known || holder != 0 {
		t.Fatalf("stopped caller registration makes hidden listener ambiguous: holder=%d known=%v err=%v", holder, known, err)
	}
	out := postRequireSandboxHook(t, api, hook, requireSandboxProject(t), nil, nil)
	if out["action"] != "block" || strings.Contains(fmt.Sprint(out), "sandbox-holder") ||
		!strings.Contains(fmt.Sprint(out), "stop your other DefenseClaw gateway or ask your administrator") {
		t.Fatalf("ambiguous hidden listener under alert floor = %v", out)
	}
}

func TestSandboxSlotRegisteredOtherWithoutCallerRecordNamesHolder(t *testing.T) {
	api, _ := requireSandboxTestAPI(t, "", "claudecode")
	auth, err := api.sandboxAuth()
	if err != nil {
		t.Fatal(err)
	}
	id, err := sandboxreg.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.store.Create(5002, sandboxreg.Registration{ID: id, SubjectKey: "fixture", Connector: "claudecode"}); err != nil {
		t.Fatal(err)
	}
	holder, known, err := sandboxSlotRegisteredOther(api, 1001)
	if err != nil || !known || holder != 5002 {
		t.Fatalf("other account with no caller record: holder=%d known=%v err=%v", holder, known, err)
	}
}

func TestSandboxSlotRegisteredOtherRechecksAfterCallerRegisters(t *testing.T) {
	api, _ := requireSandboxTestAPI(t, "", "claudecode")
	auth, err := api.sandboxAuth()
	if err != nil {
		t.Fatal(err)
	}
	otherID, err := sandboxreg.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.store.Create(5002, sandboxreg.Registration{ID: otherID, SubjectKey: "fixture", Connector: "claudecode"}); err != nil {
		t.Fatal(err)
	}
	if holder, known, err := sandboxSlotRegisteredOther(api, 1001); err != nil || !known || holder != 5002 {
		t.Fatalf("before caller registration: holder=%d known=%v err=%v", holder, known, err)
	}
	callerID, err := sandboxreg.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.store.Create(1001, sandboxreg.Registration{ID: callerID, SubjectKey: "fixture", Connector: "claudecode"}); err != nil {
		t.Fatal(err)
	}
	if holder, known, err := sandboxSlotRegisteredOther(api, 1001); err != nil || known || holder != 0 {
		t.Fatalf("caller registration must end positive attribution: holder=%d known=%v err=%v", holder, known, err)
	}
}
