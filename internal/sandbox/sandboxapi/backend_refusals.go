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

package sandboxapi

import (
	"slices"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

// BackendRefusal is the one form in which every surface says a sandbox
// backend cannot do something: the backend is not set up here, this build
// has no backend of that name, or (with more than one backend) the backend
// lacks a capability a flag needs. Error() is
//
//	sandbox: <what> is not available with <backend>: <why>.
//	<fix>   (reason: sandbox.<code>)
//
// Every value goes through refusalValue or refusalReason, so a name sent by
// a client cannot carry terminal escapes or extra lines into the text. On
// the wire it is an *Error with CodeBackendUnsupported (HTTP 400): the
// request names something this daemon cannot do, which no retry changes.
// testdata/backend_refusals.golden pins every form.
type BackendRefusal struct {
	// Code is the reason code, printed as sandbox.<code>.
	Code string
	// What is what is refused ("this command", "--memory").
	What string
	// Backend is the backend's name as the request gave it.
	Backend string
	// Why says why, without a final period.
	Why string
	// Fix is the next step: one or two sentences, and on a managed
	// computer a second line with the request-access contact.
	Fix string
}

// The reason codes of BackendRefusal.
const (
	// ReasonBackendUnknown: this build has no backend of that name (a newer
	// client asked an older daemon, or a typo reached the API).
	ReasonBackendUnknown = "backend_unknown"
	// ReasonBackendNotSetUp: this build has the backend, but this computer
	// has not set it up.
	ReasonBackendNotSetUp = "backend_not_set_up"
	// ReasonBackendCapability: the selected backend is set up, but this
	// command is outside its available capabilities.
	ReasonBackendCapability = "backend_capability"
	// ReasonBackendPreviewRun: this build has the backend as a Preview whose
	// setup and doctor are available, but which runs no sandboxes yet.
	ReasonBackendPreviewRun = "backend_preview_run"
)

// BoxRunsUnsupported is the one statement of the Box Preview run limit that
// the run refusal, status, setup and doctor share.
const BoxRunsUnsupported = "Box runs are not supported yet in this Preview release"

// boxRunsNextStep works for every command, including those without
// --backend: the config key is the one switch they all follow.
const boxRunsNextStep = "Set `sandbox.backend: openshell` to run sandboxes on OpenShell, or pass `--backend openshell` to a command that takes it."

// boxRunsManagedStep is the next step on a managed computer, whose
// organization may itself have made Box the default.
const boxRunsManagedStep = "Your organization sets the sandbox backend on this computer; ask it to run sandboxes on OpenShell."

// UnregisteredBackendReason says why a known backend this daemon has not
// registered cannot serve: Box's Preview run limit with the same next step
// as BoxRunRefusal, else that it is not set up.
func UnregisteredBackendReason(name string, managed bool, requestAccess string) string {
	if strings.TrimSpace(name) != sandboxbackend.Box {
		return "not set up"
	}
	if managed {
		return BoxRunsUnsupported + ". " + boxRunsManagedStep + " Need an exception? Contact " + contact(requestAccess)
	}
	return BoxRunsUnsupported + ". " + boxRunsNextStep
}

// backendLabel names a backend in a message: the table's display name (with
// "(preview)"), or the name as given, made printable.
func backendLabel(name string) string {
	if info, ok := sandboxbackend.Lookup(strings.TrimSpace(name)); ok {
		return info.Label()
	}
	return refusalValue(name)
}

func backendLabels(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = backendLabel(n)
	}
	return strings.Join(out, ", ")
}

func (r *BackendRefusal) Error() string {
	var b strings.Builder
	b.WriteString("sandbox: " + refusalValue(r.What) + " is not available with " + backendLabel(r.Backend))
	if why := strings.TrimSuffix(refusalReason(r.Why), "."); why != "" {
		b.WriteString(": " + why)
	}
	b.WriteString(".")
	// The fix may hold a contact line; each line is made printable alone.
	for _, line := range strings.Split(r.Fix, "\n") {
		if line = refusalReason(line); line != "" {
			b.WriteString("\n" + line)
		}
	}
	b.WriteString("   (reason: sandbox." + r.Code + ")")
	return b.String()
}

// APIError is the refusal as the daemon answers it.
func (r *BackendRefusal) APIError() *Error {
	return &Error{Code: CodeBackendUnsupported, Message: r.Error()}
}

// BoxExecRefusal names the Preview limit for separate commands in a Box.
func BoxExecRefusal() *BackendRefusal {
	return &BackendRefusal{
		Code: ReasonBackendCapability, What: "sandbox exec", Backend: sandboxbackend.Box,
		Why: "this Preview release does not support separate commands",
		Fix: "Use the initial Box session, or use an OpenShell sandbox for separate commands.",
	}
}

// BoxRunRefusal answers every request that would run, start or inspect a
// Box sandbox while this daemon has no Box runtime registered. Setup and
// doctor stay available; OpenShell stays available for an explicit request.
func BoxRunRefusal(managed bool, requestAccess string) *BackendRefusal {
	r := &BackendRefusal{
		Code: ReasonBackendPreviewRun, What: "this command", Backend: sandboxbackend.Box,
		Why: BoxRunsUnsupported + " (setup and doctor are available)",
		Fix: boxRunsNextStep,
	}
	if managed {
		// The organization's own default may be Box, so leaving --backend
		// out is no next step here; only the organization can switch it.
		r.Fix = boxRunsManagedStep + "\nNeed an exception? Contact " + contact(requestAccess)
	}
	return r
}

// SetUpBackends lists the backends whose runtimes this daemon has registered.
// OpenShell is available even when Box is configured as the default; Box
// joins the list only when its runtime is registered. A nil cfg is defaults.
func SetUpBackends(cfg *config.Config) []string {
	configured := ""
	if cfg != nil {
		configured = cfg.Sandbox.Backend
	}
	name, err := sandboxbackend.Resolve("", configured)
	if err != nil {
		// config validation refuses an unknown sandbox.backend; a config
		// that skipped it has no backend set up.
		return nil
	}
	// A backend is set up only when the daemon has its runtime registered.
	// The Box table entry is visible before its runtime is available, while
	// the OpenShell runtime remains registered for an explicit request.
	if name == sandboxbackend.Box {
		return []string{sandboxbackend.OpenShell}
	}
	return []string{name}
}

// CheckBackend refuses a request's backend (requested, "" for none) that
// is not one of setUp. On a managed computer (requestAccess is then the
// organization's contact) the organization's setting decides: the fix
// never tells the user to set a backend up.
func CheckBackend(requested string, setUp []string, managed bool, requestAccess string) *BackendRefusal {
	name := strings.TrimSpace(requested)
	if name == "" || slices.Contains(setUp, name) {
		return nil
	}
	if _, ok := sandboxbackend.Lookup(name); !ok {
		return &BackendRefusal{
			Code: ReasonBackendUnknown, What: "this command", Backend: name,
			Why: "this DefenseClaw daemon has no backend of that name (it has: " + backendLabels(sandboxbackend.Names()) + ")",
			Fix: "Run the daemon of the same DefenseClaw release as this command (defenseclaw-gateway restart after an upgrade), or leave --backend out.",
		}
	}
	if name == sandboxbackend.Box {
		// No Box runtime is registered in this release, whatever its setup
		// state, so the Preview run limit is the answer rather than setup.
		return BoxRunRefusal(managed, requestAccess)
	}
	r := &BackendRefusal{
		Code: ReasonBackendNotSetUp, What: "this command", Backend: name,
		Why: "it is not set up on this computer (set up: " + backendLabels(setUp) + ")",
		Fix: "Run `defenseclaw sandbox setup --backend " + name + "`, or leave --backend out.",
	}
	if len(setUp) == 0 {
		r.Why = "it is not set up on this computer"
	}
	if managed {
		r.Fix = "Your organization sets the sandbox backend on this computer; leave --backend out.\nNeed an exception? Contact " + contact(requestAccess)
	}
	return r
}
