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

package sandboxcli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/install"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

type boxDoctorReport struct {
	Backend string            `json:"backend"`
	OK      bool              `json:"ok"`
	Ready   bool              `json:"ready"`
	Checks  []openshell.Check `json:"checks"`
}

// runBoxDoctor inspects only local files and kernel settings. It never runs
// an unpinned binary and never changes the host, including with --fix.
func (a *App) runBoxDoctor(o DoctorOptions) error {
	row := sandboxapi.BackendRow{Platform: sandboxapi.BackendPlatformSupported}
	a.probeBox(context.Background(), &row)
	rep := boxDoctorReport{Backend: sandboxbackend.Box, Checks: []openshell.Check{}}
	check := func(id, title string, status openshell.CheckStatus, detail string) {
		rep.Checks = append(rep.Checks, openshell.Check{ID: id, Title: title, Status: status, Detail: detail})
	}
	if a.ManagedHost() {
		check("box-platform", "Box platform", openshell.StatusFail,
			"Strands Box (preview) is not available on computers your organization manages in this release")
	} else if row.Platform == sandboxapi.BackendPlatformRefused {
		check("box-platform", "Box platform", openshell.StatusFail, row.PlatformReason)
	} else {
		check("box-platform", "Box platform", openshell.StatusPass, "Linux Box platform is supported")
	}
	if !row.Installed {
		check("box-binary", "Box binary", openshell.StatusFail,
			"the pinned Box binary is absent; run `defenseclaw sandbox setup --backend box --install`")
	} else {
		check("box-binary", "Box binary", openshell.StatusPass, "the Box binary is installed")
	}
	if row.RecoveryPending {
		check("box-recovery", "Box setup recovery", openshell.StatusFail,
			"Box setup needs recovery or a fresh install; run `defenseclaw sandbox setup --backend box --install`. If recovery cannot finish, review the current files and use `--discard-recovery` first")
	}
	if row.PinVerified == nil {
		check("box-pin", "Box install integrity", openshell.StatusSkip, boxIntegrityNote(row))
	} else if !*row.PinVerified {
		check("box-pin", "Box install integrity", openshell.StatusFail, boxIntegrityNote(row))
	} else {
		check("box-pin", "Box install integrity", openshell.StatusPass, boxIntegrityNote(row))
	}
	if row.Platform == sandboxapi.BackendPlatformSupported {
		rep.Checks = append(rep.Checks, boxNamespaceChecks(os.ReadFile)...)
	}
	setUp := sandboxapi.SetUpBackends(a.Cfg)
	if row.Platform == sandboxapi.BackendPlatformSupported && !slices.Contains(setUp, sandboxbackend.Box) {
		check("box-runs", "Box runs", openshell.StatusSkip,
			sandboxapi.UnregisteredBackendReason(sandboxbackend.Box, a.ManagedHost(), boxRequestAccess(a.Cfg)))
	}
	rep.OK = true
	for _, c := range rep.Checks {
		if c.Status == openshell.StatusFail {
			rep.OK = false
		}
	}
	rep.Ready = boxDoctorReady(rep.OK, a.Cfg, setUp)
	if o.Output == OutputJSON {
		enc := json.NewEncoder(a.IO.Out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	} else {
		fmt.Fprintln(a.IO.Out, "Strands Box (preview) doctor")
		for _, c := range rep.Checks {
			fmt.Fprintf(a.IO.Out, "  %s: %s — %s\n", c.Title, c.Status, c.Detail)
		}
		if o.Fix {
			fmt.Fprintln(a.IO.Out, "Box doctor makes no automatic host changes.")
		}
	}
	if !rep.Ready {
		return &ExitError{Code: 1, Err: &Silent{Err: errors.New("box doctor found problems")}}
	}
	return nil
}

func boxDoctorReady(ok bool, cfg *config.Config, setUp []string) bool {
	return ok && cfg != nil && cfg.Sandbox.Enabled && slices.Contains(setUp, sandboxbackend.Box)
}

func boxNamespaceChecks(read func(string) ([]byte, error)) []openshell.Check {
	checks := make([]openshell.Check, 0, 3)
	parse := func(path string) (int64, error) {
		b, err := read(path)
		if err != nil {
			return 0, err
		}
		return strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	max, err := parse("/proc/sys/user/max_user_namespaces")
	if err != nil || max <= 0 {
		checks = append(checks, openshell.Check{ID: "box-userns", Title: "User namespaces", Status: openshell.StatusFail,
			Detail: "the kernel does not report enabled user namespaces; Box requires them"})
	} else {
		checks = append(checks, openshell.Check{ID: "box-userns", Title: "User namespaces", Status: openshell.StatusPass,
			Detail: "the kernel permits user namespaces"})
	}
	unpriv, err := parse("/proc/sys/kernel/unprivileged_userns_clone")
	if errors.Is(err, os.ErrNotExist) && max > 0 {
		checks = append(checks, openshell.Check{ID: "box-unprivileged-userns", Title: "Unprivileged user namespaces", Status: openshell.StatusPass,
			Detail: "this kernel has no separate unprivileged user namespace switch"})
	} else if err != nil || unpriv != 1 {
		checks = append(checks, openshell.Check{ID: "box-unprivileged-userns", Title: "Unprivileged user namespaces", Status: openshell.StatusFail,
			Detail: "unprivileged user namespaces are unavailable or disabled; Box requires them"})
	} else {
		checks = append(checks, openshell.Check{ID: "box-unprivileged-userns", Title: "Unprivileged user namespaces", Status: openshell.StatusPass,
			Detail: "unprivileged user namespaces are enabled"})
	}
	restricted, err := install.ReadAppArmorUserNSState(read)
	if restricted != install.AppArmorUserNSAbsent || err != nil {
		switch {
		case err != nil:
			checks = append(checks, openshell.Check{ID: "box-apparmor", Title: "AppArmor user namespace restriction", Status: openshell.StatusFail,
				Detail: "the AppArmor user namespace restriction cannot be read safely; do not launch Box until this is resolved"})
		case restricted == install.AppArmorUserNSOn:
			checks = append(checks, openshell.Check{ID: "box-apparmor", Title: "AppArmor user namespace restriction", Status: openshell.StatusFail,
				Detail: "this Box Preview launch needs a separate trusted launcher on hosts with restricted user namespaces; keep the restriction enabled and use `--backend openshell`"})
		}
	}
	return checks
}
