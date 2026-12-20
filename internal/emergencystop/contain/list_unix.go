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

//go:build linux || darwin

package contain

import (
	"os"

	"github.com/defenseclaw/defenseclaw/internal/sensor/procprobe"
)

// SystemLister reads the process table with validated ownership
// (procprobe.SnapshotWithOwnership) and resolves each executable path.
func SystemLister() Lister { return listSystem }

func listSystem() ([]Proc, error) {
	rows, _, err := procprobe.SnapshotWithOwnership()
	if err != nil && len(rows) == 0 {
		return nil, err
	}
	out := make([]Proc, 0, len(rows))
	for _, r := range rows {
		p := Proc{PID: r.PID, PPID: r.PPID, Name: r.Name, Cmdline: r.Cmdline, User: r.User}
		if r.EffectiveUID != nil && *r.EffectiveUID >= 0 {
			uid := uint32(*r.EffectiveUID)
			p.UID = &uid
			p.StartIdentity = rowStartIdentity(r)
		}
		p.Exe = executablePath(r.PID)
		out = append(out, p)
	}
	return out, err
}

// CurrentOwner is this process's effective UID (OSS own-UID containment).
func CurrentOwner() (*uint32, string) {
	uid := uint32(os.Geteuid())
	return &uid, ""
}
