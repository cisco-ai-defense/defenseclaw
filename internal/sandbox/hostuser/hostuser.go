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

// Package hostuser resolves the non-root host account identity shared by
// sandbox backends.
package hostuser

import (
	"errors"
	"os"
	"os/user"
	"strconv"

	"github.com/defenseclaw/defenseclaw/internal/useridentity"
)

// HostUser is the account the sandbox runs as in mount mode.
type HostUser struct {
	UID  int
	GID  int
	Name string
}

// Resolve returns the account identity shared by sandbox backends.
// A root daemon cannot mint a sandbox host identity.
func Resolve(h *HostUser) (HostUser, error) {
	if h != nil {
		if h.UID <= 0 || h.GID <= 0 {
			return HostUser{}, errors.New("sandbox manager: sandboxes never run as root")
		}
		out := *h
		if out.Name == "" {
			// A managed host's sandbox daemon passes its own uid and gid;
			// the account name comes from the account database, as below.
			if u, err := user.LookupId(strconv.Itoa(out.UID)); err == nil {
				out.Name = useridentity.BareAccountName(u.Username)
			}
		}
		return out, nil
	}
	uid, gid := os.Getuid(), os.Getgid()
	if uid <= 0 || gid <= 0 {
		return HostUser{}, errors.New("sandbox manager: the DefenseClaw daemon must not run as root to manage sandboxes")
	}
	out := HostUser{UID: uid, GID: gid}
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		// The bare account: a binding refuses SSSD's alice@realm form.
		out.Name = useridentity.BareAccountName(u.Username)
	}
	return out, nil
}
