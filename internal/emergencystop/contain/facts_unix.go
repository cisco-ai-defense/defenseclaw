//go:build linux || darwin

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

package contain

import (
	"os/user"
	"strconv"
)

// unixGroupFacts resolves an owner's OS group names from its verified UID so
// a groups-scoped contain/terminate directive reaches only the members of
// those groups. lookup returns the group names of one numeric UID. An owner
// without a verified UID, or whose groups cannot be read, stays unresolved,
// which the process layer treats as "not a member" (see decide): it never
// widens a group-scoped directive to every user on the host.
func unixGroupFacts(lookup func(uid string) ([]string, error)) func(Identity, string) SubjectFacts {
	if lookup == nil {
		return nil
	}
	return func(id Identity, _ string) SubjectFacts {
		if id.UID == nil {
			return SubjectFacts{}
		}
		names, err := lookup(strconv.FormatUint(uint64(*id.UID), 10))
		if err != nil {
			return SubjectFacts{}
		}
		return SubjectFacts{Groups: names, GroupsResolved: true}
	}
}

// osGroupNames is user.LookupId + GroupIds + LookupGroupId: the names of the
// account's groups (its primary group included). A group ID without a name
// is skipped, so a lookup failure can only narrow a match, never widen it.
func osGroupNames(uid string) ([]string, error) {
	u, err := user.LookupId(uid)
	if err != nil {
		return nil, err
	}
	gids, err := u.GroupIds()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(gids))
	for _, gid := range gids {
		g, gerr := user.LookupGroupId(gid)
		if gerr != nil || g == nil || g.Name == "" {
			continue
		}
		names = append(names, g.Name)
	}
	return names, nil
}

// SystemFacts returns the owner facts resolver of the process layer: OS
// group membership from the owner's UID. Profiles are never resolved here,
// so a profiles-scoped directive does not reach the process layer.
func SystemFacts() func(Identity, string) SubjectFacts { return unixGroupFacts(osGroupNames) }
