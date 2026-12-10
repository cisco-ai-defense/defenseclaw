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

// Package ehmanifest defines the enterprise hook guardian manifest and
// Unix eligible-accounts record shapes and readers so slim binaries such as
// cmd/defenseclaw-sensor-helper can read them without linking the full
// enterprisehooks, connector, or D-Bus packages.
package ehmanifest

type Manifest struct {
	Version int              `json:"version" yaml:"version"`
	Targets []ManifestTarget `json:"targets" yaml:"targets"`
	// Skipped lists rows left out because they were invalid, where the
	// platform isolates a bad row instead of rejecting the whole manifest.
	Skipped []ManifestRowSkip `json:"-" yaml:"-"`
}

// ManifestRowSkip is one manifest row that was left out, by its index in
// the file.
type ManifestRowSkip struct {
	Index  int
	Reason string
}

type ManifestTarget struct {
	User         string `json:"user,omitempty" yaml:"user,omitempty"`
	UserHome     string `json:"user_home,omitempty" yaml:"user_home,omitempty"`
	UID          *int   `json:"uid,omitempty" yaml:"uid,omitempty"`
	GID          *int   `json:"gid,omitempty" yaml:"gid,omitempty"`
	SID          string `json:"sid,omitempty" yaml:"sid,omitempty"`
	Connector    string `json:"connector,omitempty" yaml:"connector,omitempty"`
	DataDir      string `json:"data_dir,omitempty" yaml:"data_dir,omitempty"`
	AgentVersion string `json:"agent_version,omitempty" yaml:"agent_version,omitempty"`
	Enabled      *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Deferred     bool   `json:"deferred,omitempty" yaml:"deferred,omitempty"`
	HomeInode    uint64 `json:"home_inode,omitempty" yaml:"home_inode,omitempty"`
}

func (t ManifestTarget) IsEnabled() bool {
	return t.Enabled == nil || *t.Enabled
}

func (t ManifestTarget) IsDeferred() bool {
	return t.IsEnabled() && t.Deferred
}
