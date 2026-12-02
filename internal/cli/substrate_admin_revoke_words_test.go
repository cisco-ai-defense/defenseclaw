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

package cli

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/api"
)

// TestGAP1185RevokeRefusalNamesTheAction: a non-administrator's admin revoke
// --list or --lift is refused with words for what they tried, not "end
// another person's sign-ins".
func TestGAP1185RevokeRefusalNamesTheAction(t *testing.T) {
	refused := &api.Error{Status: 403, Reason: "admin_only"}
	for verb, want := range map[string]string{
		"list the people whose sign-ins are ended": "only an administrator can list the people whose sign-ins are ended",
		"lift the end of a person's sign-ins":      "only an administrator can lift the end of a person's sign-ins",
		"end another person's sign-ins":            "only an administrator can end another person's sign-ins",
	} {
		if got := substrateRevokeFail(refused, "", verb).Error(); got != want {
			t.Errorf("%s: %q, want %q", verb, got, want)
		}
	}
}
