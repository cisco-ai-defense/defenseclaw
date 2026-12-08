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

import "testing"

// TestGAP1175SubstrateUSDShowsSubCentCost: substrate-1 GAP-1175. A turn of
// the kit's default model costs a fraction of a cent; the COST column
// rounded it to $0.00, as if it had no cost.
func TestGAP1175SubstrateUSDShowsSubCentCost(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	for i, c := range []struct {
		in   *float64
		want string
	}{
		{nil, "-"},
		{f(0), "$0.00"},
		{f(0.0022), "$0.0022"},
		{f(0.00001), "<$0.0001"},
		{f(16.13), "$16.13"},
		{f(0.01), "$0.01"},
	} {
		if got := substrateUSD(c.in); got != c.want {
			t.Errorf("case %d: substrateUSD = %q, want %q", i, got, c.want)
		}
	}
}
