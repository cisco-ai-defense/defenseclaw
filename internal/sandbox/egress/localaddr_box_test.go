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

package egress

import (
	"net"
	"slices"
	"testing"
)

func TestBoxInterfaceGuardSnapshotUsesLiveInterfaces(t *testing.T) {
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	wantAddrs, wantSubnets := interfaceAddrSet(interfaces)
	if len(wantAddrs) == 0 {
		t.Fatal("the test host has no interface addresses")
	}
	gotAddrs, gotSubnets, err := BoxInterfaceGuardSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(gotAddrs) != len(wantAddrs) || len(gotSubnets) != len(wantSubnets) {
		t.Fatalf("Box snapshot lost interface classes: addresses %d/%d, on-link %d/%d",
			len(gotAddrs), len(wantAddrs), len(gotSubnets), len(wantSubnets))
	}
	for addr := range wantAddrs {
		if !slices.Contains(gotAddrs, addr) {
			t.Fatal("Box snapshot lost a live interface address")
		}
	}
	for _, subnet := range wantSubnets {
		if !slices.Contains(gotSubnets, subnet) {
			t.Fatal("Box snapshot lost a live on-link subnet")
		}
	}
}
