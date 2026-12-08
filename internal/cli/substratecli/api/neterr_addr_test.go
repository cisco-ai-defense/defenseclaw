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

package api

import (
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
)

// A login that curl completes from the same shell failed with only "no
// network route": the error did not say which address the dial used (a
// name can resolve to another address for this program) nor how to tell a
// missing route from macOS Local Network privacy refusing this program. It
// now names the dialed address, the system's words and, on macOS, the
// program to allow and the curl check that tells the two apart.
func TestNoRouteNamesTheDialedAddressAndTheProgram(t *testing.T) {
	prev := transportGOOS
	t.Cleanup(func() { transportGOOS = prev })
	addr := &net.TCPAddr{IP: net.ParseIP("10.0.3.4"), Port: 8445}
	for _, tc := range []struct {
		goos  string
		errno syscall.Errno
		words string
	}{
		{"darwin", syscall.EHOSTUNREACH, "(no route to host)"},
		{"darwin", syscall.ENETUNREACH, "(network is unreachable)"},
		{"linux", syscall.EHOSTUNREACH, "(no route to host)"},
	} {
		transportGOOS = tc.goos
		dial := &net.OpError{Op: "dial", Net: "tcp", Addr: addr, Err: os.NewSyscallError("connect", tc.errno)}
		got := friendlyTransport("cluster.example.test:8445", dial).Error()
		if !strings.Contains(got, "no network route to the cluster address 10.0.3.4:8445 "+tc.words) {
			t.Errorf("%s %v: %q does not name the dialed address and the cause", tc.goos, tc.errno, got)
		}
		mac := strings.Contains(got, "if curl reaches that address from this shell, macOS Local Network privacy is refusing "+transportProgram()+":")
		if mac != (tc.goos == "darwin") {
			t.Errorf("%s: Local Network hint = %v: %q", tc.goos, mac, got)
		}
		if !errors.Is(friendlyTransport("h", dial), tc.errno) {
			t.Errorf("%s: the cause is lost", tc.goos)
		}
	}
}
