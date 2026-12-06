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

package harness

import (
	"bufio"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

// rel-1-0-10:GAP-2352: the local proxy names its process LocalProxyComm, so
// the sandbox's process tree tells the connections it makes for other
// programs from a python program's own.
func TestLocalProxyNamesItsProcess(t *testing.T) {
	if !strings.Contains(string(localProxyScript), `comm.write("`+LocalProxyComm+`")`) {
		t.Fatalf("local_proxy.py does not name its process %q", LocalProxyComm)
	}
	if runtime.GOOS != "linux" {
		t.Skip("the local proxy runs in Linux images")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed on this test host")
	}
	cmd := exec.CommandContext(t.Context(), python, "-I", "local_proxy.py", "--serve")
	cmd.Env = []string{openshell.EnvEgressURL + "=http://127.0.0.1:9"}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "http://127.0.0.1:") {
		t.Fatalf("local proxy printed %q, %v", line, err)
	}
	comm, err := os.ReadFile("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/comm")
	if err != nil || strings.TrimSpace(string(comm)) != LocalProxyComm {
		t.Fatalf("local proxy comm = %q, %v; want %q", comm, err, LocalProxyComm)
	}
}
