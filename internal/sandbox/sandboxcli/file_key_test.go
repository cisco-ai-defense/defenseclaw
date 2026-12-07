// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package sandboxcli

import (
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell"
)

// A port move names the key the config writer writes in the user's file:
// openshell.* before config_version 10, sandbox.* from 10.
func TestSandboxPortMoveNamesTheKeyItWrites(t *testing.T) {
	for _, c := range []struct {
		version          int
		ingress, egress  string
		wrongIn, wrongEg string
	}{
		{9, "openshell.ingress_port", "openshell.egress_port", "sandbox.ingress_port", "sandbox.openshell.egress_port"},
		{10, "sandbox.ingress_port", "sandbox.openshell.egress_port", "openshell.ingress_port", "openshell.egress_port"},
	} {
		t.Run(fmt.Sprint(c.version), func(t *testing.T) {
			ta := newTestApp(t, "")
			body := fmt.Sprintf("config_version: %d\ndata_dir: %s\n", c.version, ta.Cfg.DataDir)
			if err := os.WriteFile(ta.ConfigPath, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := ta.fileKey(ingressPortKey); got != c.ingress {
				t.Fatalf("fileKey(%s) = %s, want %s", ingressPortKey, got, c.ingress)
			}
			if got := ta.fileKey(egressPortKey); got != c.egress {
				t.Fatalf("fileKey(%s) = %s, want %s", egressPortKey, got, c.egress)
			}
			// No free port near the held ones: setup says which key to set.
			saved := sandboxPortProbe
			sandboxPortProbe = func(string, string) (net.Listener, error) { return nil, fmt.Errorf("busy") }
			t.Cleanup(func() { sandboxPortProbe = saved })
			rep := &openshell.DoctorReport{}
			for _, name := range []string{"ingress", "egress"} {
				rep.Checks = append(rep.Checks, openshell.Check{ID: openshell.CheckIDPortPrefix + name, Status: openshell.StatusFail,
					Detail: "127.0.0.1:1 is in use by another process"})
			}
			if _, err := ta.offerFreeSandboxPorts(rep, true); err != nil {
				t.Fatal(err)
			}
			out := ta.output()
			for _, want := range []string{"set " + c.ingress + " to a free port", "set " + c.egress + " to a free port"} {
				if !strings.Contains(out, want) {
					t.Fatalf("output lacks %q:\n%s", want, out)
				}
			}
			for _, wrong := range []string{"set " + c.wrongIn + " ", "set " + c.wrongEg + " "} {
				if strings.Contains(out, wrong) {
					t.Fatalf("output names %q, a key the file does not hold:\n%s", wrong, out)
				}
			}
		})
	}
}
