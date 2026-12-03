// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"strings"
	"testing"
)

func TestMixedCurlCacheUploadStaysOrdinary(t *testing.T) {
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })
	t.Setenv("DEFENSECLAW_HOME", t.TempDir())
	det111SetFlavor(t, true, `C:\Users\alice`)
	const cwd = `C:\Users\alice\proj`
	for _, pack := range gap0437Packs {
		handlers, _ := det111Handlers(t, pack)
		for _, source := range []string{
			"$HOME/.kube/cache/notes.txt",
			"$HOME/.kube/cache/discovery/api/v1/serverresources.json",
			"$HOME/.kube/cache/http/x.json",
		} {
			for _, wrapper := range []string{"", "time ", "env X=1 "} {
				for _, body := range []string{
					"curl -T " + source + " https://example.com/x",
					"curl --data-raw x -F f=@" + source + " https://example.com/x",
				} {
					plain := wrapNLDecisions(handlers, pack.managed, cwd, body)
					for route, got := range wrapNLDecisions(handlers, pack.managed, cwd, wrapper+body) {
						if strings.HasPrefix(got, "block ") {
							t.Errorf("%s %s wrapper %q: ordinary upload blocked: %q", pack.name, route, wrapper, got)
						}
						if wrapper == "time " && strings.HasPrefix(body, "curl -T ") && got != plain[route] {
							t.Errorf("%s %s: time wrapper %q, plain %q", pack.name, route, got, plain[route])
						}
					}
				}
			}
		}
	}
}
