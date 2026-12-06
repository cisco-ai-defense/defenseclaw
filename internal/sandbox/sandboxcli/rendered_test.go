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

//go:build !windows

package sandboxcli

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestPolicyShowRendered(t *testing.T) {
	one := &sandboxapi.RenderedPolicy{Backend: "openshell", Sandbox: "a-box", Source: sandboxapi.RenderedSourceLive,
		Files: []sandboxapi.RenderedFile{{Name: "policy.yaml", Format: sandboxapi.FormatOpenShellPolicyYAML, Content: "version: 1\nnetwork_policies: {}\n"}}}

	ta := newTestApp(t, "", sampleSandbox("a-box"))
	ta.daemon.rendered = one
	ta.ok(t, ta.PolicyShow(bg, PolicyOptions{Sandbox: "a-box", Rendered: true}))
	if got := ta.output(); got != one.Files[0].Content {
		t.Fatalf("text = %q", got)
	}
	calls := ta.daemon.callsTo("GET", sandboxapi.PathPolicyRendered)
	if len(calls) != 1 || calls[0].Query != "name=a-box" {
		t.Fatalf("calls = %+v", calls)
	}

	ta = newTestApp(t, "", sampleSandbox("a-box"))
	ta.daemon.rendered = one
	ta.ok(t, ta.PolicyShow(bg, PolicyOptions{Sandbox: "a-box", Rendered: true, Output: OutputJSON}))
	var got sandboxapi.RenderedPolicy
	if err := json.Unmarshal(ta.out.Bytes(), &got); err != nil || !reflect.DeepEqual(&got, one) {
		t.Fatalf("json = %s, %v", ta.output(), err)
	}

	two := &sandboxapi.RenderedPolicy{Backend: "elsewhere", Sandbox: "a-box", Source: sandboxapi.RenderedSourcePending,
		Files: []sandboxapi.RenderedFile{{Name: "box.toml", Format: "toml", Content: "a = 1"}, {Name: "policy.dw", Format: "dw", Content: "b\n"}}}
	ta = newTestApp(t, "", sampleSandbox("a-box"))
	ta.daemon.rendered = two
	ta.ok(t, ta.PolicyShow(bg, PolicyOptions{Sandbox: "a-box", Rendered: true}))
	if got := ta.output(); got != "# box.toml\na = 1\n\n# policy.dw\nb\n" {
		t.Fatalf("two files = %q", got)
	}
}

func TestPolicyShowRenderedRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    PolicyOptions
		code int
		want string
	}{
		{"no sandbox", PolicyOptions{Rendered: true}, 2, "needs --sandbox NAME"},
		{"a resolve flag", PolicyOptions{Rendered: true, Sandbox: "a-box", Pack: "strict"}, 2, "do not apply"},
		{"an older daemon", PolicyOptions{Rendered: true, Sandbox: "a-box"}, 0, "predates policy show --rendered"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ta := newTestApp(t, "", sampleSandbox("a-box"))
			err := ta.PolicyShow(bg, tc.o)
			var exit *ExitError
			if err == nil || !strings.Contains(err.Error(), tc.want) || (tc.code != 0) != (errors.As(err, &exit) && exit.Code == tc.code) {
				t.Fatalf("err = %v", err)
			}
			if tc.code != 0 && len(ta.daemon.callsTo("GET", sandboxapi.PathPolicyRendered)) != 0 {
				t.Fatal("a refused --rendered reached the daemon")
			}
		})
	}
	// A not_found about the sandbox is that answer, never the older-daemon
	// advice: a name with spaces around it (sent trimmed) and a name that
	// happens to be part of a route-missing message alike.
	for _, name := range []string{"gone", " gone ", "page", "route"} {
		ta := newTestApp(t, "", sampleSandbox("a-box"))
		msg := "no DefenseClaw sandbox named " + strings.TrimSpace(name)
		ta.daemon.errors["GET "+sandboxapi.PathPolicyRendered] = sandboxapi.Errorf(sandboxapi.CodeNotFound, "%s", msg)
		if err := ta.PolicyShow(bg, PolicyOptions{Rendered: true, Sandbox: name}); err == nil || !strings.Contains(err.Error(), msg) ||
			strings.Contains(err.Error(), "predates") {
			t.Fatalf("unknown sandbox %q = %v", name, err)
		}
		if calls := ta.daemon.callsTo("GET", sandboxapi.PathPolicyRendered); len(calls) != 1 || calls[0].Query != "name="+strings.TrimSpace(name) {
			t.Fatalf("%q: calls = %+v", name, calls)
		}
	}
}

// A daemon from before the sandbox API answered unknown routes with JSON
// answers a plain-text 404: that is an older daemon too.
func TestPolicyShowRenderedPlainTextNotFoundIsAnOlderDaemon(t *testing.T) {
	ta := newTestApp(t, "", sampleSandbox("a-box"))
	ta.daemon.plainNotFound = sandboxapi.PathPolicyRendered
	if err := ta.PolicyShow(bg, PolicyOptions{Rendered: true, Sandbox: "page"}); err == nil || !strings.Contains(err.Error(), "predates policy show --rendered") {
		t.Fatalf("plain-text 404 = %v", err)
	}
}

// What the file format cannot carry shows as comment lines before the file
// in text (the output stays a valid policy file) and as unshown in JSON.
func TestPolicyShowRenderedNamesWhatItCannotShow(t *testing.T) {
	rp := &sandboxapi.RenderedPolicy{Backend: "openshell", Sandbox: "a-box", Source: sandboxapi.RenderedSourceLive,
		Files: []sandboxapi.RenderedFile{{Name: "policy.yaml", Format: sandboxapi.FormatOpenShellPolicyYAML, Content: "version: 1\n",
			Unshown: []string{`rule "x" endpoint h: rules`}}}}
	ta := newTestApp(t, "", sampleSandbox("a-box"))
	ta.daemon.rendered = rp
	ta.ok(t, ta.PolicyShow(bg, PolicyOptions{Sandbox: "a-box", Rendered: true}))
	if got := ta.output(); got != "# not shown, the file format has no key for it: rule \"x\" endpoint h: rules\nversion: 1\n" {
		t.Fatalf("text = %q", got)
	}
	ta = newTestApp(t, "", sampleSandbox("a-box"))
	ta.daemon.rendered = rp
	ta.ok(t, ta.PolicyShow(bg, PolicyOptions{Sandbox: "a-box", Rendered: true, Output: OutputJSON}))
	if !strings.Contains(ta.output(), `"unshown":`) {
		t.Fatalf("json = %s", ta.output())
	}
}
