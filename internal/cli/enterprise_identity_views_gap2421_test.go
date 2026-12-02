// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/cliusage"
	"github.com/defenseclaw/defenseclaw/internal/enterprisestatus"
)

func gap2421Platform() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

// GAP-2421: ide-plugins --user <no such account> printed an empty listing
// and exited 0, while discovery --user refused it. A name that lists nothing
// and names no account is refused with the spellings --user takes, as
// agent-identities does; an existing account with no plugins still lists.
func TestGAP2421IDEPluginsRejectsUnknownAccount(t *testing.T) {
	previous := enterpriseIdentityViewGet
	t.Cleanup(func() { enterpriseIdentityViewGet = previous })
	enterpriseIdentityViewGet = func(path string, out any) (string, error) {
		switch {
		case strings.Contains(path, "/api/v1/guardrail/profiles/resolve?") && strings.Contains(path, "user=nonesuch"):
			return "", json.Unmarshal([]byte(`{"lookup_error":"no account named \"nonesuch\" on this host","subject":{"user_id":""}}`), out)
		case strings.HasPrefix(path, "/api/v1/guardrail/profiles/resolve?"):
			return "", json.Unmarshal([]byte(`{"subject":{"user_id":"1001","user_name":"alice"}}`), out)
		case strings.HasPrefix(path, "/api/v1/ai-usage/ide-plugins?"):
			return "", json.Unmarshal([]byte(`{"enabled":true,"total":0,"plugins":[],"installations":[]}`), out)
		}
		t.Fatalf("unexpected request: %s", path)
		return "", nil
	}
	view := enterpriseIdentityViews[2]
	if view.use != "ide-plugins" {
		t.Fatalf("view 2 is %s", view.use)
	}
	cmd := newEnterpriseIdentityViewCommand(gap2421Platform(), view)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"--user", "nonesuch"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "no account named") || !strings.Contains(err.Error(), "--user takes") ||
		cliusage.ExitCode(err) != enterprisestatus.InvalidArgsExitCode(runtime.GOOS) {
		t.Fatalf("ide-plugins --user nonesuch = %v", err)
	}
	cmd = newEnterpriseIdentityViewCommand(gap2421Platform(), view)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--user", "alice"})
	if err := cmd.Execute(); err != nil || !strings.Contains(out.String(), `"total": 0`) {
		t.Fatalf("ide-plugins --user <existing account> = %v:\n%s", err, out.String())
	}
}

// A blank --user is no account: profile-explain asks for one instead of
// asking the gateway about an account named by spaces.
func TestGAP2421ProfileExplainBlankUserIsMissing(t *testing.T) {
	previous := enterpriseIdentityViewGet
	t.Cleanup(func() { enterpriseIdentityViewGet = previous })
	enterpriseIdentityViewGet = func(path string, _ any) (string, error) {
		t.Fatalf("a blank --user reached the gateway: %s", path)
		return "", nil
	}
	for _, blank := range []string{"", "   "} {
		cmd := newEnterpriseIdentityViewCommand(gap2421Platform(), enterpriseIdentityViews[0])
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetArgs([]string{"--user", blank})
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "--user is required") {
			t.Fatalf("profile-explain --user %q = %v", blank, err)
		}
	}
}
