// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package compile

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/pelletier/go-toml/v2"

	profiles "github.com/defenseclaw/defenseclaw/internal/sandbox/profileid"
)

func TestRenderBoxIngressSecretIsDestinationScoped(t *testing.T) {
	skipBoxLaunchOnWindows(t)
	plan := renderFixture(t)
	program := filepath.Join(t.TempDir(), "defenseclaw")
	if err := os.WriteFile(program, []byte("fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	plan.Model = &ModelRoute{ProfileID: profiles.OpenAIID, HelperExecutable: program, MainAPIPort: 51875}
	plan.Ingress = &IngressBinding{SandboxID: "bx-0123456789ab"}
	out, err := Render(resolvedNetwork(t, "balanced", "codex"), plan)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Agent struct {
			Env map[string]string `toml:"env"`
		} `toml:"agent"`
		Egress map[string]tomlEgress `toml:"egress"`
	}
	if err := toml.Unmarshal([]byte(out.TOML), &decoded); err != nil {
		t.Fatal(err)
	}
	route, ok := decoded.Egress["ingress"]
	if !ok || len(route.Destinations) != 1 || route.Destinations[0] != fmt.Sprintf("host.box.internal:%d", plan.IngressPort) ||
		route.Secret.Ref != "defenseclaw://DEFENSECLAW_SANDBOX_TOKEN" ||
		route.Secret.Env != "DEFENSECLAW_SANDBOX_TOKEN" ||
		route.Secret.Header != "Authorization" || route.Secret.Prefix != "Bearer " {
		t.Fatal("the ingress bearer has no exact destination-scoped secret route")
	}
	if _, present := decoded.Agent.Env["DEFENSECLAW_SANDBOX_TOKEN"]; present {
		t.Fatal("the ingress bearer name reached the agent environment")
	}
	plan.Model.MainAPIPort = plan.IngressPort
	if _, err := Render(resolvedNetwork(t, "balanced", "codex"), plan); err == nil {
		t.Fatal("ingress and main API port collision was accepted")
	}
}
