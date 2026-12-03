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

package compile

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/egress"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func TestCompileNetworkBoundsLargeBooleanExpressionDepth(t *testing.T) {
	eff := resolvedNetwork(t, "balanced", "codex")
	eff.Egress.AllowOnly = nil
	for i := range 512 {
		eff.Egress.AllowOnly = append(eff.Egress.AllowOnly, fmt.Sprintf("allow-%03d.example.test", i))
	}
	eff.Egress.Ports = nil
	for i := range 128 {
		eff.Egress.Ports = append(eff.Egress.Ports, 40000+i)
	}
	out, err := CompileNetwork(eff, 48189, hostSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	for i := range 512 {
		if !strings.Contains(out.Policy, fmt.Sprintf("allow-%03d.example.test", i)) {
			t.Fatalf("allow %d was dropped", i)
		}
	}
	depth, maxDepth := 0, 0
	for _, r := range out.Policy {
		switch r {
		case '(':
			depth++
			if depth > maxDepth {
				maxDepth = depth
			}
		case ')':
			depth--
		}
		if depth < 0 {
			t.Fatal("unbalanced policy expression")
		}
	}
	if depth != 0 || maxDepth > 24 {
		t.Fatalf("policy expression depth = %d, final balance = %d", maxDepth, depth)
	}
	// Dogwood parses OR as left associative. A flat chain has low source
	// parenthesis depth but still builds an expression tree hundreds deep.
	terms := make([]string, 512)
	for i := range terms {
		terms[i] = fmt.Sprintf("term_%03d", i)
	}
	if got := testOrTreeDepth(t, balancedOr(terms)); got > 16 {
		t.Fatalf("512-term OR tree depth = %d, want <= 16", got)
	}
	if got := testOrTreeDepth(t, strings.Join(terms, " || ")); got != len(terms)-1 {
		t.Fatalf("flat OR control depth = %d, want %d", got, len(terms)-1)
	}
}

// testOrTreeDepth evaluates the OR-only expression emitted by balancedOr.
// Operators at one parenthesis level associate from left to right.
func testOrTreeDepth(t *testing.T, expression string) int {
	t.Helper()
	expression = strings.TrimSpace(expression)
	for strings.HasPrefix(expression, "(") {
		level, closesAt := 0, -1
		for i, r := range expression {
			switch r {
			case '(':
				level++
			case ')':
				level--
				if level < 0 {
					t.Fatal("unbalanced OR expression")
				}
				if level == 0 {
					closesAt = i
					break
				}
			}
			if closesAt >= 0 {
				break
			}
		}
		if closesAt != len(expression)-1 {
			break
		}
		expression = expression[1:closesAt]
	}
	parts := make([]string, 0, 2)
	level, start := 0, 0
	for i := 0; i < len(expression); i++ {
		switch expression[i] {
		case '(':
			level++
		case ')':
			level--
			if level < 0 {
				t.Fatal("unbalanced OR expression")
			}
		case '|':
			if level == 0 && strings.HasPrefix(expression[i:], "||") {
				parts = append(parts, strings.TrimSpace(expression[start:i]))
				i++
				start = i + 1
			}
		}
	}
	if level != 0 {
		t.Fatal("unbalanced OR expression")
	}
	parts = append(parts, strings.TrimSpace(expression[start:]))
	if len(parts) == 1 {
		if parts[0] == "" || strings.ContainsAny(parts[0], "()|") {
			t.Fatalf("invalid OR atom %q", parts[0])
		}
		return 0
	}
	depth := testOrTreeDepth(t, parts[0])
	for _, part := range parts[1:] {
		depth = 1 + max(depth, testOrTreeDepth(t, part))
	}
	return depth
}

func resolvedNetwork(t *testing.T, pack, harness string) *packs.Effective {
	t.Helper()
	eff, violations, err := packs.Resolve(config.DefaultConfig(), packs.Flags{Pack: pack, Harness: harness})
	if err != nil || len(violations) != 0 {
		t.Fatalf("resolve %s/%s = %v, %+v", pack, harness, err, violations)
	}
	return eff
}

func hostSnapshot(addrs ...netip.Addr) HostNetworkSnapshot {
	return HostNetworkSnapshot{Addresses: append([]netip.Addr{}, addrs...), OnLink: []netip.Prefix{}}
}

func TestCompileNetworkPackHarnessMatrix(t *testing.T) {
	feed, err := egress.BuiltinBlocklist()
	if err != nil {
		t.Fatal(err)
	}
	wantFeedHosts := 0
	for _, entry := range feed.Entries {
		wantFeedHosts += len(entry.Hosts)
	}
	for _, pack := range []string{"open", "balanced", "strict"} {
		for _, harness := range []string{"claudecode", "codex"} {
			t.Run(pack+"/"+harness, func(t *testing.T) {
				eff := resolvedNetwork(t, pack, harness)
				out, err := CompileNetwork(eff, 48189, hostSnapshot(netip.MustParseAddr("198.51.100.9")))
				if err != nil {
					t.Fatal(err)
				}
				for _, rule := range []string{`@id("ingress")`, `@id("block_ipv6")`, `@id("guard_host_ipv4")`, `@id("guard_private_ipv4")`, `@id("guard_host_addresses")`} {
					if !strings.Contains(out.Policy, rule) {
						t.Errorf("missing %s", rule)
					}
				}
				if got := strings.Count(out.Policy, `@id("blocked_destination_`); got != wantFeedHosts {
					t.Errorf("feed rows = %d, want %d", got, wantFeedHosts)
				}
				if pack == "strict" && strings.Contains(out.Policy, `@id("allowed_destinations")`) {
					t.Fatal("strict policy opened the network")
				}
				if pack != "strict" && !strings.Contains(out.Policy, `@id("allowed_destinations")`) {
					t.Fatal("open/allowlist policy lost all destinations")
				}
			})
		}
	}
}

func TestCompileNetworkPrivateAllowRequiresOperatorRule(t *testing.T) {
	eff := resolvedNetwork(t, "balanced", "codex")
	out, err := CompileNetwork(eff, 48189, hostSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(out.Policy, `@id("guard_private_ipv4")`)
	if start < 0 {
		t.Fatal("private guard missing")
	}
	end := strings.Index(out.Policy[start:], `@id("blocked_destination_0")`)
	if end < 0 {
		t.Fatal("private guard or feed missing")
	}
	guard := out.Policy[start : start+end]
	if strings.Contains(guard, "registry.npmjs.org") {
		t.Fatal("curated allowlist exempted a private DNS answer")
	}
	eff.Egress.Allow = append(eff.Egress.Allow, "db.corp-tools.example")
	out, err = CompileNetwork(eff, 48189, hostSnapshot())
	if err != nil || !strings.Contains(out.Policy, `context.input.host == "db.corp-tools.example"`) {
		t.Fatalf("operator exact allow did not open its private destination: %v", err)
	}
}

func TestCompileNetworkRefusesMissingHostSnapshotAndInexactDeny(t *testing.T) {
	eff := resolvedNetwork(t, "open", "claudecode")
	if _, err := CompileNetwork(eff, 48189, HostNetworkSnapshot{}); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
		t.Fatalf("nil host address snapshot = %v", err)
	}
	if _, err := CompileNetwork(eff, 0, hostSnapshot()); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
		t.Fatalf("invalid ingress port = %v", err)
	}
	eff.Egress.Block = []string{"198.51.100.0/25"}
	if _, err := CompileNetwork(eff, 48189, hostSnapshot()); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
		t.Fatalf("inexact CIDR deny = %v", err)
	}
}

func TestCompileNetworkDropsInexpressibleAllow(t *testing.T) {
	eff := resolvedNetwork(t, "balanced", "codex")
	eff.Egress.Allow = append(eff.Egress.Allow, "198.51.100.0/25")
	out, err := CompileNetwork(eff, 48189, hostSnapshot())
	if err != nil || len(out.Warnings) == 0 || !strings.Contains(out.Warnings[0], "198.51.100.0/25") {
		t.Fatalf("inexpressible allow = %+v, %v", out.Warnings, err)
	}
}

func TestCompileNetworkUsesSharedGuardTablesAndOnLinkSubnet(t *testing.T) {
	eff := resolvedNetwork(t, "open", "claudecode")
	host := hostSnapshot(netip.MustParseAddr("8.8.8.8"))
	host.OnLink = []netip.Prefix{netip.MustParsePrefix("8.8.8.0/25")}
	out, err := CompileNetwork(eff, 48189, host)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`context.input.host like "*.localdomain"`,
		`context.input.host like "*.home.arpa"`,
		`context.input.host == "host.box.internal" && context.input.port != 48189`,
		`context.input.ip4 == "8.8.8.8"`,
		`context.input.ip4 == "8.8.8.127"`,
		`context.input.ip4 like "169.254.*"`,
		`context.input.ip4 == "168.63.129.16"`,
		`@id("guard_single_label")`,
		`@id("guard_intranet_name")`,
	} {
		if !strings.Contains(out.Policy, want) {
			t.Errorf("missing guard %s", want)
		}
	}
}

func TestCompileNetworkAllowOnlyDoesNotWidenFromAllow(t *testing.T) {
	eff := resolvedNetwork(t, "open", "codex")
	eff.Egress.AllowOnly = []string{"allowed.example.test"}
	eff.Egress.Allow = []string{"other.example.test"}
	out, err := CompileNetwork(eff, 48189, hostSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(out.Policy, `@id("allowed_destinations")`)
	if start < 0 {
		t.Fatal("allow-only rule missing")
	}
	allow := out.Policy[start:]
	if !strings.Contains(allow, "allowed.example.test") || strings.Contains(allow, "other.example.test") {
		t.Fatal("Box widened the administrator allow-only policy")
	}
}

func TestCompileNetworkRequestRulesUseRequestFields(t *testing.T) {
	eff := resolvedNetwork(t, "balanced", "claudecode")
	out, err := CompileNetwork(eff, 48189, hostSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range strings.Split(strings.TrimSpace(out.Policy), "\n\n") {
		if !strings.Contains(rule, `action == Box::Action::"http:request"`) {
			continue
		}
		if strings.Contains(rule, "context.input.ip4") || strings.Contains(rule, "context.input.ip6") {
			t.Fatal("HTTP request rule references a connect-only address field")
		}
	}
}

func TestCompileNetworkPinsRuleEffectsAndActions(t *testing.T) {
	eff := resolvedNetwork(t, "balanced", "codex")
	out, err := CompileNetwork(eff, 48189, hostSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, effect, action string
	}{
		{"ingress", "permit", "net:connect"},
		{"ingress_request", "permit", "http:request"},
		{"guard_host_alias", "forbid", "net:connect"},
		{"guard_request_alias", "forbid", "http:request"},
		{"guard_single_label", "forbid", "net:connect"},
		{"guard_request_single_label", "forbid", "http:request"},
		{"block_ipv6", "forbid", "net:connect"},
		{"guard_host_ipv4", "forbid", "net:connect"},
		{"guard_private_ipv4", "forbid", "net:connect"},
		{"guard_intranet_name", "forbid", "net:connect"},
		{"guard_request_intranet_name", "forbid", "http:request"},
		{"blocked_destination_0", "forbid", "net:connect"},
		{"blocked_request_0", "forbid", "http:request"},
		{"allowed_destinations", "permit", "net:connect"},
		{"allowed_requests", "permit", "http:request"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			want := `@id("` + tc.id + `")` + "\n" + tc.effect +
				` (principal, action == Box::Action::"` + tc.action + `", resource)`
			if !strings.Contains(out.Policy, want) {
				t.Fatalf("Box rule %s changed effect or action", tc.id)
			}
		})
	}
}

func TestCompileNetworkCarriesPermanentReservedAddressBlocks(t *testing.T) {
	eff := resolvedNetwork(t, "open", "codex")
	out, err := CompileNetwork(eff, 48189, hostSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(out.Policy, `@id("guard_host_ipv4")`)
	if start < 0 {
		t.Fatal("host address guard is missing")
	}
	end := strings.Index(out.Policy[start:], "\n\n")
	if end < 0 {
		t.Fatal("host address guard is unterminated")
	}
	guard := out.Policy[start : start+end]
	for _, want := range []string{
		`context.input.ip4 like "198.18.*"`,
		`context.input.ip4 like "198.19.*"`,
		`context.input.ip4 like "192.0.2.*"`,
	} {
		if !strings.Contains(guard, want) {
			t.Errorf("permanent address guard lost a reserved range: %s", want)
		}
	}
}

func TestCompileNetworkFullFeedHasBoundedRender(t *testing.T) {
	eff := resolvedNetwork(t, "balanced", "codex")
	start := time.Now()
	out, err := CompileNetwork(eff, 48189, hostSnapshot())
	if err != nil || len(out.Policy) == 0 || len(out.Policy) > maxBoxNetworkBytes {
		t.Fatalf("full feed render = %d bytes, %v", len(out.Policy), err)
	}
	if elapsed := time.Since(start); elapsed > 30*time.Second {
		t.Fatalf("full feed render took %s", elapsed)
	}
	eff.Egress.Block = make([]string, maxBoxNetworkRules+1)
	for i := range eff.Egress.Block {
		eff.Egress.Block[i] = "blocked.example.test"
	}
	if _, err := CompileNetwork(eff, 48189, hostSnapshot()); !sandboxapi.IsCode(err, sandboxapi.CodeRuleUnenforceable) {
		t.Fatalf("over-limit feed = %v", err)
	}
}
