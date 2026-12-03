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
	"slices"
	"strconv"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/netguard"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/egress"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
)

// Network is the Box network policy and any allow that was dropped because
// the backend cannot express it. A caller must show Warnings in explain.
type Network struct {
	Policy   string
	Warnings []string
}

const (
	maxBoxNetworkRules = 4096
	maxBoxNetworkBytes = 1 << 20
)

// HostNetworkSnapshot is the own-address and public on-link view captured
// immediately before a Box starts. The runtime must stop on a later change.
type HostNetworkSnapshot struct {
	Addresses []netip.Addr
	OnLink    []netip.Prefix
}

// CompileNetwork renders a default-deny Dogwood policy from the same
// Effective the OpenShell proxy uses. Both address and subnet snapshots must
// be non-nil, even when empty; a missing snapshot refuses.
func CompileNetwork(eff *packs.Effective, ingressPort int, host HostNetworkSnapshot) (Network, error) {
	return compileNetwork(eff, ingressPort, host, "")
}

// modelHost has its own request rule, so a general HTTP permit cannot be
// mistaken for evidence that the model route was used.
func compileNetwork(eff *packs.Effective, ingressPort int, host HostNetworkSnapshot, modelHost string) (Network, error) {
	if err := Check(eff); err != nil {
		return Network{}, err
	}
	if ingressPort < 1 || ingressPort > 65535 || host.Addresses == nil || host.OnLink == nil {
		return Network{}, ruleUnenforceable(eff, "network.host_address_guard")
	}
	var b strings.Builder
	warnings := []string{}
	add := func(id, effect, actions, condition string) {
		fmt.Fprintf(&b, "@id(%s)\n%s (principal, action %s, resource)\nwhen { %s };\n\n",
			strconv.Quote(id), effect, actions, condition)
	}
	netActions := `== Box::Action::"net:connect"`
	httpActions := `== Box::Action::"http:request"`
	ingress := fmt.Sprintf(`context.input.host == "host.box.internal" && context.input.port == %d`, ingressPort)
	add("ingress", "permit", netActions, ingress)
	add("ingress_request", "permit", httpActions, ingress)
	hostNames, intranetNames, privateRanges, neverReach := egress.BoxGuardTables()
	var aliases []string
	for _, name := range hostNames {
		condition := nameCondition(name)
		if name == "host.box.internal" {
			condition += ` && context.input.port != ` + strconv.Itoa(ingressPort)
		}
		aliases = append(aliases, "("+condition+")")
	}
	add("guard_host_alias", "forbid", netActions, balancedOr(aliases))
	add("guard_request_alias", "forbid", httpActions, balancedOr(aliases))
	// A single-label name would otherwise use the host DNS search domain.
	add("guard_single_label", "forbid", netActions, `!(context.input.host like "*.*")`)
	add("guard_request_single_label", "forbid", httpActions, `!(context.input.host like "*.*")`)
	add("block_ipv6", "forbid", netActions, `context.input has ip6 && !(`+ingress+`)`)
	hostRanges := append(slices.Clone(neverReach), netguard.V8PermanentAddressBlocks()...)
	// These four classes are the netip categories in V8 allowsAddr, which
	// cannot be exposed as a prefix list by netip itself.
	for _, raw := range []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4"} {
		hostRanges = append(hostRanges, netip.MustParsePrefix(raw))
	}
	var hostV4 []string
	for _, prefix := range hostRanges {
		if prefix.Addr().Is4() {
			hostV4 = append(hostV4, ipv4PrefixConditions(prefix)...)
		}
	}
	add("guard_host_ipv4", "forbid", netActions,
		`context.input has ip4 && (`+balancedOr(hostV4)+`) && !(`+ingress+`)`)
	var private []string
	for _, prefix := range privateRanges {
		if prefix.Addr().Is4() {
			private = append(private, ipv4PrefixConditions(prefix)...)
		}
	}
	for _, prefix := range host.OnLink {
		if !prefix.IsValid() {
			return Network{}, ruleUnenforceable(eff, "network.host_address_guard")
		}
		if prefix.Addr().Is4() {
			private = append(private, ipv4PrefixConditions(prefix)...)
		}
	}
	// Only an operator's exact DNS allow can open a private address. A
	// wildcard permit is not an exception to this address guard.
	var exactPrivateAllows []string
	for _, raw := range append(eff.OperatorEgressAllow(), eff.Egress.AllowOnly...) {
		p, err := config.ParseOpenShellEgressPattern(raw)
		if err != nil {
			return Network{}, err
		}
		if p.Host != "" && !p.Wildcard {
			exactPrivateAllows = append(exactPrivateAllows, "context.input.host == "+strconv.Quote(p.Host))
		}
	}
	privateWhen := `context.input has ip4 && (` + balancedOr(private) + `) && !(` + ingress + `)`
	if len(exactPrivateAllows) > 0 {
		privateWhen += ` && !(` + balancedOr(exactPrivateAllows) + `)`
	}
	add("guard_private_ipv4", "forbid", netActions, privateWhen)
	var intranet []string
	for _, name := range intranetNames {
		intranet = append(intranet, nameCondition(name))
	}
	intranetWhen := `(` + balancedOr(intranet) + `) && !(` + ingress + `)`
	if len(exactPrivateAllows) > 0 {
		intranetWhen += ` && !(` + balancedOr(exactPrivateAllows) + `)`
	}
	add("guard_intranet_name", "forbid", netActions, intranetWhen)
	add("guard_request_intranet_name", "forbid", httpActions, intranetWhen)
	if len(host.Addresses) > 0 {
		var own []string
		for _, ip := range host.Addresses {
			if !ip.IsValid() {
				return Network{}, ruleUnenforceable(eff, "network.host_address_guard")
			}
			if ip.Is4In6() {
				ip = ip.Unmap()
			}
			if ip.Is4() {
				own = append(own, "context.input.ip4 == "+strconv.Quote(ip.String()))
			}
		}
		if len(own) > 0 {
			add("guard_host_addresses", "forbid", netActions, `context.input has ip4 && (`+balancedOr(own)+`) && !(`+ingress+`)`)
		}
	}
	blocks := append(slices.Clone(eff.Egress.AdminBlock), eff.Egress.Block...)
	for _, name := range eff.Egress.Feeds {
		if name != packs.FeedBuiltin {
			return Network{}, ruleUnenforceable(eff, "egress.feeds")
		}
		feed, err := egress.BuiltinBlocklist()
		if err != nil {
			return Network{}, err
		}
		for _, entry := range feed.Entries {
			blocks = append(blocks, entry.Hosts...)
		}
	}
	if len(blocks) > maxBoxNetworkRules {
		return Network{}, ruleUnenforceable(eff, "egress.feeds")
	}
	for i, raw := range blocks {
		condition, ok, err := patternCondition(raw)
		if err != nil {
			return Network{}, err
		}
		if !ok {
			return Network{}, ruleUnenforceable(eff, "egress.block")
		}
		add(fmt.Sprintf("blocked_destination_%d", i), "forbid", netActions, condition)
		requestCondition, _, err := httpPatternCondition(raw)
		if err != nil {
			return Network{}, err
		}
		add(fmt.Sprintf("blocked_request_%d", i), "forbid", httpActions, requestCondition)
	}
	if eff.NetworkMode != packs.NetworkDeny {
		var permits, requests []string
		if len(eff.Egress.AllowOnly) == 0 && eff.NetworkMode == packs.NetworkOpen {
			// Open mode permits DNS names. An IP literal needs an explicit
			// operator rule, as it does in the proxy policy.
			permits = append(permits, `!(context.input has ip4 && context.input.host == context.input.ip4)`)
			requests = append(requests, "true")
		}
		permitPatterns := eff.Egress.AllowOnly
		if len(permitPatterns) == 0 {
			permitPatterns = eff.Egress.Allow
		}
		for _, raw := range permitPatterns {
			condition, ok, err := patternCondition(raw)
			if err != nil {
				return Network{}, err
			}
			if !ok {
				warnings = append(warnings, "Box dropped an inexpressible allow: "+raw)
				continue
			}
			permits = append(permits, condition)
			requestCondition, _, err := httpPatternCondition(raw)
			if err != nil {
				return Network{}, err
			}
			requests = append(requests, requestCondition)
		}
		if len(permits) > 0 {
			ports := make([]string, 0, len(eff.Egress.Ports))
			for _, port := range eff.Egress.Ports {
				if port < 1 || port > 65535 {
					return Network{}, ruleUnenforceable(eff, "egress.ports")
				}
				ports = append(ports, "context.input.port == "+strconv.Itoa(port))
			}
			if len(ports) > 0 {
				add("allowed_destinations", "permit", netActions,
					`(`+balancedOr(permits)+`) && (`+balancedOr(ports)+`)`)
				requestWhen := `(` + balancedOr(requests) + `) && (` + balancedOr(ports) + `)`
				if modelHost != "" {
					requestWhen += ` && context.input.host != ` + strconv.Quote(modelHost)
				}
				add("allowed_requests", "permit", httpActions, requestWhen)
			}
		}
	}
	if b.Len() > maxBoxNetworkBytes {
		return Network{}, ruleUnenforceable(eff, "egress.feeds")
	}
	return Network{Policy: b.String(), Warnings: warnings}, nil
}

// Dogwood bounds expression nesting. A flat left-associative OR chain of
// address prefixes or curated hosts can exceed that parser limit even though
// every individual term is valid. Keep the logical OR while making its tree
// logarithmic in the number of terms.
func balancedOr(terms []string) string {
	switch len(terms) {
	case 0:
		return ""
	case 1:
		return terms[0]
	}
	mid := len(terms) / 2
	return "(" + balancedOr(terms[:mid]) + " || " + balancedOr(terms[mid:]) + ")"
}

// patternCondition returns false only for CIDR shapes this Dogwood build
// cannot express exactly; denies then refuse, while allows may be dropped.
func patternCondition(raw string) (string, bool, error) {
	p, err := config.ParseOpenShellEgressPattern(raw)
	if err != nil {
		return "", false, err
	}
	if p.Host != "" {
		if p.Wildcard {
			return "context.input.host like " + strconv.Quote("*."+p.Host), true, nil
		}
		return "context.input.host == " + strconv.Quote(p.Host), true, nil
	}
	if p.Prefix.Addr().Is6() {
		// IPv6 is blocked above on this pinned Linux release.
		return "", false, nil
	}
	if p.Prefix.IsSingleIP() {
		return `context.input has ip4 && context.input.ip4 == ` + strconv.Quote(p.Prefix.Addr().String()), true, nil
	}
	bits := p.Prefix.Bits()
	if bits <= 0 || bits%8 != 0 {
		return "", false, nil
	}
	parts := strings.Split(p.Prefix.Addr().String(), ".")
	return `context.input has ip4 && context.input.ip4 like ` + strconv.Quote(strings.Join(parts[:bits/8], ".")+".*"), true, nil
}

// HTTP requests have host and port but no resolved ip4/ip6 fields. The
// connection rule checks the pinned address; the request rule checks the
// original host so an HTTP host change cannot widen an allow-only list.
func httpPatternCondition(raw string) (string, bool, error) {
	condition, ok, err := patternCondition(raw)
	if !ok || err != nil {
		return condition, ok, err
	}
	condition = strings.ReplaceAll(condition, `context.input has ip4 && `, "")
	condition = strings.ReplaceAll(condition, `context.input.ip4`, `context.input.host`)
	return condition, true, nil
}

func nameCondition(raw string) string {
	if strings.HasPrefix(raw, "*.") {
		return `context.input.host like ` + strconv.Quote(raw)
	}
	return `context.input.host == ` + strconv.Quote(raw)
}

// ipv4PrefixConditions emits exact octet-pattern coverage. Dogwood's like
// operator has no CIDR form; splitting a partial octet keeps the generated
// address guards equal to their shared source prefixes.
func ipv4PrefixConditions(prefix netip.Prefix) []string {
	prefix = prefix.Masked()
	bits := prefix.Bits()
	octetBits := (bits + 7) / 8 * 8
	addr := prefix.Addr().As4()
	base := uint64(addr[0])<<24 | uint64(addr[1])<<16 | uint64(addr[2])<<8 | uint64(addr[3])
	count := uint64(1) << uint(octetBits-bits)
	step := uint64(1) << uint(32-octetBits)
	out := make([]string, 0, count)
	for i := uint64(0); i < count; i++ {
		v := base + i*step
		parts := []string{strconv.FormatUint((v>>24)&255, 10), strconv.FormatUint((v>>16)&255, 10),
			strconv.FormatUint((v>>8)&255, 10), strconv.FormatUint(v&255, 10)}
		if octetBits == 32 {
			out = append(out, `context.input.ip4 == `+strconv.Quote(strings.Join(parts, ".")))
		} else {
			out = append(out, `context.input.ip4 like `+strconv.Quote(strings.Join(parts[:octetBits/8], ".")+".*"))
		}
	}
	return out
}
