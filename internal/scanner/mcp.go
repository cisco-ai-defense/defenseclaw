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

package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/defenseclaw/defenseclaw/internal/asciifold"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/envvars"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/managed/mcpasuser"
	"github.com/defenseclaw/defenseclaw/internal/mcplocal"
	"github.com/defenseclaw/defenseclaw/internal/processutil"
)

// mcpScanTargetLooksLikeURL returns true when “target“ parses as a
// remote URL (http/https/ws/wss/sse). Local paths and stdio targets
// fall through unchanged so the scanner still accepts them.
func mcpScanTargetLooksLikeURL(target string) bool {
	if target == "" {
		return false
	}
	lower := strings.ToLower(target)
	for _, scheme := range []string{"http://", "https://", "ws://", "wss://", "sse://"} {
		if strings.HasPrefix(lower, scheme) {
			return true
		}
	}
	return false
}

// mcpScanTargetNotScanned is the refusal of a server on a local or internal
// address, in the words the audit rows and the block alert carry: what the
// scanner does not do, that the server was not scanned, and the
// administrator routes that admit one they trust. Before it read only "MCP
// scan target IP 127.0.0.1 is loopback/private/link-local/multicast", and
// nothing said that every local or internal HTTP server is blocked
// (GAP-0663).
func mcpScanTargetNotScanned(target, why string) error {
	return fmt.Errorf("the MCP scanner does not connect to loopback, private, link-local or multicast addresses "+
		"and %s %s, so the server was not scanned; "+
		"to admit a server you trust, an administrator adds it to asset_policy.mcp.allowed by name and url "+
		"(an allowed server is not scanned) or sets admission.mcp.scan_on_install: false", target, why)
}

// mcpScanLookupIP resolves an MCP scan URL's host; a seam for tests.
var mcpScanLookupIP = net.LookupIP

// MCPTargetRefusal names why the scanner refuses an MCP URL from the URL
// text alone, before any name is resolved.
type MCPTargetRefusal string

const (
	// MCPTargetRefusalNone: the URL is not refused from its text.
	MCPTargetRefusalNone MCPTargetRefusal = ""
	// MCPTargetRefusalCredentials: the URL carries inline credentials.
	MCPTargetRefusalCredentials MCPTargetRefusal = "credentials"
	// MCPTargetRefusalAddress: the host is a loopback alias, the metadata host,
	// or a literal loopback, private, link-local, multicast, unspecified or
	// metadata address.
	MCPTargetRefusalAddress MCPTargetRefusal = "address"
	// MCPTargetRefusalMalformed: the URL does not parse or names no host.
	MCPTargetRefusalMalformed MCPTargetRefusal = "malformed"
)

// mcpScanTargetTextRefusal is every refusal of an MCP scan URL that needs no
// name resolved. validateMCPScanTargetURL applies it and MCPScanTargetRefusal
// reports it to the watcher, so the managed gateway holds exactly the
// definitions the scanner refuses from their text. literal says the host is an
// address, which needs no resolving either.
func mcpScanTargetTextRefusal(target string) (kind MCPTargetRefusal, literal bool, host string, err error) {
	u, perr := url.Parse(target)
	if perr != nil {
		return MCPTargetRefusalMalformed, false, "", fmt.Errorf("invalid MCP scan target URL: %w", perr)
	}
	if u.User != nil {
		return MCPTargetRefusalCredentials, false, "", errors.New("MCP scan target URL must not contain inline credentials")
	}
	host = u.Hostname()
	if host == "" {
		return MCPTargetRefusalMalformed, false, "", errors.New("MCP scan target URL has empty host")
	}
	lowerHost := strings.ToLower(host)
	if lowerHost == "localhost" ||
		lowerHost == "ip6-localhost" ||
		lowerHost == "ip6-loopback" ||
		strings.HasSuffix(lowerHost, ".localhost") {
		return MCPTargetRefusalAddress, false, host, mcpScanTargetNotScanned(target, fmt.Sprintf("names the loopback host %s", host))
	}
	if lowerHost == "metadata.google.internal" {
		return MCPTargetRefusalAddress, false, host, fmt.Errorf("MCP scan target %q points at cloud metadata host", host)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// An address the resolvers read from a shorthand (127.1, 0,
		// 2130706433, 0x7f000001, 0177.0.0.1) is the address it names.
		if addr, ok := config.LegacyIPv4Host(host); ok {
			ip = net.IP(addr.AsSlice())
		}
	}
	if ip != nil {
		if ip.IsLoopback() ||
			ip.IsPrivate() ||
			ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() ||
			ip.IsUnspecified() ||
			ip.IsMulticast() {
			return MCPTargetRefusalAddress, true, host, mcpScanTargetNotScanned(target, fmt.Sprintf("is on %s, %s", ip, mcpScanAddressClass(ip)))
		}
		// AWS / Oracle / DO IMDS literals.
		if ip.String() == "169.254.169.254" || ip.String() == "fd00:ec2::254" {
			return MCPTargetRefusalAddress, true, host, fmt.Errorf("MCP scan target %s is a cloud metadata endpoint", ip)
		}
		return MCPTargetRefusalNone, true, host, nil
	}
	return MCPTargetRefusalNone, false, host, nil
}

// MCPScanTargetRefusal reports why the scanner refuses an MCP server URL from
// its text alone (inline credentials, no host, a loopback alias, the metadata
// host, or a literal local address), whatever the process environment says. A host the
// scanner refuses only after resolving its name is not named here: the scan
// decides that one.
func MCPScanTargetRefusal(target string) MCPTargetRefusal {
	target = strings.TrimSpace(target)
	if !mcpScanTargetLooksLikeURL(target) {
		return MCPTargetRefusalNone
	}
	kind, _, _, _ := mcpScanTargetTextRefusal(target)
	return kind
}

// validateMCPScanTargetURL refuses MCP scan URLs that point at
// loopback / private / link-local / cloud metadata destinations, or
// that embed inline credentials. The check is opt-out via
// DEFENSECLAW_ALLOW_LOCAL_MCP_TARGETS=1 for local development only.
func validateMCPScanTargetURL(target string) error {
	if envvars.Getenv("DEFENSECLAW_ALLOW_LOCAL_MCP_TARGETS") == "1" {
		return nil
	}
	_, literal, host, err := mcpScanTargetTextRefusal(target)
	if err != nil || literal {
		return err
	}
	addrs, err := mcpScanLookupIP(host)
	if err != nil {
		// No address, so nothing is dialed and the server was not scanned.
		// That is a scan that did not finish, not a refusal of the definition
		// of the server: unverified_server decides, as mcp set does
		// (GAP-1277). An address that resolves later is checked by the next
		// scan.
		return fmt.Errorf("MCP scan target %q does not resolve: %w: %w", host, errMCPScanTargetUnresolved, err)
	}
	for _, ip := range addrs {
		if ip.IsLoopback() ||
			ip.IsPrivate() ||
			ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() ||
			ip.IsUnspecified() ||
			ip.IsMulticast() ||
			ip.String() == "169.254.169.254" ||
			ip.String() == "fd00:ec2::254" {
			return mcpScanTargetNotScanned(target, fmt.Sprintf("resolves to %s, %s", ip, mcpScanAddressClass(ip)))
		}
	}
	return nil
}

// mcpScanAddressClass names the class of a refused address.
func mcpScanAddressClass(ip net.IP) string {
	switch {
	case ip.IsLoopback():
		return "a loopback address"
	case ip.IsPrivate():
		return "a private address"
	case ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast():
		return "a link-local address"
	case ip.IsUnspecified():
		return "the unspecified address"
	default:
		return "a multicast address"
	}
}

// MCPScanner shells out to the SDK-backed Python CLI
// (“defenseclaw mcp scan --json“) rather than the standalone
// “mcp-scanner“ binary. The standalone binary never had a usable
// “scan“ subcommand, and “defenseclaw mcp scan“ already resolves
// URL-vs-name targets (including local stdio servers), honours the
// “--analyzers/--scan-*“ knobs, and emits “ScanResult.to_json()“ —
// the exact contract the plugin scanner already parses, so there is a
// single SDK code path with no drift-prone second JSON schema.
//
// LLM and Cisco AI Defense credentials are resolved by the Python CLI
// from its own config, so they are not injected into the subprocess env.
type MCPScanner struct {
	Config         config.MCPScannerConfig
	LLM            config.LLMConfig
	CiscoAIDefense config.CiscoAIDefenseConfig
	// ServerEntry is the exact watcher registration for a local stdio scan.
	// It is sent to the Windows runtime on stdin, not on its command line.
	ServerEntry *config.MCPServerEntry
	// RulePack is the guardrail rule pack the Windows scanner runtime lays
	// over the server definition (GAP-0296). The Python CLI resolves its own
	// from config.yaml, so only the runtime command line carries it.
	RulePack MCPRulePack
	// Project and Connector name where a project-scoped local server is
	// defined (its .mcp.json or the local scope of ~/.claude.json): the
	// Python CLI resolves a bare server name against the configuration of
	// its working folder, so the scan runs there for that connector. A name
	// looked up from the gateway folder was never found (GAP-0623).
	Project   string
	Connector string

	// workDirRefused is the server working folder the scan did not use and
	// why, for the scan failure message.
	workDirRefused string
}

// mcpScannerBinary returns the executable to invoke, coercing the
// empty default and the legacy “mcp-scanner“ value to “defenseclaw“.
// A bare “mcp-scanner“ can never work here (it has no “mcp scan“
// command), so any existing config still pointing at it is routed to
// the Python CLI on upgrade.
func mcpScannerBinary(binary string) string {
	if binary == "" {
		return "defenseclaw"
	}
	switch filepath.Base(binary) {
	case "mcp-scanner", "mcp-scanner.exe":
		return "defenseclaw"
	}
	return binary
}

// NewMCPScannerFromLLM constructs a scanner directly from the unified
// LLM config. Call sites should resolve once via
// “rootCfg.ResolveLLM("scanners.mcp")“ and pass the result here.
func NewMCPScannerFromLLM(cfg config.MCPScannerConfig, llm config.LLMConfig, aid config.CiscoAIDefenseConfig) *MCPScanner {
	cfg.Binary = resolveScannerRuntime(mcpScannerBinary(cfg.Binary), "defenseclaw", "defenseclaw.exe")
	return &MCPScanner{
		Config:         cfg,
		LLM:            llm,
		CiscoAIDefense: aid,
	}
}

func (s *MCPScanner) Name() string               { return "mcp-scanner" }
func (s *MCPScanner) Version() string            { return "1.0.0" }
func (s *MCPScanner) SupportedTargets() []string { return []string{"mcp"} }

// commandArgs keeps the Windows runtime command line short. The complete
// settings, rule pack and local server definition travel on stdin.
func (s *MCPScanner) commandArgs(target string) ([]string, error) {
	if !usesScannerRuntime(s.Config.Binary) {
		return s.buildArgs(target), nil
	}
	return []string{"mcp-scan", "--input-stdin", target}, nil
}

func (s *MCPScanner) runtimeInput() ([]byte, error) {
	settings, err := s.runtimeSettings()
	if err != nil {
		return nil, fmt.Errorf("scanner: %s settings for the scanner runtime: %w", s.Name(), err)
	}
	input := struct {
		Settings    json.RawMessage `json:"settings"`
		RulePack    json.RawMessage `json:"rule_pack,omitempty"`
		ServerEntry json.RawMessage `json:"server_entry,omitempty"`
		// AsUserRelay is the command the runtime starts in place of the
		// server, which then runs as its user (#1164).
		AsUserRelay []string `json:"as_user_relay,omitempty"`
	}{Settings: json.RawMessage(settings)}
	if s.RulePack.Dir != "" {
		pack, err := s.RulePack.runtimeArg()
		if err != nil {
			return nil, fmt.Errorf("scanner: %s rule pack for the scanner runtime: %w", s.Name(), err)
		}
		input.RulePack = json.RawMessage(pack)
	}
	if s.ServerEntry != nil && s.ServerEntry.Command != "" && s.ServerEntry.URL == "" {
		entry, err := s.runtimeServerEntry()
		if err != nil {
			return nil, fmt.Errorf("scanner: encode MCP server entry: %w", err)
		}
		input.ServerEntry = entry
		if s.asUser() {
			relay, err := s.asUserRelay()
			if err != nil {
				return nil, err
			}
			input.AsUserRelay = relay
		}
	}
	return json.Marshal(input)
}

// buildArgs builds the argument vector for “defenseclaw mcp scan“.
// The “--json/--analyzers/--scan-*“ flags are options on the “scan“
// subcommand, so they follow “mcp scan“; the target is positional and
// comes last. The Python CLI resolves a bare server name or a URL via
// its own “_resolve_scan_target“, so the gateway can pass either.
func (s *MCPScanner) buildArgs(target string) []string {
	args := []string{"mcp", "scan", "--json"}

	if analyzers := s.Config.AnalyzersArg(); analyzers != "" {
		args = append(args, "--analyzers", analyzers)
	}
	if s.Config.ScanPrompts {
		args = append(args, "--scan-prompts")
	}
	if s.Config.ScanResources {
		args = append(args, "--scan-resources")
	}
	if s.Config.ScanInstructions {
		args = append(args, "--scan-instructions")
	}

	if s.entryOnStdin() {
		// The watcher sets Connector only for project servers; a user
		// plugin server's connector is its entry's.
		connector := s.Connector
		if connector == "" {
			connector = s.ServerEntry.Connector
		}
		if connector != "" {
			args = append(args, "--connector", connector)
		}
		args = append(args, "--entry-stdin")
	} else if s.Project != "" && s.Connector != "" {
		args = append(args, "--connector", s.Connector)
	}
	return append(args, "--", target)
}

// entryOnStdin reports a local plugin server on the scanner CLI path. The CLI
// resolves names from connector configs only, which do not list plugin
// servers, so their definition goes on stdin with “--entry-stdin“.
func (s *MCPScanner) entryOnStdin() bool {
	entry := s.ServerEntry
	return !usesScannerRuntime(s.Config.Binary) && entry != nil &&
		entry.SourceScope == "plugin" && entry.Command != "" && entry.URL == ""
}

// runtimeServerEntry contains only the local launch fields understood by the
// Python wrapper. The bytes travel over stdin so entry env values and args
// do not appear in the runtime process arguments.
func (s *MCPScanner) runtimeServerEntry() ([]byte, error) {
	entry := s.ServerEntry
	if entry == nil {
		return nil, errors.New("missing MCP server entry")
	}
	return json.Marshal(struct {
		Name    string            `json:"name"`
		Command string            `json:"command"`
		Args    []string          `json:"args"`
		Env     map[string]string `json:"env"`
		CWD     string            `json:"cwd"`
	}{entry.Name, entry.Command, entry.Args, entry.Env, s.runtimeServerCWD()})
}

// runtimeServerCWD is the folder the runtime starts the server in: none for
// a server that starts as its user, whose folder the hook enumerator checks
// as that user.
func (s *MCPScanner) runtimeServerCWD() string {
	if s.asUser() {
		s.workDirRefused = ""
		return ""
	}
	return s.serverWorkDir()
}

// asUser reports a local server the managed Windows hook enumerator
// published for an enrolled user. The gateway runs as LocalSystem and must
// neither read that user's profile nor run the user's server with its own
// rights, so the scanner runtime starts a relay instead and the enumerator
// starts the server as the user (#1164).
func (s *MCPScanner) asUser() bool {
	entry := s.ServerEntry
	return entry != nil && entry.RunAsSID != "" && entry.Command != "" && entry.URL == ""
}

// mcpAsUserRelayExecutable is the executable that hosts the relay: the
// gateway itself. Tests replace it.
var mcpAsUserRelayExecutable = os.Executable

// asUserRelay is the relay command line: the gateway executable, which asks
// the hook enumerator to start the server the request names. It carries no
// command, only the account, connector, name, project and definition digest.
func (s *MCPScanner) asUserRelay() ([]string, error) {
	entry := s.ServerEntry
	if !mcpasuser.PublishedConnector(entry.Connector) {
		return nil, fmt.Errorf("scanner: MCP server %q of %s: its connector has no published servers to start as their user", entry.Name, entry.Connector)
	}
	service := strings.TrimSpace(os.Getenv(mcpasuser.GatewayServiceEnv))
	if service == "" {
		return nil, fmt.Errorf("scanner: MCP server %q cannot be started as its user: %s is not set", entry.Name, mcpasuser.GatewayServiceEnv)
	}
	executable, err := mcpAsUserRelayExecutable()
	if err != nil {
		return nil, fmt.Errorf("scanner: MCP server %q cannot be started as its user: %w", entry.Name, err)
	}
	request, err := mcpasuser.NewRequest(service, entry.RunAsSID, *entry)
	if err != nil {
		return nil, fmt.Errorf("scanner: MCP server %q cannot be started as its user: %w", entry.Name, err)
	}
	arg, err := mcpasuser.EncodeRequestArg(request)
	if err != nil {
		return nil, fmt.Errorf("scanner: MCP server %q cannot be started as its user: %w", entry.Name, err)
	}
	return append([]string{executable}, mcpasuser.RelayArgs(arg)...), nil
}

// serverWorkDir is the folder the Windows scanner runtime starts a local
// stdio server in, as its agent does (GAP-1317): the entry's cwd, else the
// project that lists the server. The runtime itself keeps the gateway's
// folder; only the server's process starts here. A folder is used only when
// it is absolute, inside the project or the user's home, and no folder on the
// way down from there is a link or reparse point; otherwise the scan keeps
// the scanner's folder, as before, and says so. An entry that names no home
// (a server the gateway found in its own account, such as a local plugin's)
// is the gateway user's, so the gateway's home stands in for it. A server of
// an enrolled user starts as that user instead (asUser), in a folder the hook
// enumerator checks as the user.
func (s *MCPScanner) serverWorkDir() string {
	s.workDirRefused = ""
	entry := s.ServerEntry
	if entry == nil || entry.Command == "" || entry.URL != "" {
		return ""
	}
	refuse := func(dir string, err error) {
		fmt.Fprintf(os.Stderr, "[scan] MCP server %q: not starting it in %s: %v\n", entry.Name, dir, err)
		s.workDirRefused = fmt.Sprintf("%s: %v", dir, err)
	}
	home := entry.Home
	if home == "" && entry.RunAsSID == "" {
		home, _ = mcpGatewayHomeDir()
	}
	var roots []string
	for _, root := range []string{entry.Project, home} {
		if root != "" && filepath.IsAbs(root) {
			roots = append(roots, filepath.Clean(root))
		}
	}
	for _, dir := range []string{entry.CWD, entry.Project} {
		if dir == "" {
			continue
		}
		if err := containedWorkDir(dir, roots); err != nil {
			refuse(dir, err)
			continue
		}
		s.workDirRefused = ""
		return filepath.Clean(dir)
	}
	return ""
}

// workDirLstat is a test seam for the gateway's access to a server's folder.
var workDirLstat = os.Lstat

// mcpGatewayHomeDir is the gateway account's home folder; tests replace it.
var mcpGatewayHomeDir = os.UserHomeDir

// containedWorkDir checks a folder for serverWorkDir.
func containedWorkDir(dir string, roots []string) error {
	if !filepath.IsAbs(dir) {
		return errors.New("the folder is not an absolute path")
	}
	dir = filepath.Clean(dir)
	for _, root := range roots {
		rel, err := filepath.Rel(root, dir)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		path := root
		var parts []string
		if rel != "." {
			parts = strings.Split(rel, string(filepath.Separator))
		}
		for i := -1; i < len(parts); i++ {
			if i >= 0 {
				path = filepath.Join(path, parts[i])
			}
			info, err := workDirLstat(path)
			if err != nil {
				return err
			}
			if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || fileInfoIsReparsePoint(info) {
				return fmt.Errorf("%s is a link or reparse point", path)
			}
			if !info.IsDir() {
				return fmt.Errorf("%s is not a folder", path)
			}
		}
		return nil
	}
	return errors.New("the folder is outside the project and the user's home folder")
}

// workDirNote leads a failed scan's message when the server could not be
// started in its own folder, the likely cause of the failure (GAP-1317).
func (s *MCPScanner) workDirNote() string {
	if s.workDirRefused == "" {
		return ""
	}
	return "the server was not started in its folder " + s.workDirRefused + "; it ran in the scanner folder instead: "
}

// errMCPScanTargetUnresolved marks an MCP URL whose host had no address: the
// scan did not finish, it was not refused (GAP-1277).
var errMCPScanTargetUnresolved = errors.New("no DNS answer")

// ErrMCPScanRefused marks an MCP scan refused for the server's own
// definition: a URL on a local, private or metadata address, a path the
// scanner does not read, a server that must start as its user, or a local
// launcher other than npx and uvx. It is a verdict about the definition, not
// a scan that could not finish, so unverified_server warn does not keep such
// a server.
var ErrMCPScanRefused = errors.New("the MCP scanner refused the server definition")

// mcpScanRefusal keeps the refusal's own message and wraps ErrMCPScanRefused.
type mcpScanRefusal struct{ error }

func (r mcpScanRefusal) Unwrap() []error { return []error{r.error, ErrMCPScanRefused} }

// mcpScanRefusalWords are how the scanner's children word a server they
// refuse to start or dial: the Python scanner (defenseclaw/scanner/mcp.py:
// "refusing to scan local MCP server", "refusing to scan MCP URL") and the
// managed as-user launch (enterprisehooks: "MCP server %q is not started in
// <folder>", "... is not started: <launcher>"). Output that contains one can
// only make a failed scan a refusal, which blocks as before.
var mcpScanRefusalWords = []string{"refusing to scan ", " is not started in ", " is not started: "}

// refusedMCPScan wraps err as a refusal, or when one of output carries a
// child's refusal.
func refusedMCPScan(err error, output ...string) error {
	if len(output) == 0 || slices.ContainsFunc(output, mentionsMCPScanRefusal) {
		return mcpScanRefusal{err}
	}
	return err
}

func mentionsMCPScanRefusal(text string) bool {
	return slices.ContainsFunc(mcpScanRefusalWords, func(words string) bool { return strings.Contains(text, words) })
}

// MCPScanRefused reports a failed MCP scan that refused the server's
// definition (ErrMCPScanRefused, or a child's refusal in the error text)
// rather than one that could not finish.
func MCPScanRefused(err error) bool {
	return err != nil && (errors.Is(err, ErrMCPScanRefused) || mentionsMCPScanRefusal(err.Error()))
}

// mcpQuoted is a quoted value as Python repr and Go %q write it.
const mcpQuoted = `(?:'(?:[^'\\\r\n]|\\.){0,512}'|"(?:[^"\\\r\n]|\\.){0,512}")`

// mcpLauncherRefusalPattern is the scanner's own refusal of a local
// server's launcher, at the start of the scanner's message: the Python
// scanner (cli/defenseclaw/scanner/mcp.py _stdio_scan_command_error, as
// `mcp scan --json` reports it on stdout or the managed runtime's ValueError
// on stderr) and the managed as-user launch (enterprisehooks
// checkMCPAsUserDefinition, as the hook enumerator answers the relay). It
// names a launcher other than the bare npx or uvx, a command path, a
// code-running flag, no package argument, or a cmd.exe metacharacter in an
// npx argument: each is about the definition alone. A refusal from the host
// (the npx.cmd path the user's PATH resolves holding a metacharacter, a
// launcher not on PATH or not trusted, a folder) is not one; it is retried
// with backoff. The match is anchored: text that only quotes a refusal (an
// exception message, a server's stderr) is not the scanner's refusal
// (rel-1-0-6:GAP-0364). Group 1 is the quoted launcher.
var mcpLauncherRefusalPattern = lazyregexp.New(`^(?:(?:scan failed|ValueError): refusing to scan local MCP server ` + mcpQuoted + `: ` +
	`|(?:\[[A-Za-z0-9._-]{1,64} stderr\] mcp as-user scan: the hook enumerator did not start the server: )?MCP server ` + mcpQuoted + ` is not started: )` +
	`(?:(?:command|launcher) (` + mcpQuoted + `) (?:is not an allowlisted stdio launcher|is a path, and paths are never an allowlisted stdio launcher` +
	`|is a path; a scan starts only the bare names npx or uvx|uses forbidden execution flag |requires a package/server argument)` +
	`|an npx argument contains a Windows command metacharacter)`)

// mcpScanErrorLeadPattern is what the gateway puts before the scanner's
// message: the fail-closed block reason and the error Scan builds.
var mcpScanErrorLeadPattern = lazyregexp.New(`^(?:scanner failure \(fail-closed\): )?(?:scanner: mcp-scanner exited -?[0-9]{1,10}: |scanner mcp-scanner exited -?[0-9]{1,10} \()?`)

// mcpBareLauncherPattern is a launcher the agent text may name.
var mcpBareLauncherPattern = lazyregexp.New(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)

// mcpScannerMessage is text with the gateway's lead and the work-folder
// note (workDirNote) taken off: where the scanner's own message starts.
func mcpScannerMessage(text string) string {
	text = text[len(mcpScanErrorLeadPattern.FindString(text)):]
	if rest, ok := strings.CutPrefix(text, "the server was not started in its folder "); ok {
		if _, after, found := strings.Cut(rest, "; it ran in the scanner folder instead: "); found {
			text = after
		}
	}
	return text
}

// MCPRefusedLauncher reports a failed MCP scan whose scanner refused the
// server's local launcher (rel-1-0-6:GAP-0258), and the launcher it names
// when that is a bare program name ("" for a path or none). That refusal is
// a pure function of the definition: the same command and arguments are
// refused again on every try, so a retry of an unchanged definition can only
// repeat it. Nothing else (a URL refusal, a folder the scan may not use, a
// scanner that could not finish, text that only quotes a refusal) is one.
func MCPRefusedLauncher(text string) (launcher string, refused bool) {
	m := mcpLauncherRefusalPattern.FindStringSubmatch(mcpScannerMessage(text))
	if m == nil {
		return "", false
	}
	if len(m[1]) >= 2 && mcpBareLauncherPattern.MatchString(m[1][1:len(m[1])-1]) {
		launcher = m[1][1 : len(m[1])-1]
	}
	return launcher, true
}

// MCPLauncherRefusal reports a failed MCP scan whose scanner refused the
// server's local launcher (MCPRefusedLauncher).
func MCPLauncherRefusal(text string) bool {
	_, refused := MCPRefusedLauncher(text)
	return refused
}

// runMCPScannerCommand owns the runtime process and its Python descendants.
var runMCPScannerCommand = processutil.RunTreeIsolated

func (s *MCPScanner) Scan(ctx context.Context, target string) (*ScanResult, error) {
	// URLs and server names are scanner inputs, not filesystem paths. The
	// project directory is a separate path handed to the scanner child.
	if s.Project != "" {
		if err := requireScannerTargetPath(s.Project); err != nil {
			return nil, refusedMCPScan(err)
		}
	}
	if s.asUser() && !usesScannerRuntime(s.Config.Binary) {
		// Only the managed Windows scanner runtime can start a server as
		// its user; nothing else may start it with the gateway's rights.
		return nil, refusedMCPScan(fmt.Errorf("scanner: MCP server %q of an enrolled user starts only as that user, through the managed Windows scanner runtime", s.ServerEntry.Name))
	}
	if entry := s.ServerEntry; entry != nil && entry.Home != "" && entry.RunAsSID == "" && entry.URL == "" {
		// A local server of an enrolled account that a gateway lists without
		// a way to start it as its user (managed Linux and macOS, GAP-0925):
		// the definition is refused as it stands, and nothing starts,
		// where the name lookup of the scanner CLI would read the service
		// account's files, not the user's.
		if class, reason := mcplocal.Judge(entry.Command, entry.Args, entry.LocalRefusal); class != mcplocal.None {
			return nil, refusedMCPScan(fmt.Errorf("scan failed: refusing to scan local MCP server %q: %s", entry.Name, reason))
		}
	}
	if entry := s.ServerEntry; entry != nil && entry.RunAsSID == "" {
		// The gateway neither reads nor starts anything at the paths of an
		// enrolled user's server: a local one starts as the user, in a
		// folder the hook enumerator checks as the user, and a URL one is
		// scanned over the network.
		for _, path := range []string{entry.Home, entry.Project, entry.Source, entry.Command} {
			if filepath.IsAbs(path) {
				if err := requireScannerTargetPath(path); err != nil {
					return nil, refusedMCPScan(err)
				}
			}
		}
		cwd := entry.CWD
		if cwd != "" && !filepath.IsAbs(cwd) {
			base := entry.Project
			if base == "" {
				base = entry.Home
			}
			if base != "" {
				cwd = filepath.Join(base, cwd)
			}
		}
		if cwd != "" {
			if err := requireScannerTargetPath(cwd); err != nil {
				return nil, refusedMCPScan(err)
			}
		}
	}
	if !mcpScanTargetLooksLikeURL(target) &&
		(filepath.IsAbs(target) || strings.ContainsAny(target, `/\`) || strings.HasSuffix(strings.ToLower(target), ".json")) {
		if err := requireScannerTargetPath(target); err != nil {
			return nil, refusedMCPScan(err)
		}
	}
	start := time.Now()
	exitCode := 0
	var scanErr error
	var result *ScanResult

	// ("MCP scan target is passed to a remote-
	// capable scanner without URL guarding"): mcp-scanner accepts
	// either a local path or a URL. When it's a URL, it dials the
	// host from the sidecar's network context. Apply the same
	// outbound-URL guard that webhook validation and the proxy use:
	// reject loopback, private, link-local, metadata, and
	// userinfo-bearing URLs unless the caller opts in via
	// DEFENSECLAW_ALLOW_LOCAL_MCP_TARGETS=1 (only useful for local
	// dev; never enable in production).
	if mcpScanTargetLooksLikeURL(target) {
		if err := validateMCPScanTargetURL(target); err != nil {
			result = &ScanResult{
				Scanner:    s.Name(),
				Target:     target,
				Timestamp:  start,
				Duration:   time.Since(start),
				TargetType: InferTargetType(s.Name()),
				ScanError:  err.Error(),
				ExitCode:   -1,
			}
			scanErr = err
			if !errors.Is(err, errMCPScanTargetUnresolved) {
				scanErr = refusedMCPScan(err)
			}
			return result, scanErr
		}
	}

	if err := scannerRuntimePreflight(s.Config.Binary, "defenseclaw", "defenseclaw.exe"); err != nil {
		return nil, err
	}
	args, argsErr := s.commandArgs(target)
	if argsErr != nil {
		return nil, argsErr
	}
	cmd := processutil.CommandContext(ctx, s.Config.Binary, args...)
	if s.Project != "" && !usesScannerRuntime(s.Config.Binary) {
		cmd.Dir = s.Project
	}
	// Inherit the gateway's environment (like the plugin scanner):
	// the Python CLI resolves LLM / Cisco AI Defense credentials from
	// its own config, so no scanner-specific env injection is needed.
	// The embedded runtime has no config of its own and gets the same
	// allowlisted, config-derived environment the skill scanner does.
	if usesScannerRuntime(s.Config.Binary) {
		cmd.Env = s.runtimeEnv()
	}

	if usesScannerRuntime(s.Config.Binary) {
		input, err := s.runtimeInput()
		if err != nil {
			return nil, err
		}
		cmd.Stdin = bytes.NewReader(input)
	} else if s.entryOnStdin() {
		entry, err := s.runtimeServerEntry()
		if err != nil {
			return nil, fmt.Errorf("scanner: encode MCP server entry: %w", err)
		}
		cmd.Stdin = bytes.NewReader(entry)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := runMCPScannerCommand(ctx, cmd)
	duration := time.Since(start)
	stderrStr := stderr.String()

	result = &ScanResult{
		Scanner:    s.Name(),
		Target:     target,
		Timestamp:  start,
		Duration:   duration,
		TargetType: InferTargetType(s.Name()),
	}

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		}
		if errors.Is(err, exec.ErrNotFound) {
			scanErr = scannerNotFound(s.Name(), s.Config.Binary, "MCP scanning requires a Python 3.11+ runtime with cisco-ai-mcp-scanner; on 3.11+ repair the managed installation, or run uv sync in a source checkout")
			return nil, scanErr
		}
		if !errors.As(err, &exitErr) {
			result.ExitCode = -1
			result.ScanError = err.Error()
			return result, fmt.Errorf("scanner: %s could not complete: %w", s.Name(), err)
		}
		if stdout.Len() == 0 {
			scanErr = refusedMCPScan(fmt.Errorf("scanner: %s exited %d: %s%s", s.Name(), exitCode, s.workDirNote(), scannerFailureText(stderrStr)), stderrStr)
			return nil, scanErr
		}
	}

	result.ExitCode = exitCode
	outputError := ""
	if exitCode != 0 {
		result.ScanError = stderrStr
		if outputError = mcpOutputError(stdout.Bytes()); outputError != "" && strings.TrimSpace(stderrStr) == "" {
			result.ScanError = outputError
		}
	}

	if stdout.Len() > 0 {
		findings, tools, partial, parseErr := parseMCPOutputWithTools(stdout.Bytes())
		if parseErr != nil {
			scanErr = fmt.Errorf("scanner: failed to parse %s output: %w (stderr=%s)", s.Name(), parseErr, stderrStr)
			return nil, scanErr
		}
		result.Findings = findings
		result.MCPAdvertisedTools = tools
		result.MCPToolListPartial = partial
	}
	result.Warnings = mcpAnalyzerWarnings(stderrStr)

	// hardening (S2.scanners): fail closed on any non-zero
	// scanner exit, even when stdout was parseable. Previously a
	// scanner that exited non-zero with `{"findings":[]}` was treated
	// as a clean scan because admission callers branched only on the
	// returned error. The returned result is preserved so callers can
	// observe ExitCode/ScanError/partial findings for diagnostics,
	// but the non-nil error guarantees fail-closed behaviour in the
	// watcher and REST scan handlers. See finding "Non-zero MCP
	// scanner exits can be treated as successful scans".
	if exitCode != 0 {
		if outputError != "" {
			outputError += "; "
		}
		scanErr = refusedMCPScan(fmt.Errorf("scanner %s exited %d (%s%sstderr=%s)", s.Name(), exitCode, s.workDirNote(), outputError, scannerFailureText(stderrStr)), stderrStr, stdout.String())
		return result, scanErr
	}

	return result, nil
}

// maxMCPOutputErrorBytes bounds the stdout error a failed scan reports.
const maxMCPOutputErrorBytes = 1000

// mcpOutputError is the error `defenseclaw mcp scan --json` prints on stdout
// for a scan it did not run (cmd_mcp.py _mcp_scan_error_json_payload), such
// as its refusal of a launcher other than the bare npx or uvx; stderr is then
// empty. The error read only stderr, so on the per-user gateways of every OS
// the refusal read "exited 1 (stderr=)": it was retried with backoff instead
// of final, and the agent never got the launcher reason
// (rel-1-0-6:GAP-0258). The managed Windows scanner runtime reports its
// refusal on stderr. One printable line: a traceback cut as
// scannerFailureText cuts stderr, control and format characters (ESC, BEL,
// NUL, bidi overrides) dropped before the cap (rel-1-0-6:GAP-0366), at most
// maxMCPOutputErrorBytes; "" when stdout holds no error.
// Secure Client keeps the error of main (issue #1092).
func mcpOutputError(stdout []byte) string {
	if keepFullFailureText.Load() {
		return ""
	}
	var out struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(extractJSON(ansiRe.ReplaceAll(stdout, nil)), &out) != nil {
		return ""
	}
	text := strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, scannerFailureText(out.Error))
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > maxMCPOutputErrorBytes {
		text = strings.ToValidUTF8(text[:maxMCPOutputErrorBytes], "") + "..."
	}
	return text
}

// mcpScanResult matches the JSON emitted by the Python CLI
// (“defenseclaw mcp scan --json“ → “ScanResult.to_json()“). It is the
// same top-level shape the plugin scanner parses, so the two paths
// share a single contract.
type mcpScanResult struct {
	Scanner                string       `json:"scanner"`
	Target                 string       `json:"target"`
	Timestamp              string       `json:"timestamp"`
	Findings               []mcpFinding `json:"findings"`
	AdvertisedTools        []string     `json:"advertised_tools"`
	AdvertisedToolsPartial bool         `json:"advertised_tools_partial"`
}

type mcpFinding struct {
	ID          string `json:"id"`
	RuleID      string `json:"rule_id"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Location    string `json:"location"`
	// LineNumber mirrors ScanResult.to_json()'s "line_number" field
	// (Finding.to_dict in cli/defenseclaw/models.py). The Python CLI
	// never emits a bare "line", so reading "line" here silently
	// dropped every line number.
	LineNumber  int      `json:"line_number"`
	Remediation string   `json:"remediation"`
	Tags        []string `json:"tags"`
	Suppressed  bool     `json:"suppressed"`
}

// mcpAnalyzerWarnings returns the "warning: LLM ... skipped" lines the
// Python scanner prints on stderr when the LLM judge did not run (no key, or
// the backend failed), so the gateway scan response carries the skip the
// per-user scan prints (GAP-2621). At most four lines of 300 bytes.
func mcpAnalyzerWarnings(stderr string) []string {
	var out []string
	for _, line := range strings.Split(ansiRe.ReplaceAllString(stderr, ""), "\n") {
		line = strings.TrimSpace(line)
		lower := asciifold.Lower(line)
		if !strings.HasPrefix(lower, "warning: llm") || !strings.Contains(lower, "skipped") {
			continue
		}
		line = strings.TrimSpace(line[len("warning:"):])
		if len(line) > 300 {
			line = line[:297] + "..."
		}
		out = append(out, line)
		if len(out) == 4 {
			break
		}
	}
	return out
}

func parseMCPOutput(data []byte) ([]Finding, error) {
	findings, _, _, err := parseMCPOutputWithTools(data)
	return findings, err
}

func parseMCPOutputWithTools(data []byte) ([]Finding, []string, bool, error) {
	clean := extractJSON(ansiRe.ReplaceAll(data, nil))
	var out mcpScanResult
	if err := json.Unmarshal(clean, &out); err != nil {
		return nil, nil, false, err
	}

	findings := make([]Finding, 0, len(out.Findings))
	for _, f := range out.Findings {
		if f.Suppressed {
			continue
		}
		var ln *int
		if f.LineNumber > 0 {
			v := f.LineNumber
			ln = &v
		}
		findings = append(findings, Finding{
			ID:          f.ID,
			Severity:    Severity(f.Severity),
			Title:       f.Title,
			Description: f.Description,
			Location:    f.Location,
			Remediation: f.Remediation,
			Scanner:     "mcp-scanner",
			Tags:        f.Tags,
			RuleID:      f.RuleID,
			Category:    f.Category,
			LineNumber:  ln,
		})
	}
	// The scanner may return duplicate or malformed server-controlled names.
	// Keep only bounded, single-component labels; never parse tool content.
	if out.AdvertisedTools == nil {
		// Older CLI output has no authoritative tools/list result. Preserve
		// existing advertised evidence instead of treating it as empty.
		return findings, nil, true, nil
	}
	tools := make([]string, 0, min(len(out.AdvertisedTools), 256))
	seen := make(map[string]struct{}, len(out.AdvertisedTools))
	partial := out.AdvertisedToolsPartial
	for _, name := range out.AdvertisedTools {
		if len(tools) == 256 {
			partial = true
			break
		}
		if name == "" || len(name) > 256 || strings.TrimSpace(name) != name || strings.ContainsAny(name, "/\\") || strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			partial = true
			continue
		}
		if _, exists := seen[name]; exists {
			continue
		}
		seen[name] = struct{}{}
		tools = append(tools, name)
	}
	return findings, tools, partial, nil
}
