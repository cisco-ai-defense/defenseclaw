// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Package templatecli is the logic of "defenseclaw substrate template
// build|verify|scan|publish|keygen". The launcher's command tree (A6) calls
// Run with the arguments after "template"; test/substrate/a9tool wraps it
// for the live cells. Every read command takes --json.
package templatecli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/policy"
	"github.com/defenseclaw/defenseclaw/internal/scanner"
	"github.com/defenseclaw/defenseclaw/internal/substrate/ateapi"
	"github.com/defenseclaw/defenseclaw/internal/substrate/attest"
	"github.com/defenseclaw/defenseclaw/internal/substrate/attest/kitspec"
	"github.com/defenseclaw/defenseclaw/internal/substrate/kit"
	"github.com/defenseclaw/defenseclaw/internal/version"
)

// Exit codes.
const (
	ExitOK         = 0
	ExitNotAdmit   = 1 // verify: not admitted; build and scan: blocked
	ExitUsageError = 2
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// common holds the flags every subcommand shares.
type common struct {
	json       bool
	plain      multi
	user       string
	authHosts  multi
	passFile   string
	configPath string
	platform   string
}

func (c *common) bind(fs *flag.FlagSet) {
	fs.BoolVar(&c.json, "json", false, "print JSON")
	fs.Var(&c.plain, "insecure-registry", "registry host:port reached over plain HTTP (repeatable)")
	fs.StringVar(&c.user, "registry-user", "", "registry user")
	fs.Var(&c.authHosts, "registry-auth-host", "registry or token-service host that gets the credentials (repeatable; build adds the --to host, never the --from host)")
	fs.StringVar(&c.passFile, "registry-password-file", "", "file with the registry password")
	fs.StringVar(&c.configPath, "config", "", "DefenseClaw config.yaml (scanner and admission settings)")
	fs.StringVar(&c.platform, "platform", "linux/amd64", "image platform")
}

func (c *common) registry() (*attest.Registry, error) {
	o := attest.RegistryOptions{PlainHTTP: c.plain}
	if c.user == "" {
		return attest.NewRegistry(o), nil
	}
	cred := attest.Credential{Username: c.user, TokenHosts: c.authHosts}
	if c.passFile != "" {
		b, err := os.ReadFile(c.passFile)
		if err != nil {
			return nil, err
		}
		cred.Password = strings.TrimSpace(string(b))
	}
	// The one login belongs to the listed hosts only (GAP-0052).
	o.Credentials = map[string]attest.Credential{}
	for _, h := range c.authHosts {
		o.Credentials[h] = cred
	}
	return attest.NewRegistry(o), nil
}

func (c *common) platformValue() (attest.Platform, error) {
	os_, arch, ok := strings.Cut(c.platform, "/")
	if !ok || os_ == "" || arch == "" {
		return attest.Platform{}, fmt.Errorf("--platform wants os/arch, got %q", c.platform)
	}
	return attest.Platform{OS: os_, Architecture: arch}, nil
}

func (c *common) config() (*config.Config, error) {
	if c.configPath == "" {
		return &config.Config{}, nil
	}
	return config.LoadFromFile(c.configPath)
}

// Run executes one template subcommand and returns the exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return ExitUsageError
	}
	var err error
	var code int
	switch args[0] {
	case "build":
		code, err = runBuild(ctx, args[1:], stdout)
	case "verify":
		code, err = runVerify(ctx, args[1:], stdout)
	case "scan":
		code, err = runScan(ctx, args[1:], stdout)
	case "publish":
		code, err = runPublish(ctx, args[1:], stdout)
	case "keygen":
		code, err = runKeygen(args[1:], stdout)
	case "help", "-h", "--help":
		usage(stdout)
		return ExitOK
	default:
		fmt.Fprintf(stderr, "unknown template command %q\n", args[0])
		usage(stderr)
		return ExitUsageError
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		if code == ExitOK {
			code = ExitUsageError
		}
	}
	return code
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage: template <command> [flags]

  build    --connector C --from IMAGE --to REPO:TAG --hook-binary F --relay-binary F --key F [--trusted-base sha256:...]
  verify   IMAGE --anchors F [--min-policy-generation N] [--max-age 720h]
  scan     IMAGE
  publish  SOURCE@DIGEST TARGET:TAG --anchors F [--template ATESPACE/NAME [--class C] [--cpu N] [--memory N] [--env K=V] ...] [--dry-run]
  keygen   --out DIR

Every command takes --json.
`)
}

// scanners builds the scanners from the config.
func scanners(cfg *config.Config, noMCP bool, analyzers string) (scanner.Scanner, scanner.Scanner) {
	skill := scanner.NewSkillScannerFromLLM(cfg.Scanners.SkillScanner, cfg.ResolveLLM("scanners.skill"), cfg.CiscoAIDefense)
	if noMCP {
		return skill, nil
	}
	return skill, &attest.MCPStaticScanner{Analyzers: analyzers}
}

func parseFloor(s string) (scanner.Severity, error) {
	switch strings.ToLower(s) {
	case "", "high":
		return scanner.SeverityHigh, nil
	case "critical":
		return scanner.SeverityCritical, nil
	case "medium":
		return scanner.SeverityMedium, nil
	case "low":
		return scanner.SeverityLow, nil
	case "none":
		return attest.FloorNone, nil
	}
	return "", fmt.Errorf("--block-at wants critical, high, medium, low or none, got %q", s)
}

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// ---------------------------------------------------------------- build

// BuildOutput is `template build --json`.
type BuildOutput struct {
	Pushed  bool               `json:"pushed"`
	Blocked bool               `json:"blocked"`
	Error   string             `json:"error,omitempty"`
	Image   string             `json:"image,omitempty"`
	Digest  string             `json:"digest,omitempty"`
	Base    attest.BaseInfo    `json:"base"`
	Kit     attest.KitInfo     `json:"kit"`
	Hooks   attest.HookChecks  `json:"hooks"`
	Scan    attest.ScanSummary `json:"scan"`
	KeyID   string             `json:"key_id,omitempty"`
	AttTag  string             `json:"attestation_tag,omitempty"`
	Relay   RelaySessions      `json:"relay"`
}

// RelaySessions is how the image's relay checks a launcher's session token:
// against the gateway (verify_url, always), after the gateway's public keys
// for tokens of one issuer and audience when the build was given them.
type RelaySessions struct {
	VerifyURL string   `json:"verify_url,omitempty"`
	Issuer    string   `json:"issuer,omitempty"`
	Audience  string   `json:"audience,omitempty"`
	KeyIDs    []string `json:"key_ids,omitempty"`
}

// relaySessions works out the relay's session verification for a build
// (substrate-1 GAP-0147). Keys are given as FILE (the kid is the key's own
// id, the one the gateway writes in every token) or KID=FILE (checked
// against it). Their issuer is --session-issuer, else the install's: the
// gateway signs with https://<substrate.services.admin> of --config (or of
// the defaults), so an image built for an install verifies that install's
// tokens. The verify URL is --verify-url, else the actor listener's check
// (kit.RelayVerifyURL of gatewayURL): every relay asks the gateway, which
// alone can check that a token's person owns the agent (GAP-0435).
func relaySessions(cfg *config.Config, keyArgs []string, issuer, audience, verifyURL, gatewayURL string) (map[string][]byte, RelaySessions, error) {
	rs := RelaySessions{VerifyURL: strings.TrimSpace(verifyURL)}
	if rs.VerifyURL == "" {
		rs.VerifyURL = kit.RelayVerifyURL(gatewayURL)
	}
	keys := map[string][]byte{}
	for _, kv := range keyArgs {
		kid, file, ok := strings.Cut(kv, "=")
		if !ok {
			kid, file = "", kv
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, rs, err
		}
		id, err := kit.SessionKeyID(b)
		if err != nil {
			return nil, rs, fmt.Errorf("--session-key %s: %w", file, err)
		}
		if kid != "" && kid != id {
			return nil, rs, fmt.Errorf("--session-key %s: kid %q is not the key's id %q; give the file alone and the build uses its id", file, kid, id)
		}
		keys[id] = b
		rs.KeyIDs = append(rs.KeyIDs, id)
	}
	sort.Strings(rs.KeyIDs)
	switch {
	case len(keys) > 0:
		rs.Issuer = strings.TrimSpace(issuer)
		if rs.Issuer == "" {
			rs.Issuer = cfg.Substrate.RelaySessionIssuer()
		}
		rs.Audience = strings.TrimSpace(audience)
		if rs.Audience == "" {
			rs.Audience = kit.DefaultConfig().Relay.SessionAudience
		}
	case issuer != "":
		return nil, rs, errors.New("--session-issuer goes with --session-key")
	}
	return keys, rs, nil
}

// buildKitVersionDefault is the kit version a template gets when
// --kit-version is not given: the version of the DefenseClaw that builds
// it, the same version a controller of this release judges kits by. A
// fixed "dev" was refused by every released controller (no major.minor),
// so its agents got no network.
func buildKitVersionDefault() string {
	return version.Current().BinaryVersion
}

func runBuild(ctx context.Context, args []string, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	var c common
	c.bind(fs)
	var (
		connectorName = fs.String("connector", "claudecode", kit.ConnectorList())
		from          = fs.String("from", "", "base image (the OpenShell harness image for the connector)")
		to            = fs.String("to", "", "target repository and tag")
		kitVersion    = fs.String("kit-version", buildKitVersionDefault(), "kit version (default: this DefenseClaw's version)")
		hookBin       = fs.String("hook-binary", "", "defenseclaw-actor-hook (linux static)")
		relayBin      = fs.String("relay-binary", "", "defenseclaw-actor-relay (linux static)")
		keyFile       = fs.String("key", "", "attestation private key (PEM, mode 0600)")
		anchors       = fs.String("anchors", "", "trust anchors, to let an attested base count as trusted")
		allowUnv      = fs.Bool("allow-unverified-base", false, "build on a base that is not trusted (the cluster will refuse it by default)")
		blockAt       = fs.String("block-at", "high", "lowest finding severity that blocks the build (critical, high, medium, low, none)")
		gen           = fs.Int64("policy-generation", 1, "policy generation recorded in the attestation")
		builder       = fs.String("builder-id", "", "builder id recorded in the attestation")
		provider      = fs.String("provider", "", "model route (claudecode: bedrock|anthropic; codex: bedrock|openai; default from substrate.llm.providers)")
		model         = fs.String("model", "", "default model id")
		gateway       = fs.String("gateway-url", "", "actor listener URL (default http://<substrate.services.actor> of --config, the in-cluster Service)")
		failMode      = fs.String("fail-mode", "", "interactive outage mode: open or closed")
		taskStall     = fs.Duration("task-stall", 0, "end a --task run that makes no progress for this long (1m to 24h; default 10m)")
		noMCP         = fs.Bool("no-mcp-static", false, "do not run mcp-scanner over tool descriptions")
		analyzers     = fs.String("mcp-analyzers", "yara", "mcp-scanner analyzers")
		keepEP        = fs.Bool("keep-entrypoint", false, "keep the base image ENTRYPOINT and CMD (tests; a real actor image starts the relay)")
		agentFile     = fs.String("agent-binary", "", "the connector's pinned agent build (default: download it); checked against the kit's pinned checksum")
		dry           = fs.Bool("dry-run", false, "scan the composed image and stop before pushing")
		issuer        = fs.String("session-issuer", "", "iss of the relay session tokens the keys verify (default https://<substrate.services.admin> of --config, the gateway's)")
		audience      = fs.String("session-audience", "dcrelay", "aud of the relay session tokens")
		verifyURL     = fs.String("verify-url", "", "gateway session-token check URL (default <gateway-url>"+kit.RelayVerifyPath+")")
		trusted       multi
		mcpHosts      multi
		sessionKeys   multi
	)
	fs.Var(&trusted, "trusted-base", "base image digest the admin trusts (repeatable)")
	var acceptIDs multi
	fs.Var(&acceptIDs, "accept-finding", "finding rule id the build floor accepts (a known false positive; repeatable; needs --reason; recorded in the attestation)")
	acceptReason := fs.String("reason", "", "why the --accept-finding rules are accepted (recorded in the attestation)")
	fs.Var(&mcpHosts, "mcp-host", "remote MCP host that is allowed (repeatable)")
	fs.Var(&sessionKeys, "session-key", "the gateway's relay session public key, PEM FILE or KID=FILE (repeatable)")
	if err := fs.Parse(args); err != nil {
		return ExitUsageError, nil
	}
	if err := kit.CheckConnector(*connectorName); err != nil {
		return ExitUsageError, err
	}
	if *from == "" || *to == "" || *hookBin == "" || *relayBin == "" || (*keyFile == "" && !*dry) {
		return ExitUsageError, errors.New("build needs --from, --to, --hook-binary, --relay-binary and --key")
	}
	// The login is for the registry the template goes to. The base image
	// names its own registry, so it gets the login only when the admin lists
	// its host with --registry-auth-host (GAP-0052).
	if r, perr := attest.ParseRef(*to); perr == nil {
		c.authHosts = append(c.authHosts, r.Registry)
	}
	reg, err := c.registry()
	if err != nil {
		return ExitUsageError, err
	}
	plat, err := c.platformValue()
	if err != nil {
		return ExitUsageError, err
	}
	cfg, err := c.config()
	if err != nil {
		return ExitUsageError, err
	}
	floor, err := parseFloor(*blockAt)
	if err != nil {
		return ExitUsageError, err
	}
	hook, err := os.ReadFile(*hookBin)
	if err != nil {
		return ExitUsageError, err
	}
	relay, err := os.ReadFile(*relayBin)
	if err != nil {
		return ExitUsageError, err
	}
	// The hook posts to the install's actor Service by its FQDN (GAP-0023):
	// the same name the controller renders the egress rule for. The relay
	// checks session tokens there too (GAP-0435).
	if strings.TrimSpace(*gateway) == "" {
		*gateway = cfg.Substrate.ActorGatewayURL()
	}
	keys, sessions, err := relaySessions(cfg, sessionKeys, *issuer, *audience, *verifyURL, *gateway)
	if err != nil {
		return ExitUsageError, err
	}
	// The kit's pinned agent build, when the connector has one (GAP-0114):
	// from --agent-binary, or downloaded, and checked against the pin.
	var agent []byte
	if _, pinned := kit.AgentReleases[*connectorName]; pinned {
		if *agentFile != "" {
			if agent, err = os.ReadFile(*agentFile); err != nil {
				return ExitUsageError, err
			}
			if err := kit.CheckAgent(*connectorName, "amd64", agent); err != nil {
				return ExitUsageError, err
			}
		} else if agent, err = kit.FetchAgent(context.Background(), nil, *connectorName, "amd64"); err != nil {
			return ExitUsageError, err
		}
	}
	// The model route (GAP-0187): --provider, else the route of the
	// providers the install serves (substrate.llm.providers).
	route, err := kit.ModelProvider(*connectorName, *provider, cfg.Substrate.LLM.Providers)
	if err != nil {
		return ExitUsageError, err
	}
	*provider = route
	spec, tpl, err := kitspec.Spec(kitspec.Options{Connector: *connectorName, KitVersion: *kitVersion, GatewayURL: *gateway,
		FailMode: *failMode, TaskStall: *taskStall, Provider: *provider, Model: *model, HookBinary: hook, RelayBinary: relay, SessionKeys: keys,
		SessionIssuer: sessions.Issuer, Audience: sessions.Audience, VerifyURL: sessions.VerifyURL,
		AgentBinary: agent, Arch: "amd64", Providers: providers(*connectorName, *provider),
		// Build-time registry lines for launchers older than 1.0.11: remove in 1.0.12, when launchers older than 1.0.11 are unsupported.
		RegistryTokens: kit.NPMRegistryTokens(cfg.Substrate.Secrets)})
	if err != nil {
		return ExitUsageError, err
	}
	if *keepEP {
		// No relay starts the agent: the image runs as the agent's user.
		spec.Entrypoint, spec.Cmd, spec.User = nil, nil, spec.AgentUser
	}
	var signer *attest.Signer
	if *keyFile != "" {
		if signer, err = attest.LoadSigner(*keyFile); err != nil {
			return ExitUsageError, err
		}
	}
	if len(acceptIDs) > 0 && strings.TrimSpace(*acceptReason) == "" {
		return ExitUsageError, errors.New("--accept-finding needs --reason (it is recorded in the attestation)")
	}
	if len(acceptIDs) == 0 && *acceptReason != "" {
		return ExitUsageError, errors.New("--reason goes with --accept-finding")
	}
	var accepted []attest.AcceptedFinding
	for _, id := range acceptIDs {
		accepted = append(accepted, attest.AcceptedFinding{RuleID: strings.TrimSpace(id), Reason: strings.TrimSpace(*acceptReason), By: *builder})
	}
	skill, mcp := scanners(cfg, *noMCP, *analyzers)
	opts := attest.BuildOptions{
		Registry: reg, Base: *from, Target: *to, Template: tpl, Kit: spec, Signer: signer,
		Skill: skill, MCPStatic: mcp, Compiled: policy.CompileAdmission(cfg),
		AllowedMCPHosts: mcpHosts, BlockAtOrAbove: floor, AcceptFindings: accepted,
		TrustedBases: trusted, AllowUnverifiedBase: *allowUnv, PolicyGeneration: *gen, BuilderID: *builder,
		Platform: plat, DryRun: *dry,
	}
	if *anchors != "" {
		ta, err := attest.LoadAnchors(*anchors)
		if err != nil {
			return ExitUsageError, err
		}
		opts.BaseAttestor = attest.NewVerifier(reg, func() attest.Policy {
			return attest.Policy{Anchors: ta}
		})
	}
	res, err := attest.Build(ctx, opts)
	out := BuildOutput{Relay: sessions}
	if res != nil {
		out.Base, out.Kit, out.Digest, out.Pushed = res.Base, res.Kit, res.Digest, res.Pushed
		if res.Report != nil {
			out.Hooks, out.Scan = res.Report.Hooks, res.Report.Summary
		}
		if res.Pushed {
			out.Image = res.Target[:strings.LastIndex(res.Target, ":")] + "@" + res.Digest
			out.AttTag, _ = attest.AttestationTag(res.Digest)
			out.KeyID = signer.KeyID()
		}
	}
	code := ExitOK
	var blocked *attest.BuildBlocked
	switch {
	case errors.As(err, &blocked):
		out.Blocked, out.Error, code = true, err.Error(), ExitNotAdmit
		err = nil
	case errors.Is(err, attest.ErrBaseUnverified):
		out.Blocked, out.Error, code = true, err.Error(), ExitNotAdmit
		err = nil
	case err != nil:
		return ExitUsageError, err
	}
	if c.json {
		return code, printJSON(stdout, out)
	}
	printBuild(stdout, out, *dry)
	return code, err
}

func providers(connectorName, provider string) []string {
	if provider != "" {
		return []string{provider}
	}
	return nil
}

func printBuild(w io.Writer, o BuildOutput, dry bool) {
	switch {
	case o.Blocked:
		fmt.Fprintf(w, "BLOCKED: %s\n", o.Error)
	case dry:
		fmt.Fprintf(w, "dry run: the image would be attested (scan verdict %s)\n", o.Scan.Verdict)
	default:
		fmt.Fprintf(w, "built %s\n  kit %s on base %s (%s)\n  attestation %s signed by key %s\n", o.Image, o.Kit.Version, o.Base.Digest, o.Base.Trust, o.AttTag, short(o.KeyID))
	}
	if r := o.Relay; len(r.KeyIDs) > 0 {
		fmt.Fprintf(w, "  relay checks session tokens of %s (aud %s) with keys %s, then with %s\n", r.Issuer, r.Audience, strings.Join(r.KeyIDs, ", "), r.VerifyURL)
	} else if r.VerifyURL != "" {
		fmt.Fprintf(w, "  relay checks session tokens with %s\n", r.VerifyURL)
	}
	printScan(w, o.Scan, o.Hooks)
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func printScan(w io.Writer, s attest.ScanSummary, h attest.HookChecks) {
	fmt.Fprintf(w, "scanned %d skills, %d MCP servers, %d plugins; verdict %s; findings", s.Skills, s.MCPServers, s.Plugins, s.Verdict)
	for _, k := range []string{"critical", "high", "medium", "low", "info"} {
		fmt.Fprintf(w, " %s=%d", k, s.Findings[k])
	}
	fmt.Fprintln(w)
	for _, it := range s.Items {
		if it.Verdict != attest.VerdictClean || it.Findings > 0 {
			fmt.Fprintf(w, "  %-5s %s %s (%s) %s\n", strings.ToUpper(it.Verdict), it.Kind, it.Name, it.Path, it.Reason)
		}
	}
	printAccepted(w, s.Accepted)
	for _, n := range s.Notes {
		fmt.Fprintf(w, "  NOTE %s\n", n)
	}
	fmt.Fprintf(w, "hook files root-owned: %v; phone-home switches off: %v\n", h.RootOwned, h.PhoneHomeOff)
	for _, f := range h.Files {
		if !f.OK {
			fmt.Fprintf(w, "  %s: %s\n", f.Path, f.Note)
		}
	}
	for _, sw := range h.Switches {
		if !sw.OK {
			fmt.Fprintf(w, "  switch %s is not set\n", sw.Name)
		}
	}
}

// printAccepted shows the admin's audited acceptances (build floor only).
func printAccepted(w io.Writer, acc []attest.AcceptedFinding) {
	for _, a := range acc {
		by := a.By
		if by == "" {
			by = "unknown"
		}
		fmt.Fprintf(w, "  ACCEPTED %s by %s at %s: %q (%s)\n", a.RuleID, by, a.At.UTC().Format(time.RFC3339), a.Reason, strings.Join(a.Items, ", "))
	}
}

// --------------------------------------------------------------- verify

// VerifyOutput is `template verify --json`.
type VerifyOutput struct {
	Admitted  bool                 `json:"admitted"`
	Image     string               `json:"image"`
	Digest    string               `json:"digest,omitempty"`
	Code      string               `json:"code,omitempty"`
	Reason    string               `json:"reason,omitempty"`
	Retryable bool                 `json:"retryable,omitempty"`
	KeyID     string               `json:"key_id,omitempty"`
	Template  *attest.TemplateInfo `json:"template,omitempty"`
	Kit       *attest.KitInfo      `json:"kit,omitempty"`
	Base      *attest.BaseInfo     `json:"base,omitempty"`
	Scan      *attest.ScanSummary  `json:"scan,omitempty"`
	PolicyGen int64                `json:"policy_generation,omitempty"`
	BuiltAt   *time.Time           `json:"built_at,omitempty"`
}

func runVerify(ctx context.Context, args []string, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	var c common
	c.bind(fs)
	anchors := fs.String("anchors", "", "trust anchors (PEM bundle of public keys)")
	minGen := fs.Int64("min-policy-generation", 0, "refuse attestations scanned under an older policy generation")
	maxAge := fs.Duration("max-age", 0, "refuse attestations older than this")
	allowUnv := fs.Bool("allow-unverified-base", false, "admit a template built on an untrusted base")
	allowTag := fs.Bool("allow-tag", false, "accept a tag reference (it can move; pin by digest in templates)")
	var revoked multi
	fs.Var(&revoked, "revoke", "key id to refuse (repeatable)")
	image, rest := splitFirst(args)
	if err := fs.Parse(rest); err != nil {
		return ExitUsageError, nil
	}
	if image == "" || *anchors == "" {
		return ExitUsageError, errors.New("verify needs an image and --anchors")
	}
	reg, err := c.registry()
	if err != nil {
		return ExitUsageError, err
	}
	ta, err := attest.LoadAnchors(*anchors)
	if err != nil {
		return ExitUsageError, err
	}
	for _, k := range revoked {
		ta.Revoke(k)
	}
	v := attest.NewVerifier(reg, func() attest.Policy {
		return attest.Policy{Anchors: ta, MinPolicyGeneration: *minGen, MaxAge: *maxAge, AllowUnverifiedBase: *allowUnv, AllowTags: *allowTag}
	})
	got, verr := v.Verify(ctx, image)
	out := VerifyOutput{Image: image}
	code := ExitOK
	if verr != nil {
		out.Admitted, code = false, ExitNotAdmit
		if r, ok := attest.AsRejection(verr); ok {
			out.Code, out.Reason, out.Retryable = r.Code, r.Detail, r.Retryable
		} else {
			out.Code, out.Reason = "error", verr.Error()
		}
	} else {
		p := got.Statement.Predicate
		out.Admitted, out.Digest, out.KeyID = true, got.Digest, got.KeyID
		out.Template, out.Kit, out.Base, out.Scan = &p.Template, &p.Kit, &p.Base, &p.Scan
		out.PolicyGen, out.BuiltAt = p.Policy.Generation, &p.Builder.BuiltAt
	}
	if c.json {
		return code, printJSON(stdout, out)
	}
	if !out.Admitted {
		fmt.Fprintf(stdout, "NOT ADMITTED: %s: %s\n", out.Code, out.Reason)
		return code, nil
	}
	fmt.Fprintf(stdout, "ADMITTED %s\n  connector %s, kit %s (hook contract %s), base %s (%s)\n  scan %s: %d skills, %d MCP servers; policy generation %d; signed by key %s\n",
		out.Digest, out.Template.Connector, out.Kit.Version, out.Kit.HookContract, short(out.Base.Digest), out.Base.Trust,
		out.Scan.Verdict, out.Scan.Skills, out.Scan.MCPServers, out.PolicyGen, short(out.KeyID))
	if len(out.Scan.Accepted) > 0 {
		fmt.Fprintf(stdout, "  %d accepted finding rule(s) at the build floor:\n", len(out.Scan.Accepted))
		printAccepted(stdout, out.Scan.Accepted)
	}
	return code, nil
}

// splitFirst returns the first argument when it is not a flag.
func splitFirst(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

// ----------------------------------------------------------------- scan

// ScanOutput is `template scan --json`.
type ScanOutput struct {
	Image   string             `json:"image"`
	Digest  string             `json:"digest"`
	Blocked bool               `json:"blocked"`
	Scan    attest.ScanSummary `json:"scan"`
	Hooks   attest.HookChecks  `json:"hooks"`
}

func runScan(ctx context.Context, args []string, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	var c common
	c.bind(fs)
	noMCP := fs.Bool("no-mcp-static", false, "do not run mcp-scanner over tool descriptions")
	analyzers := fs.String("mcp-analyzers", "yara", "mcp-scanner analyzers")
	blockAt := fs.String("block-at", "high", "lowest finding severity that blocks (critical, high, medium, low, none)")
	connectorName := fs.String("connector", "", "check the kit's hook files and switches for this connector ("+kit.ConnectorList()+")")
	var mcpHosts multi
	fs.Var(&mcpHosts, "mcp-host", "remote MCP host that is allowed (repeatable)")
	image, rest := splitFirst(args)
	if err := fs.Parse(rest); err != nil {
		return ExitUsageError, nil
	}
	if image == "" {
		return ExitUsageError, errors.New("scan needs an image")
	}
	if *connectorName != "" {
		if err := kit.CheckConnector(*connectorName); err != nil {
			return ExitUsageError, err
		}
	}
	reg, err := c.registry()
	if err != nil {
		return ExitUsageError, err
	}
	plat, err := c.platformValue()
	if err != nil {
		return ExitUsageError, err
	}
	cfg, err := c.config()
	if err != nil {
		return ExitUsageError, err
	}
	floor, err := parseFloor(*blockAt)
	if err != nil {
		return ExitUsageError, err
	}
	skill, mcp := scanners(cfg, *noMCP, *analyzers)
	so := attest.ScanOptions{Skill: skill, MCPStatic: mcp, Compiled: policy.CompileAdmission(cfg), AllowedMCPHosts: mcpHosts, BlockAtOrAbove: floor}
	if *connectorName != "" {
		spec, _, err := kitspec.Spec(kitspec.Options{Connector: *connectorName, KitVersion: "scan", HookBinary: []byte("x"), RelayBinary: []byte("x"),
			MetadataOnly: true})
		if err != nil {
			return ExitUsageError, err
		}
		so.Connector, so.PhoneHome, so.ConfigSwitches = *connectorName, spec.PhoneHome, spec.ConfigSwitches
		for _, f := range spec.Files {
			if !spec.UserFiles[f.Path] && !f.Dir && f.Symlink == "" {
				so.Expected = append(so.Expected, attest.ExpectedFile{Path: f.Path})
			}
		}
	}
	rep, digest, err := attest.ScanOnly(ctx, reg, image, plat, attest.Limits{}, so)
	if err != nil {
		return ExitUsageError, err
	}
	out := ScanOutput{Image: image, Digest: digest, Scan: rep.Summary, Hooks: rep.Hooks, Blocked: rep.Summary.Verdict == attest.VerdictBlock}
	code := ExitOK
	if out.Blocked {
		code = ExitNotAdmit
	}
	if c.json {
		return code, printJSON(stdout, out)
	}
	fmt.Fprintf(stdout, "%s\n", digest)
	printScan(stdout, rep.Summary, rep.Hooks)
	return code, nil
}

// -------------------------------------------------------------- publish

func runPublish(ctx context.Context, args []string, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("publish", flag.ContinueOnError)
	var c common
	c.bind(fs)
	anchors := fs.String("anchors", "", "trust anchors (PEM bundle of public keys)")
	minGen := fs.Int64("min-policy-generation", 0, "refuse attestations scanned under an older policy generation")
	var tf templateFlags
	tf.bind(fs)
	var pos []string
	rest := args
	for len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		pos, rest = append(pos, rest[0]), rest[1:]
	}
	if err := fs.Parse(rest); err != nil {
		return ExitUsageError, nil
	}
	if len(pos) != 2 || *anchors == "" {
		return ExitUsageError, errors.New("publish needs SOURCE TARGET:TAG and --anchors")
	}
	reg, err := c.registry()
	if err != nil {
		return ExitUsageError, err
	}
	ta, err := attest.LoadAnchors(*anchors)
	if err != nil {
		return ExitUsageError, err
	}
	cfg, err := c.config()
	if err != nil {
		return ExitUsageError, err
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	plan, err := tf.plan(cfg, given)
	if err != nil {
		return ExitUsageError, err
	}
	v := attest.NewVerifier(reg, func() attest.Policy {
		return attest.Policy{Anchors: ta, MinPolicyGeneration: *minGen}
	})
	if tf.dryRun {
		return runPublishDry(ctx, &c, v, plan, pos, stdout)
	}
	// With --template, find out first that the API answers: nothing is
	// copied to a cluster whose template cannot then be created.
	var api ateapi.Client
	if plan != nil {
		if api, err = dialAPI(plan.API); err != nil {
			return ExitUsageError, fmt.Errorf("connect to the Substrate API: %w (set --api-address, --api-ca-file and --api-token-file, or --config with substrate.api)", err)
		}
		defer api.Close()
		if _, err := getTemplate(ctx, api, plan.Atespace, plan.Name); err != nil {
			return apiFailure(err)
		}
	}
	ref, err := publishImage(ctx, attest.PublishOptions{Registry: reg, Source: pos[0], Target: pos[1], Verifier: v})
	if err != nil {
		return publishRejected(&c, stdout, err, "NOT PUBLISHED")
	}
	if plan == nil {
		if c.json {
			return ExitOK, printJSON(stdout, map[string]any{"published": true, "image": ref})
		}
		fmt.Fprintf(stdout, "published %s\n", ref)
		return ExitOK, nil
	}
	plan.Separated = relaySeparated(ctx, v, ref)
	res, err := applyTemplate(ctx, api, plan, ref)
	if err != nil {
		if c.json {
			_ = printJSON(stdout, map[string]any{"published": true, "image": ref, "template_error": err.Error()})
		} else {
			fmt.Fprintf(stdout, "published %s\nthe template was not created; run the same command again once this is fixed\n", ref)
		}
		return apiFailure(err)
	}
	if c.json {
		return ExitOK, printJSON(stdout, map[string]any{"published": true, "image": ref, "template": res})
	}
	fmt.Fprintf(stdout, "published %s\n", ref)
	printResult(stdout, res)
	return ExitOK, nil
}

// publishRejected prints a verification failure (exit 1) or returns any other
// error as a usage error.
func publishRejected(c *common, stdout io.Writer, err error, head string) (int, error) {
	var r *attest.Rejection
	if !errors.As(err, &r) {
		return ExitUsageError, err
	}
	if c.json {
		_ = printJSON(stdout, map[string]any{"published": false, "code": r.Code, "reason": r.Detail})
	} else {
		fmt.Fprintf(stdout, "%s: %s: %s\n", head, r.Code, r.Detail)
	}
	return ExitNotAdmit, nil
}

// apiFailure maps an API error to its exit code: 75 when the API cannot be
// reached, 1 for anything the API refused. The error text is returned to the
// caller (the CLI prints it on stderr).
func apiFailure(err error) (int, error) {
	var un *templateUnavailable
	if errors.As(err, &un) {
		return ExitUnavailable, err
	}
	return ExitNotAdmit, err
}

// runPublishDry verifies the image and prints what publish would copy and
// create. It copies nothing and does not contact the Substrate API.
func runPublishDry(ctx context.Context, c *common, v *attest.Verifier, plan *templatePlan, pos []string, stdout io.Writer) (int, error) {
	dst, err := attest.ParseRef(pos[1])
	if err != nil {
		return ExitUsageError, err
	}
	if dst.Tag == "" {
		return ExitUsageError, errors.New("publish: the target needs a tag")
	}
	digest, err := verifyImage(ctx, v, pos[0])
	if err != nil {
		return publishRejected(c, stdout, err, "WOULD NOT PUBLISH")
	}
	image := dst.Name() + "@" + digest
	if plan == nil {
		if c.json {
			return ExitOK, printJSON(stdout, map[string]any{"published": false, "dry_run": true, "image": image})
		}
		fmt.Fprintf(stdout, "dry run: would publish %s\n", image)
		return ExitOK, nil
	}
	plan.Separated = relaySeparated(ctx, v, pos[0])
	res, _, err := dryRunResult(plan, image)
	if err != nil {
		return ExitUsageError, err
	}
	if c.json {
		return ExitOK, printJSON(stdout, map[string]any{"published": false, "dry_run": true, "image": image, "template": res})
	}
	fmt.Fprintf(stdout, "dry run: would publish %s and create the actor template %s/%s:\n---\n", image, res.Atespace, res.Name)
	if err := printTemplateYAML(stdout, res.Template); err != nil {
		return ExitUsageError, err
	}
	fmt.Fprintf(stdout, "---\nIf %s/%s exists with another image or settings, the new revision is named %s-<first 8 hex of the digest> instead.\n", res.Atespace, res.Name, res.Name)
	return ExitOK, nil
}

// --------------------------------------------------------------- keygen

func runKeygen(args []string, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "directory for attestation.key and attestation.pub")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return ExitUsageError, nil
	}
	if *out == "" {
		return ExitUsageError, errors.New("keygen needs --out")
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return ExitUsageError, err
	}
	s, err := attest.GenerateSigner()
	if err != nil {
		return ExitUsageError, err
	}
	priv, _ := s.PrivateKeyPEM()
	pub, _ := s.PublicKeyPEM()
	if err := os.WriteFile(filepath.Join(*out, "attestation.key"), priv, 0o600); err != nil {
		return ExitUsageError, err
	}
	if err := os.WriteFile(filepath.Join(*out, "attestation.pub"), pub, 0o644); err != nil {
		return ExitUsageError, err
	}
	if *asJSON {
		return ExitOK, printJSON(stdout, map[string]string{"key_id": s.KeyID(), "private": filepath.Join(*out, "attestation.key"), "public": filepath.Join(*out, "attestation.pub")})
	}
	fmt.Fprintf(stdout, "wrote %s/attestation.key (keep it in the cluster Secret) and attestation.pub (the trust anchor); key id %s\n", *out, s.KeyID())
	return ExitOK, nil
}
