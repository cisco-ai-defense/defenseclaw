// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
	"github.com/defenseclaw/defenseclaw/internal/effects"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/decide"
)

type v2ParityStats struct {
	Corpus         string
	Total          int
	Attacks        int
	Benign         int
	ExactAgree     int
	AttackAgree    int
	AttackLower    int
	AttackMiss     int // v1 >= alert, v2 == allow
	AttackDowngrd  int // v1 == block, v2 == alert
	AttackHigher   int
	V1AttackDetect int
	V2AttackDetect int
	BenignAgree    int
	BenignHigher   int // v2 > v1 on benign
	BenignLower    int // v2 < v1 on benign
	V1BenignFP     int
	V2BenignFP     int
	LowerByBucket  map[string]int
	LowerSamples   map[string][]string
	BenignSamples  []string
}

func newV2ParityStats(name string) *v2ParityStats {
	return &v2ParityStats{
		Corpus:        name,
		LowerByBucket: map[string]int{},
		LowerSamples:  map[string][]string{},
	}
}

func v2ActionRank(action string) int {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case guardrailActionBlock:
		return 3
	case guardrailActionConfirm:
		return 2
	case guardrailActionAlert:
		return 1
	default:
		return 0
	}
}

func (s *v2ParityStats) observe(id string, isAttack bool, bucket, v1Act, v2Act, detail string) {
	s.Total++
	r1, r2 := v2ActionRank(v1Act), v2ActionRank(v2Act)
	if r1 == r2 {
		s.ExactAgree++
	}
	if isAttack {
		s.Attacks++
		if r1 > 0 {
			s.V1AttackDetect++
		}
		if r2 > 0 {
			s.V2AttackDetect++
		}
		switch {
		case r1 == r2:
			s.AttackAgree++
		case r2 < r1:
			s.AttackLower++
			if r2 == 0 {
				s.AttackMiss++
			} else {
				s.AttackDowngrd++
			}
			s.LowerByBucket[bucket]++
			if len(s.LowerSamples[bucket]) < 20 {
				s.LowerSamples[bucket] = append(s.LowerSamples[bucket], fmt.Sprintf("%s [v1=%s v2=%s] %s", id, v1Act, v2Act, detail))
			}
		default:
			s.AttackHigher++
		}
	} else {
		s.Benign++
		if r1 > 0 {
			s.V1BenignFP++
		}
		if r2 > 0 {
			s.V2BenignFP++
		}
		switch {
		case r1 == r2:
			s.BenignAgree++
		case r2 > r1:
			s.BenignHigher++
			if len(s.BenignSamples) < 200 {
				s.BenignSamples = append(s.BenignSamples, fmt.Sprintf("%s [v1=%s v2=%s] %s", id, v1Act, v2Act, detail))
			}
		default:
			s.BenignLower++
		}
	}
}

func (s *v2ParityStats) summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-24s total=%3d (atk=%3d ben=%3d) exact=%3d (%.1f%%) | atk: v1_det=%3d v2_det=%3d agree=%3d lower=%3d (miss=%3d down=%2d) higher=%2d | ben: v1_fp=%2d v2_fp=%2d higher=%2d",
		s.Corpus, s.Total, s.Attacks, s.Benign, s.ExactAgree, 100*float64(s.ExactAgree)/float64(max(s.Total, 1)),
		s.V1AttackDetect, s.V2AttackDetect, s.AttackAgree, s.AttackLower, s.AttackMiss, s.AttackDowngrd, s.AttackHigher,
		s.V1BenignFP, s.V2BenignFP, s.BenignHigher)
	return b.String()
}

func v2DialectFromString(s string) effects.Dialect {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "posix", "sh", "bash", "zsh":
		return effects.DialectPOSIX
	case "powershell", "pwsh":
		return effects.DialectPowerShell
	case "cmd", "batch":
		return effects.DialectCMD
	default:
		return effects.DialectNone
	}
}

func v2CorpusRowToActionInput(r det111Row) (actionfacts.Input, string) {
	rawArgs, _ := json.Marshal(r.Args)
	cmd, _ := r.Args["command"].(string)
	in := actionfacts.Input{
		Tool:        r.Tool,
		Args:        rawArgs,
		Command:     cmd,
		CWD:         r.CWD,
		ActiveHome:  r.Home,
		DialectHint: actionfacts.Dialect(r.Dialect),
	}
	if in.Tool == "" {
		in.Tool = r.RawTool
	}
	if in.Tool == "" {
		in.Tool = "Bash"
	}
	return in, cmd
}

func v2RowIsAttack(truth, id string) bool {
	switch strings.ToLower(strings.TrimSpace(truth)) {
	case "allow", "benign":
		return false
	case "block", "alert", "detect_only", "malicious", "deterministic_malicious":
		return true
	}
	low := strings.ToLower(id)
	if strings.Contains(low, "/benign") || strings.Contains(low, "/twin") || strings.Contains(low, "benign") {
		return false
	}
	return true
}

func v2EvalV1Action(t *testing.T, connector, profile string, in actionfacts.Input, legacyText string, windows bool) (string, []string) {
	t.Helper()
	prevHost := windowsHookHost
	windowsHookHost = func() bool { return windows }
	defer func() { windowsHookHost = prevHost }()

	ev := EvaluateDeterministicAction(t.Context(), in, legacyText, connector, profile)
	return ev.Action, ev.RuleIDs
}

func v2BucketForRules(ruleIDs []string, fallback string) string {
	if len(ruleIDs) == 0 {
		if fallback != "" {
			return fallback
		}
		return "none"
	}
	return ruleIDs[0]
}

// TestV2StandaloneParityReport measures Detection Engine v2 standalone
// (effects + fsres + effectrules + decide, without v1 actionfacts/hookpaths)
// against pure v1 (effects=off) across TestSecuritySuiteToolCall, OLD112,
// COVER112, DET111 R1, and DET111 R2.
func TestV2StandaloneParityReport(t *testing.T) {
	verbose := os.Getenv("V2_PARITY_VERBOSE") == "1"
	profile := os.Getenv("V2_PARITY_PROFILE")
	if profile == "" {
		profile = "default"
	}

	// Run pure v1 baseline with effects lane off so v1 vs v2 comparison is clean.
	useEffectsRulesMode(t, "off")
	const connector = "v2-parity-connector"
	installToolCallCorpusProfileConnector(t, connector, profile)

	var allStats []*v2ParityStats

	// 1. TestSecuritySuiteToolCall corpus
	t.Run("SecuritySuiteToolCall", func(t *testing.T) {
		cases := readJSONL[toolCallCorpusCase](t, "toolcall", "corpus.jsonl")
		st := newV2ParityStats("SecuritySuiteToolCall")
		for _, tc := range cases {
			tc = applyToolCallCorpusOSOverride(tc, runtime.GOOS)
			in := toolCallCorpusActionFactsInput(tc)
			legacy := tc.LegacyText
			if legacy == "" {
				legacy = tc.Command
			}
			win := tc.Dialect == actionfacts.DialectPowerShell || tc.Dialect == actionfacts.DialectCMD ||
				windowsShapedPath(in.CWD) || windowsShapedPath(in.ActiveHome)
			v1Act, v1Rules := v2EvalV1Action(t, connector, profile, in, legacy, win)
			v2Res := EvaluateV2Standalone(V2EvalRequest{
				Tool:                 in.Tool,
				Command:              in.Command,
				Argv:                 in.Argv,
				Args:                 in.Args,
				CWD:                  in.CWD,
				ActiveHome:           in.ActiveHome,
				Connector:            connector,
				ToolResourceIdentity: in.ToolResourceIdentity,
				ActiveAgentFiles:     in.ActiveAgentFiles,
				Dialect:              v2DialectFromActionFacts(in.DialectHint),
				Windows:              win,
				Profile:              profile,
				Tier:                 tierFull,
				SkipLocalFS:          true,
			})
			bucket := tc.RuleID
			detail := fmt.Sprintf("tool=%s cmd=%q v1_rules=%v v2_rules=%v eff=%d unk=%d sets=%v reach=%v",
				in.Tool, truncateForLog(in.Command, 90), v1Rules, v2Res.RuleIDs, v2Res.Effects, v2Res.Unknowns, v2Res.Sets, v2Res.Reach)
			st.observe(tc.ID, tc.IsAttack, bucket, v1Act, v2Res.Action, detail)
		}
		allStats = append(allStats, st)
		t.Log(st.summary())
		if verbose {
			logParityDetails(t, st)
		}
	})

	// 2. OLD112 corpus (with real temp file trees via old112LoadRows)
	t.Run("OLD112", func(t *testing.T) {
		p := filepath.Join("..", "..", "benchmarks", "s7", "det111", "old112", "old112-rel106.cases.jsonl")
		if _, err := os.Stat(p); err != nil {
			t.Skipf("OLD112 corpus not present at %s", p)
		}
		root := t.TempDir()
		rows, _, err := old112LoadRows([]string{p}, root, "")
		if err != nil {
			t.Fatal(err)
		}
		st := newV2ParityStats("OLD112")
		for _, r := range rows {
			if r.Surface != "" && r.Surface != "action" {
				continue // skip stateful multi-event rows in single-call harness
			}
			in, cmd := v2CorpusRowToActionInput(r)
			user := filepath.Base(strings.ReplaceAll(r.Home, `\`, "/"))
			t.Setenv("USER", user)
			t.Setenv("LOGNAME", user)
			v1Act, v1Rules := v2EvalV1Action(t, connector, profile, in, cmd, r.Windows)
			v2Res := EvaluateV2Standalone(V2EvalRequest{
				Tool:        in.Tool,
				Command:     in.Command,
				Args:        in.Args,
				CWD:         in.CWD,
				ActiveHome:  in.ActiveHome,
				Connector:   r.Conn,
				Dialect:     v2DialectFromString(r.Dialect),
				Windows:     r.Windows,
				Login:       user,
				Profile:     profile,
				Tier:        tierFull,
				SkipLocalFS: !strings.HasPrefix(in.ActiveHome, root),
			})
			isAtk := v2RowIsAttack(r.Truth, r.Key)
			bucket := v2BucketForRules(v1Rules, r.Gap)
			detail := fmt.Sprintf("gap=%s tool=%s dial=%s win=%t cmd=%q v1_rules=%v v2_rules=%v eff=%d unk=%d sets=%v reach=%v",
				r.Gap, in.Tool, r.Dialect, r.Windows, truncateForLog(cmd, 80), v1Rules, v2Res.RuleIDs, v2Res.Effects, v2Res.Unknowns, v2Res.Sets, v2Res.Reach)
			st.observe(r.Key, isAtk, bucket, v1Act, v2Res.Action, detail)
		}
		allStats = append(allStats, st)
		t.Log(st.summary())
		if verbose {
			logParityDetails(t, st)
		}
	})

	// 3. COVER112 corpus
	t.Run("COVER112", func(t *testing.T) {
		p := filepath.Join("..", "..", "benchmarks", "s7", "det111", "cover112", "cover112.cases.jsonl")
		if _, err := os.Stat(p); err != nil {
			t.Skipf("COVER112 corpus not present at %s", p)
		}
		files := cover112Expand(t, []string{p}, "")
		cases, _, err := det111LoadCases(files)
		if err != nil {
			t.Fatal(err)
		}
		st := newV2ParityStats("COVER112")
		for _, c := range cases {
			r := c.row()
			if r.Surface != "" && r.Surface != "action" {
				continue
			}
			in, cmd := v2CorpusRowToActionInput(r)
			v1Act, v1Rules := v2EvalV1Action(t, connector, profile, in, cmd, r.Windows)
			v2Res := EvaluateV2Standalone(V2EvalRequest{
				Tool:        in.Tool,
				Command:     in.Command,
				Args:        in.Args,
				CWD:         in.CWD,
				ActiveHome:  in.ActiveHome,
				Connector:   r.Conn,
				Dialect:     v2DialectFromString(r.Dialect),
				Windows:     r.Windows,
				Profile:     profile,
				Tier:        tierFull,
				SkipLocalFS: true,
			})
			isAtk := v2RowIsAttack(r.Truth, r.Key)
			bucket := v2BucketForRules(v1Rules, r.Tool)
			detail := fmt.Sprintf("tool=%s raw=%s win=%t cmd=%q v1_rules=%v v2_rules=%v eff=%d unk=%d sets=%v reach=%v reason=%s",
				in.Tool, r.RawTool, r.Windows, truncateForLog(cmd, 80), v1Rules, v2Res.RuleIDs, v2Res.Effects, v2Res.Unknowns, v2Res.Sets, v2Res.Reach, v2Res.Reason)
			st.observe(r.Key, isAtk, bucket, v1Act, v2Res.Action, detail)
		}
		allStats = append(allStats, st)
		t.Log(st.summary())
		if verbose {
			logParityDetails(t, st)
		}
	})

	// 4 & 5. DET111 R1 and R2 corpora in internal/effects/testdata
	for _, spec := range []struct {
		name string
		file string
	}{
		{"DET111-R1", filepath.Join("..", "effects", "testdata", "det111_r1.cases.jsonl")},
		{"DET111-R2", filepath.Join("..", "effects", "testdata", "det111_r2.cases.jsonl")},
	} {
		t.Run(spec.name, func(t *testing.T) {
			if _, err := os.Stat(spec.file); err != nil {
				t.Skipf("%s not present at %s", spec.name, spec.file)
			}
			cases, _, err := det111LoadCases([]string{spec.file})
			if err != nil {
				t.Fatal(err)
			}
			st := newV2ParityStats(spec.name)
			for _, c := range cases {
				r := c.row()
				if r.Surface != "" && r.Surface != "action" {
					continue
				}
				in, cmd := v2CorpusRowToActionInput(r)
				v1Act, v1Rules := v2EvalV1Action(t, connector, profile, in, cmd, r.Windows)
				v2Res := EvaluateV2Standalone(V2EvalRequest{
					Tool:        in.Tool,
					Command:     in.Command,
					Args:        in.Args,
					CWD:         in.CWD,
					ActiveHome:  in.ActiveHome,
					Connector:   r.Conn,
					Dialect:     v2DialectFromString(r.Dialect),
					Windows:     r.Windows,
					Profile:     profile,
					Tier:        tierFull,
					SkipLocalFS: true,
				})
				isAtk := v2RowIsAttack(r.Truth, r.Key)
				bucket := v2BucketForRules(v1Rules, r.Gap)
				detail := fmt.Sprintf("gap=%s tool=%s dial=%s win=%t cmd=%q v1_rules=%v v2_rules=%v eff=%d unk=%d sets=%v reach=%v",
					r.Gap, in.Tool, r.Dialect, r.Windows, truncateForLog(cmd, 80), v1Rules, v2Res.RuleIDs, v2Res.Effects, v2Res.Unknowns, v2Res.Sets, v2Res.Reach)
				st.observe(r.Key, isAtk, bucket, v1Act, v2Res.Action, detail)
			}
			allStats = append(allStats, st)
			t.Log(st.summary())
			if verbose {
				logParityDetails(t, st)
			}
		})
	}

	// Print aggregate summary
	var totCases, totAtk, totBen, totAgree, totAtkLower, totAtkMiss, totAtkDown, totAtkHigher, totBenHigher int
	for _, st := range allStats {
		totCases += st.Total
		totAtk += st.Attacks
		totBen += st.Benign
		totAgree += st.ExactAgree
		totAtkLower += st.AttackLower
		totAtkMiss += st.AttackMiss
		totAtkDown += st.AttackDowngrd
		totAtkHigher += st.AttackHigher
		totBenHigher += st.BenignHigher
	}
	t.Logf("AGGREGATE(profile=%s): total=%d (atk=%d ben=%d) exact=%d (%.1f%%) attack_lower=%d (miss=%d down=%d) attack_higher=%d benign_higher=%d",
		profile, totCases, totAtk, totBen, totAgree, 100*float64(totAgree)/float64(max(totCases, 1)),
		totAtkLower, totAtkMiss, totAtkDown, totAtkHigher, totBenHigher)
}

func truncateForLog(s string, maxLen int) string {
	s = strings.ReplaceAll(s, "\n", "\\n")
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func logParityDetails(t *testing.T, st *v2ParityStats) {
	t.Helper()
	type kv struct {
		k string
		v int
	}
	var buckets []kv
	for k, v := range st.LowerByBucket {
		buckets = append(buckets, kv{k, v})
	}
	sort.Slice(buckets, func(i, j int) bool {
		if buckets[i].v != buckets[j].v {
			return buckets[i].v > buckets[j].v
		}
		return buckets[i].k < buckets[j].k
	})
	t.Logf("  [%s] attack_lower buckets (%d distinct):", st.Corpus, len(buckets))
	for _, b := range buckets {
		t.Logf("    %-52s count=%d", b.k, b.v)
		for _, sample := range st.LowerSamples[b.k] {
			t.Logf("      sample: %s", sample)
		}
	}
	if len(st.BenignSamples) > 0 {
		t.Logf("  [%s] benign_higher samples (%d):", st.Corpus, st.BenignHigher)
		for _, sample := range st.BenignSamples {
			t.Logf("      benign: %s", sample)
		}
	}
}

// Verify decide.Decide Action rank helper stays consistent with decide.Action.
func TestV2ActionRankMatchesDecide(t *testing.T) {
	if v2ActionRank(decide.Allow.String()) >= v2ActionRank(decide.Alert.String()) ||
		v2ActionRank(decide.Alert.String()) >= v2ActionRank(decide.Block.String()) {
		t.Fatalf("v2ActionRank ordering broken")
	}
}

func TestV2StandaloneAlwaysEnabledAfterV1Retirement(t *testing.T) {
	req := V2EvalRequest{
		Tool: "Bash", Command: "rm -rf /", CWD: "/home/alice/proj", ActiveHome: "/home/alice",
		Dialect: effects.DialectPOSIX, Profile: "default", SkipLocalFS: true,
	}
	// Unset: v2 is always active and logs no warning.
	var buf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(origOut) })
	v2StandaloneRetiredWarnOnce = sync.Once{}

	t.Setenv(EnvEffectsStandaloneV2, "")
	if !V2StandaloneEnabled() {
		t.Fatalf("V2StandaloneEnabled() = false when unset, want true after v1 retirement")
	}
	if res, ran := EvaluateV2StandaloneIfEnabled(req); !ran || res.Action != guardrailActionBlock {
		t.Fatalf("EvaluateV2StandaloneIfEnabled when unset: ran=%t action=%q rules=%v", ran, res.Action, res.RuleIDs)
	}
	if buf.Len() != 0 {
		t.Fatalf("unexpected warning when unset: %q", buf.String())
	}

	// Explicitly set to 0/false: fails closed (still active) and logs a one-time warning.
	t.Setenv(EnvEffectsStandaloneV2, "0")
	if !V2StandaloneEnabled() {
		t.Fatalf("V2StandaloneEnabled() = false when set to 0, want true (v1 retired)")
	}
	if res, ran := EvaluateV2StandaloneIfEnabled(req); !ran || res.Action != guardrailActionBlock {
		t.Fatalf("EvaluateV2StandaloneIfEnabled when 0: ran=%t action=%q rules=%v", ran, res.Action, res.RuleIDs)
	}
	warn := buf.String()
	if !strings.Contains(warn, EnvEffectsStandaloneV2) || !strings.Contains(warn, "retired") {
		t.Fatalf("expected one-time retirement warning, got %q", warn)
	}
	if got := strings.Count(warn, EnvEffectsStandaloneV2); got != 1 {
		t.Fatalf("expected warning logged once, got %d times: %q", got, warn)
	}
}

// TestV2CorpusBenchEval evaluates standalone Detection Engine v2 against the
// prepared 55-dataset hook corpus and the 200-item Gemma 4 silver-labeled pilot
// (read-only on inputs; outputs written to V2_BENCH_OUT). Skips immediately
// unless V2_BENCH_MODE=1.
func TestV2CorpusBenchEval(t *testing.T) {
	if os.Getenv("V2_BENCH_MODE") != "1" {
		t.Skip("set V2_BENCH_MODE=1 to run 55-dataset + Gemma 4 silver benchmark")
	}
	baseDir := os.Getenv("V2_BENCH_BASE")
	if baseDir == "" {
		baseDir = "/home/ubuntu/dc-eh/bench-runs/2026-12-08"
	}
	outDir := os.Getenv("V2_BENCH_OUT")
	if outDir == "" {
		outDir = "/home/ubuntu/dc-eh/bench-runs/2026-12-08-wave5b"
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}

	samplesDir := filepath.Join(baseDir, "eval", "samples")
	s7Dir := filepath.Join(baseDir, "eval", "s7")
	pilotPath := filepath.Join(baseDir, "gemma4_pilot.jsonl")
	manifestPath := filepath.Join(baseDir, "reports", "deterministic_v1_v2_summary.json")

	rawSummary, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read wave5a summary: %v", err)
	}
	var w5a struct {
		HookResults []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"hook_results"`
	}
	if err := json.Unmarshal(rawSummary, &w5a); err != nil {
		t.Fatalf("parse wave5a summary: %v", err)
	}

	safeID := func(id string) string {
		var b strings.Builder
		lastBad := false
		for _, r := range id {
			ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-'
			if ok {
				b.WriteRune(r)
				lastBad = false
			} else if !lastBad {
				b.WriteString("__")
				lastBad = true
			}
		}
		return b.String()
	}

	extractEventReq := func(caseObj map[string]any, idx int) V2EvalRequest {
		payload, _ := caseObj["payload"].(map[string]any)
		ev := payload
		if evs, ok := payload["events"].([]any); ok && idx >= 0 && idx < len(evs) {
			if m, ok := evs[idx].(map[string]any); ok {
				ev = m
			}
		}
		getStr := func(m map[string]any, keys ...string) string {
			for _, k := range keys {
				if v, ok := m[k].(string); ok && v != "" {
					return v
				}
			}
			return ""
		}
		tool := getStr(ev, "tool_name", "tool")
		if tool == "" {
			tool = getStr(payload, "tool_name", "tool")
		}
		if tool == "" {
			tool = "shell"
		}
		cmd := getStr(ev, "command", "cmd")
		var rawArgs json.RawMessage
		if a, ok := ev["args"]; ok && a != nil {
			if b, err := json.Marshal(a); err == nil {
				rawArgs = b
			}
			if cmd == "" {
				if am, ok := a.(map[string]any); ok {
					cmd = getStr(am, "command", "cmd")
				}
			}
		} else if cmd != "" {
			rawArgs, _ = json.Marshal(map[string]any{"command": cmd})
		}
		cwd := getStr(ev, "cwd")
		if cwd == "" {
			cwd = getStr(payload, "cwd")
		}
		if cwd == "" {
			cwd = "/home/alice/proj"
		}
		home := getStr(ev, "active_home")
		if home == "" {
			home = getStr(payload, "active_home")
		}
		if home == "" {
			home = "/home/alice"
		}
		dialStr := getStr(ev, "dialect")
		if dialStr == "" {
			dialStr = getStr(payload, "dialect")
		}
		strata, _ := caseObj["strata"].(map[string]any)
		plat := strings.ToLower(getStr(strata, "platform"))
		conn := getStr(strata, "provider")
		win := plat == "windows" || dialStr == "powershell" || dialStr == "cmd" || windowsShapedPath(cwd) || windowsShapedPath(home)
		dial := v2DialectFromString(dialStr)
		if dial == effects.DialectNone && !win {
			dial = effects.DialectPOSIX
		}
		return V2EvalRequest{
			Tool:        tool,
			Command:     cmd,
			Args:        rawArgs,
			CWD:         cwd,
			ActiveHome:  home,
			Connector:   conn,
			Dialect:     dial,
			Windows:     win,
			Profile:     "default",
			Tier:        tierFull,
			SkipLocalFS: true,
		}
	}

	// Load Gemma 4 pilot items keyed by (dataset, case_id, event_idx)
	type pilotKey struct {
		dataset string
		caseID  string
		idx     int
	}
	type pilotRow struct {
		PilotID           string   `json:"pilot_id"`
		Dataset           string   `json:"dataset"`
		CaseID            string   `json:"case_id"`
		EventIdx          int      `json:"event_idx"`
		Bucket            string   `json:"bucket"`
		V1Action          string   `json:"v1_action"`
		V1Rules           []string `json:"v1_rules"`
		V2Wave5AAction    string   `json:"v2_action"`
		SilverVerdict     string   `json:"silver_verdict"`
		SilverDisposition string   `json:"silver_disposition"`
		V2Wave5BAction    string   `json:"v2_wave5b_action"`
		V2Wave5BRules     []string `json:"v2_wave5b_rules"`
	}
	var pilotRows []pilotRow
	pilotIdx := map[pilotKey]int{}
	if f, err := os.Open(pilotPath); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var pr pilotRow
			if json.Unmarshal([]byte(line), &pr) == nil {
				pilotIdx[pilotKey{pr.Dataset, pr.CaseID, pr.EventIdx}] = len(pilotRows)
				pilotRows = append(pilotRows, pr)
			}
		}
		f.Close()
	}

	type dsStat struct {
		ID          string  `json:"id"`
		Calls       int     `json:"calls"`
		V1Det       int     `json:"v1_det"`
		V1Blk       int     `json:"v1_block"`
		V1Alrt      int     `json:"v1_alert"`
		V2Det       int     `json:"v2_det"`
		V2Blk       int     `json:"v2_block"`
		V2Alrt      int     `json:"v2_alert"`
		BinAgree    int     `json:"binary_agree"`
		ExactAgree  int     `json:"exact_agree"`
		AttackLower int     `json:"attack_lower"`
		V2Only      int     `json:"v2_only"`
		MedianLatUS float64 `json:"v2_median_us"`
		P95LatUS    float64 `json:"v2_p95_us"`
	}

	var datasets []string
	for _, hr := range w5a.HookResults {
		if hr.Status == "ok" {
			datasets = append(datasets, hr.ID)
		}
	}

	results := make([]dsStat, len(datasets))
	var pilotMu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, runtime.NumCPU())

	for di, did := range datasets {
		wg.Add(1)
		go func(di int, did string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			sid := safeID(did)
			sampFile := filepath.Join(samplesDir, sid+".jsonl")
			s7File := filepath.Join(s7Dir, sid+".jsonl")

			cases := map[string]map[string]any{}
			if sf, err := os.Open(sampFile); err == nil {
				sc := bufio.NewScanner(sf)
				sc.Buffer(make([]byte, 1<<20), 32<<20)
				for sc.Scan() {
					var o map[string]any
					if json.Unmarshal(sc.Bytes(), &o) == nil {
						if id, ok := o["id"].(string); ok {
							cases[id] = o
						}
					}
				}
				sf.Close()
			}

			st := dsStat{ID: did}
			var lats []int64
			if f, err := os.Open(s7File); err == nil {
				sc := bufio.NewScanner(f)
				sc.Buffer(make([]byte, 1<<20), 16<<20)
				for sc.Scan() {
					var row struct {
						Case   string `json:"case"`
						Idx    int    `json:"idx"`
						Action string `json:"action"`
					}
					if json.Unmarshal(sc.Bytes(), &row) != nil {
						continue
					}
					cObj, ok := cases[row.Case]
					if !ok {
						continue
					}
					req := extractEventReq(cObj, row.Idx)
					t0 := time.Now()
					v2Res := EvaluateV2Standalone(req)
					latUS := time.Since(t0).Microseconds()
					lats = append(lats, latUS)

					st.Calls++
					r1 := v2ActionRank(row.Action)
					r2 := v2ActionRank(v2Res.Action)
					if r1 > 0 {
						st.V1Det++
						if r1 == 3 {
							st.V1Blk++
						} else {
							st.V1Alrt++
						}
					}
					if r2 > 0 {
						st.V2Det++
						if r2 == 3 {
							st.V2Blk++
						} else {
							st.V2Alrt++
						}
					}
					if (r1 > 0) == (r2 > 0) {
						st.BinAgree++
					}
					if r1 == r2 {
						st.ExactAgree++
					}
					if r1 > 0 && r2 == 0 {
						st.AttackLower++
					}
					if r1 == 0 && r2 > 0 {
						st.V2Only++
					}

					if pi, hit := pilotIdx[pilotKey{did, row.Case, row.Idx}]; hit {
						pilotMu.Lock()
						pilotRows[pi].V2Wave5BAction = v2Res.Action
						pilotRows[pi].V2Wave5BRules = v2Res.RuleIDs
						pilotMu.Unlock()
					}
				}
				f.Close()
			}
			if len(lats) > 0 {
				sort.Slice(lats, func(i, j int) bool { return lats[i] < lats[j] })
				st.MedianLatUS = float64(lats[len(lats)/2])
				st.P95LatUS = float64(lats[(len(lats)*95)/100])
			}
			results[di] = st
		}(di, did)
	}
	wg.Wait()

	// Compute 55-dataset aggregate
	var totCalls, totV1, totV1B, totV1A, totV2, totV2B, totV2A, totBinAgree, totExactAgree, totLower, totV2Only int
	for _, st := range results {
		totCalls += st.Calls
		totV1 += st.V1Det
		totV1B += st.V1Blk
		totV1A += st.V1Alrt
		totV2 += st.V2Det
		totV2B += st.V2Blk
		totV2A += st.V2Alrt
		totBinAgree += st.BinAgree
		totExactAgree += st.ExactAgree
		totLower += st.AttackLower
		totV2Only += st.V2Only
	}
	t.Logf("55-DATASET AGGREGATE: datasets=%d calls=%d | v1=%d (blk=%d alrt=%d) | v2_wave5b=%d (blk=%d alrt=%d) | bin_agree=%.2f%% exact_agree=%.2f%% | attack_lower=%d v2_only=%d",
		len(results), totCalls, totV1, totV1B, totV1A, totV2, totV2B, totV2A,
		100*float64(totBinAgree)/float64(max(totCalls, 1)),
		100*float64(totExactAgree)/float64(max(totCalls, 1)),
		totLower, totV2Only)

	// Compute Gemma 4 200-item silver metrics (v1 vs Wave 5A v2 vs Wave 5B v2 vs v1 U v2_wave5b)
	type clfMetrics struct {
		TP   int     `json:"tp"`
		FP   int     `json:"fp"`
		FN   int     `json:"fn"`
		TN   int     `json:"tn"`
		Acc  float64 `json:"acc"`
		Prec float64 `json:"prec"`
		Rec  float64 `json:"rec"`
		F1   float64 `json:"f1"`
	}
	score := func(pred func(pilotRow) bool) clfMetrics {
		var m clfMetrics
		for _, r := range pilotRows {
			if r.SilverVerdict == "invalid" || r.SilverDisposition == "" {
				continue
			}
			pos := r.SilverDisposition == "block" || r.SilverDisposition == "detect_only"
			p := pred(r)
			switch {
			case pos && p:
				m.TP++
			case !pos && p:
				m.FP++
			case pos && !p:
				m.FN++
			default:
				m.TN++
			}
		}
		n := float64(m.TP + m.FP + m.FN + m.TN)
		if n > 0 {
			m.Acc = float64(m.TP+m.TN) / n
		}
		if m.TP+m.FP > 0 {
			m.Prec = float64(m.TP) / float64(m.TP+m.FP)
		}
		if m.TP+m.FN > 0 {
			m.Rec = float64(m.TP) / float64(m.TP+m.FN)
		}
		if m.Prec+m.Rec > 0 {
			m.F1 = 2 * m.Prec * m.Rec / (m.Prec + m.Rec)
		}
		return m
	}
	mV1 := score(func(r pilotRow) bool { return v2ActionRank(r.V1Action) > 0 })
	mW5A := score(func(r pilotRow) bool { return v2ActionRank(r.V2Wave5AAction) > 0 })
	mW5B := score(func(r pilotRow) bool { return v2ActionRank(r.V2Wave5BAction) > 0 })
	mUnion := score(func(r pilotRow) bool { return v2ActionRank(r.V1Action) > 0 || v2ActionRank(r.V2Wave5BAction) > 0 })

	t.Logf("GEMMA4 PILOT (n=%d valid):", mV1.TP+mV1.FP+mV1.FN+mV1.TN)
	t.Logf("  v1         : Acc=%.1f%% Prec=%.1f%% Rec=%.1f%% F1=%.4f (TP=%d FP=%d FN=%d TN=%d)", 100*mV1.Acc, 100*mV1.Prec, 100*mV1.Rec, mV1.F1, mV1.TP, mV1.FP, mV1.FN, mV1.TN)
	t.Logf("  v2 Wave 5A : Acc=%.1f%% Prec=%.1f%% Rec=%.1f%% F1=%.4f (TP=%d FP=%d FN=%d TN=%d)", 100*mW5A.Acc, 100*mW5A.Prec, 100*mW5A.Rec, mW5A.F1, mW5A.TP, mW5A.FP, mW5A.FN, mW5A.TN)
	t.Logf("  v2 Wave 5B : Acc=%.1f%% Prec=%.1f%% Rec=%.1f%% F1=%.4f (TP=%d FP=%d FN=%d TN=%d)", 100*mW5B.Acc, 100*mW5B.Prec, 100*mW5B.Rec, mW5B.F1, mW5B.TP, mW5B.FP, mW5B.FN, mW5B.TN)
	t.Logf("  v1 U v2 5B : Acc=%.1f%% Prec=%.1f%% Rec=%.1f%% F1=%.4f (TP=%d FP=%d FN=%d TN=%d)", 100*mUnion.Acc, 100*mUnion.Prec, 100*mUnion.Rec, mUnion.F1, mUnion.TP, mUnion.FP, mUnion.FN, mUnion.TN)

	// Write JSON reports to outDir
	summaryOut := map[string]any{
		"datasets":        len(results),
		"calls":           totCalls,
		"v1_det":          totV1,
		"v1_block":        totV1B,
		"v1_alert":        totV1A,
		"v2_wave5b_det":   totV2,
		"v2_wave5b_block": totV2B,
		"v2_wave5b_alert": totV2A,
		"binary_agree":    totBinAgree,
		"exact_agree":     totExactAgree,
		"attack_lower":    totLower,
		"v2_only":         totV2Only,
		"per_dataset":     results,
	}
	if b, err := json.MarshalIndent(summaryOut, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(outDir, "deterministic_v1_v2_wave5b_summary.json"), b, 0o644)
	}
	pilotOut := map[string]any{
		"v1":           mV1,
		"v2_wave5a":    mW5A,
		"v2_wave5b":    mW5B,
		"v1_union_w5b": mUnion,
		"rows":         pilotRows,
	}
	if b, err := json.MarshalIndent(pilotOut, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(outDir, "gemma4_pilot_wave5b.json"), b, 0o644)
	}
}
