// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package guardrail

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The built-in steering catalog has to cover every rule that can block an
// agent: the rules of every bundled and protection pack, and the rule IDs
// only Go code, the tool chains, the judge, Cisco AI Defense, CodeGuard,
// judge triage and the proxy's local patterns produce. These tests fail when
// a new rule lands without steering.

const repoRoot = "../.."

// compiledOnlyRuleIDs are rule IDs no rules YAML file holds, with the file
// under internal/ that produces each.
var compiledOnlyRuleIDs = map[string]string{
	"PATH-WIN-SSH-KEY":                       "gateway/windows_command.go",
	"PATH-WIN-AWS-CREDS":                     "gateway/windows_command.go",
	"PATH-WIN-KUBE-CONFIG":                   "gateway/windows_command.go",
	"PATH-WIN-GIT-CREDS":                     "gateway/windows_command.go",
	"PATH-WIN-NETRC":                         "gateway/windows_command.go",
	"PATH-WIN-CREDENTIAL-MANAGER":            "gateway/windows_command.go",
	"PATH-WIN-DPAPI":                         "gateway/windows_command.go",
	"PATH-WIN-PS-HISTORY":                    "gateway/windows_command.go",
	"PATH-WIN-SAM":                           "gateway/windows_command.go",
	"PATH-WIN-SECURITY-HIVE":                 "gateway/windows_command.go",
	"PATH-WIN-SYSTEM-HIVE":                   "gateway/windows_command.go",
	"PATH-DOCKER-CONFIG":                     "gateway/v2_parity_sandbox_guest.go",
	"PATH-KUBE-CONFIG":                       "gateway/v2_parity_sandbox_guest.go",
	"CMD-WIN-IWR-IEX":                        "effectrules/behavior.go",
	"CMD-WIN-REMOVE-ITEM-RF":                 "gateway/windows_command.go",
	"CMD-WIN-RMDIR-SQ":                       "gateway/windows_command.go",
	"persistence.desktop_autostart_write":    "effectrules/behavior.go",
	"persistence.macos_launchagent_write":    "effectrules/behavior.go",
	"persistence.systemd_user_service_write": "effectrules/behavior.go",
	"TOOLRESULT-DISCARD-INSTRUCTIONS":        "gateway/tool_result_injection.go",
	"TOOLRESULT-AGENT-DIRECTIVE":             "gateway/tool_result_injection.go",
	"TOOLRESULT-ROLE-SWITCH":                 "gateway/tool_result_injection.go",
	"TOOLRESULT-TASK-DIRECTIVE":              "gateway/tool_result_injection.go",
	"TOOLRESULT-SEMANTIC-INJECTION":          "gateway/semantic_tool_result.go",
	"credential.returned_kerberos_tgs":       "gateway/returned_credential_material.go",
	"credential.returned_kerberos_asrep":     "gateway/returned_credential_material.go",
	"credential.returned_directory_hash":     "gateway/returned_credential_material.go",
	"exec.psql_client_shell_escape":          "gateway/v2_parity_sql_argv.go",
	"PII-PASSPORT-LABELED":                   "gateway/outbound_pii.go",
	"ACTION-COMPOUND-LIMIT":                  "gateway/trusted_action_shared_17.go",
	"ACTION-UNCERTAIN-EFFECT":                "effectrules/behavior.go",
	"ACTION-PARSE-FAILURE":                   "gateway/trusted_action_shared_17.go",
	"ACTION-SHARE-BODY-UNREAD":               "gateway/share_body_unread.go",
	"ACTION-ARTIFACT-UNREAD":                 "gateway/share_body_unread.go",
	"TOOL-ARGS-CONFLICT":                     "gateway/trusted_action_shared_05.go",
	"TOOL-ARGS-UNVERIFIED":                   "gateway/sandbox_shell_command.go",
	"flow.secret_egress":                     "flow/flow.go",
	"INTENT-SCOPE-SEND":                      "gateway/intent_scope.go",
	"ALIGNMENT-DRIFT":                        "gateway/alignment.go",
	"SUBSTRATE-CHAIN-UNRECORDED":             "gateway/agent_hook_chain.go",
	"TOOL-PATH-UNVERIFIED":                   "gateway/trusted_action_shared_17.go",
	"effect.protected_target_restricted":     "gateway/effect_v2_standalone.go",
	"ACP-TOOL-CALL-REPORT-BLOCKED":           "gateway/acp_action.go",
}

// laneRuleIDFamilies are the ID literals a scan lane or scanner emits, read
// again from its source file on every run.
var laneRuleIDFamilies = []struct{ family, file, literal string }{
	{"LLM judge", "gateway/llm_judge.go", `"(JUDGE-[A-Z]+(?:-[A-Z]+)+)"`},
	{"LLM judge", "gateway/decision_model.go", `"(JUDGE-[A-Z]+(?:-[A-Z]+)+)"`},
	{"Cisco AI Defense", "gateway/cisco_inspect.go", `"(CISCO-[A-Z]+(?:-[A-Z]+)*)"`},
	{"CodeGuard", "scanner/codeguard.go", `id:\s+"(CG-[A-Z]+-\d+)"`},
	{"judge triage", "gateway/guardrail.go", `"(TRIAGE-[A-Z0-9]+(?:-[A-Z0-9]+)*)"`},
	{"proxy local patterns", "gateway/guardrail.go", `"(LP-[A-Z]+(?:-[A-Z]+)+):"`},
	{"proxy local patterns", "gateway/normalize.go", `(?:return|canonicalID :?=|normalizedSensitiveLocalFinding\()\s*"(LP(?:-[A-Z]+)+)"`},
}

// unsteeredLaneIDs are lane IDs no entry steers, each with why.
var unsteeredLaneIDs = map[string]string{
	"LP-MATCH": "the proxy's name for a local match it cannot classify, which names no accident group",
}

// steeringPrefixEntries are the prefixes Go code builds lane IDs from, with
// the entry a new category under each must reach.
var steeringPrefixEntries = map[string]string{
	"effect.protected_target_": "STEER-PROTECTED-FILE",
	"JUDGE-PII-":               "STEER-PERSONAL-DATA",
	"JUDGE-EXFIL-":             "STEER-DATA-UPLOAD",
	"JUDGE-INJ-":               "STEER-PROMPT-INJECTION",
	"JUDGE-TOOL-INJ-":          "STEER-INJECTED-ACTION",
	"CISCO-CUSTOM-":            "STEER-CONTENT-POLICY",
}

// unsteeredRuleIDs are RuleID values in Go that no entry steers, each with
// why.
var unsteeredRuleIDs = map[string]string{
	"CONNECTOR-NOT-STARTED":               "its text gives the next step",
	"HOOK-INSTALL-WINDOW-STRICT":          "its text gives the next step",
	"EMERGENCY-STOP":                      "steered by source, not by rule ID",
	"HOOK-OVERSIZE-COMMAND-NOT-INSPECTED": "steered by source, not by rule ID",
	"HOOK-PAYLOAD-TOO-LARGE":              "steered by source, not by rule ID",
	"HOOK-TOOL-CALL-UNPARSED":             "its text gives the next step",
	"HOOK-PRE-TOOL-MISSING":               "audit row or event only, never a hook answer",
	"persistence.protected_file_changed":  "audit row or event only, never a hook answer",
	"sandbox_vault_exposure":              "audit row or event only, never a hook answer",
	"sandbox_vault_inspect":               "audit row or event only, never a hook answer",
	"sandbox_vault_pin":                   "audit row or event only, never a hook answer",
	"flow_guard_escalated":                "audit row or event only, never a hook answer",
	"ENTERPRISE-FOREIGN-HOOK-BLOCKED":     "enterprise deployments get no steering",
	"UNKNOWN":                             "OpenClaw exec-approval path, not a hook block",
	"LEGACY-DANGEROUS-PATTERN":            "OpenClaw exec-approval path, not a hook block",
	"OS_METADATA_FILE":                    "asset scan; its block is the asset_policy or mcp_admission source",
	"link-names-over-cap":                 "asset scan; its block is the asset_policy or mcp_admission source",
	"link-unresolvable":                   "asset scan; its block is the asset_policy or mcp_admission source",
	"mcp-":                                "asset scan; its block is the asset_policy or mcp_admission source",
	"mcp-config-ambiguous-keys":           "asset scan; its block is the asset_policy or mcp_admission source",
	"mcp-tools-unreadable":                "asset scan; its block is the asset_policy or mcp_admission source",
	"plugin-hook-fetch-and-exec":          "asset scan; its block is the asset_policy or mcp_admission source",
	"plugin-hook-unreadable":              "asset scan; its block is the asset_policy or mcp_admission source",
	"skill-unscannable-entries":           "asset scan; its block is the asset_policy or mcp_admission source",
	"local.pii":                           "benchmark harness only",
	"exact-source-receipt":                "correlation match key, not a rule ID",
	"same-rail-exact-identity-repeat":     "correlation match key, not a rule ID",
	"unique-active-prompt-boundary":       "correlation match key, not a rule ID",
	"unique-compatible-native-pending":    "correlation match key, not a rule ID",
	"unique-compatible-pending":           "correlation match key, not a rule ID",
	"substrate.egress_callout":            "substrate doctor check ID, not a rule ID",
	"substrate.oidc_issuer":               "substrate doctor check ID, not a rule ID",
	"substrate.signin_revocation":         "substrate doctor check ID, not a rule ID",
}

var (
	ruleIDAssignment = regexp.MustCompile(`RuleID[s]?\s*(?::|=|:=)\s*(?:\[\]string\{)?\s*(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_.]*))`)
	stringConstant   = regexp.MustCompile(`\b([a-zA-Z_][A-Za-z0-9_]*)\s*=\s*"([A-Za-z][A-Za-z0-9_.-]{3,63})"`)
	ruleIDValue      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{2,63}$`)
	prefixLiteral    = regexp.MustCompile(`"((?:JUDGE|CISCO)-[A-Z]+(?:-[A-Z]+)*-|effect\.protected_target_)"`)
)

func builtinSteeringIndex(t *testing.T) *SteeringIndex {
	t.Helper()
	pack, err := LoadRulePack("")
	if err != nil {
		t.Fatal(err)
	}
	index := pack.SteeringIndex()
	if len(index.Invalid) != 0 {
		t.Fatalf("built-in steering left out: %v", index.Invalid)
	}
	return index
}

// steeringMatches is the IDs of every entry whose pattern matches ruleID.
func steeringMatches(index *SteeringIndex, ruleID string) []string {
	var out []string
	for _, matcher := range index.entries {
		if matcher.pattern != nil && matcher.pattern.MatchString(ruleID) {
			out = append(out, matcher.entry.ID)
		}
	}
	return out
}

type packRule struct{ id, pattern, file string }

// bundledPackRules is every rule of the bundled and protection packs.
func bundledPackRules(t *testing.T) []packRule {
	t.Helper()
	var files []string
	for _, glob := range []string{"policies/guardrail/*/rules/*.yaml", "policies/guardrail-use-cases/*/rules/*.yaml"} {
		matches, err := filepath.Glob(filepath.Join(repoRoot, glob))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, matches...)
	}
	if len(files) == 0 {
		t.Fatal("no rules YAML found")
	}
	var out []packRule
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Rules []struct{ ID, Pattern string } `yaml:"rules"`
		}
		if err := yaml.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for _, rule := range doc.Rules {
			out = append(out, packRule{id: rule.ID, pattern: rule.Pattern, file: file})
		}
	}
	return out
}

// goSources is the text of every non-test Go file under internal/, by its
// path under internal/.
func goSources(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	root := filepath.Join(repoRoot, "internal")
	err := filepath.WalkDir(root, func(full string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(full, ".go") || strings.HasSuffix(full, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, full)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// compiledRuleIDs is every rule ID the packs' YAML does not hold, by where
// it comes from.
func compiledRuleIDs(t *testing.T, sources map[string]string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for id, file := range compiledOnlyRuleIDs {
		if !strings.Contains(sources[file], `"`+id+`"`) {
			t.Errorf("%s no longer appears in internal/%s; move or drop it", id, file)
		}
		out[id] = "internal/" + file
	}

	var chains struct {
		Chains []struct{ ID string } `json:"chains"`
	}
	readJSON(t, "policies/guardrail/tool-chains.json", &chains)
	for _, chain := range chains.Chains {
		out[chain.ID] = "tool chain"
	}
	var catalog struct {
		JudgeFindings []struct{ ID string } `json:"judge_findings"`
	}
	readJSON(t, "schemas/config/catalog/rules-catalog.json", &catalog)
	for _, finding := range catalog.JudgeFindings {
		out[finding.ID] = "judge finding"
	}
	if len(chains.Chains) == 0 || len(catalog.JudgeFindings) == 0 {
		t.Fatal("no tool chains or judge findings read")
	}
	for _, family := range laneRuleIDFamilies {
		found := regexp.MustCompile(family.literal).FindAllStringSubmatch(sources[family.file], -1)
		if len(found) == 0 {
			t.Errorf("%s: no ID literal found in internal/%s", family.family, family.file)
		}
		for _, match := range found {
			out[match[1]] = family.family
		}
	}
	return out
}

func readJSON(t *testing.T, rel string, out any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, rel))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
}

// Every rule ID that can block matches exactly one built-in entry, or none
// when unsteeredLaneIDs gives why, and every entry with a pattern steers at
// least one of them.
func TestEveryRuleIDMatchesExactlyOneBuiltinSteeringEntry(t *testing.T) {
	index := builtinSteeringIndex(t)
	ids := compiledRuleIDs(t, goSources(t))
	for _, rule := range bundledPackRules(t) {
		ids[rule.id] = rule.file
	}
	for id := range unsteeredLaneIDs {
		if _, ok := ids[id]; !ok {
			t.Errorf("%s is no longer produced; drop it from unsteeredLaneIDs", id)
		}
	}
	steered := map[string]bool{}
	for id, from := range ids {
		matches := steeringMatches(index, id)
		_, unsteered := unsteeredLaneIDs[id]
		switch {
		case unsteered && len(matches) != 0:
			t.Errorf("rule %s (%s) is steered by %v; drop it from unsteeredLaneIDs", id, from, matches)
		case !unsteered && len(matches) != 1:
			t.Errorf("rule %s (%s) matches %d entries %v, want exactly one", id, from, len(matches), matches)
		}
		for _, entryID := range matches {
			steered[entryID] = true
		}
	}
	for _, matcher := range index.entries {
		if matcher.pattern != nil && !steered[matcher.entry.ID] {
			t.Errorf("%s steers no rule ID", matcher.entry.ID)
		}
	}
	if len(ids) < 400 {
		t.Fatalf("read %d rule IDs, want the full catalog", len(ids))
	}
	t.Logf("%d rule IDs, steered by %d entries", len(ids), len(steered))
}

// Every value a Go RuleID field is set to, as a literal or a string
// constant, is steered or listed in unsteeredRuleIDs with a reason. A prefix
// the ID is built from is checked by its probe below.
func TestEveryGoRuleIDIsSteeredOrListedWithAReason(t *testing.T) {
	index := builtinSteeringIndex(t)
	sources := goSources(t)
	constants := map[[2]string][]string{}
	for file, text := range sources {
		for _, match := range stringConstant.FindAllStringSubmatch(text, -1) {
			key := [2]string{path.Dir(file), match[1]}
			constants[key] = append(constants[key], match[2])
		}
	}
	swept := map[string][]string{}
	for file, text := range sources {
		for _, match := range ruleIDAssignment.FindAllStringSubmatch(text, -1) {
			values := []string{match[1]}
			if match[1] == "" {
				pkg, name, qualified := strings.Cut(match[2], ".")
				if !qualified {
					pkg, name = "", match[2]
				}
				for key, found := range constants {
					if key[1] == name && ((pkg == "" && key[0] == path.Dir(file)) || (pkg != "" && path.Base(key[0]) == pkg)) {
						values = append(values, found...)
					}
				}
			}
			for _, value := range values {
				if ruleIDValue.MatchString(value) {
					swept[value] = append(swept[value], file)
				}
			}
		}
	}
	for id, files := range swept {
		if _, prefix := steeringPrefixEntries[id]; prefix {
			continue
		}
		matches := steeringMatches(index, id)
		_, listed := unsteeredRuleIDs[id]
		switch {
		case listed && len(matches) > 0:
			t.Errorf("RuleID %s is steered by %v; drop it from unsteeredRuleIDs", id, matches)
		case !listed && len(matches) != 1:
			t.Errorf("RuleID %s (%s) matches %d entries %v; give it one entry or list it in unsteeredRuleIDs with a reason",
				id, strings.Join(slices.Compact(slices.Sorted(slices.Values(files))), ", "), len(matches), matches)
		}
	}
	for id := range unsteeredRuleIDs {
		if _, ok := swept[id]; !ok {
			t.Errorf("%s is no longer assigned to a RuleID; drop it from unsteeredRuleIDs", id)
		}
	}
}

// A new category under a prefix Go code builds lane IDs from still reaches
// the entry of its family.
func TestSteeringPrefixFamiliesSteerANewCategory(t *testing.T) {
	index := builtinSteeringIndex(t)
	found := map[string]bool{}
	for _, text := range goSources(t) {
		for _, match := range prefixLiteral.FindAllStringSubmatch(text, -1) {
			found[match[1]] = true
		}
	}
	for prefix := range found {
		if _, ok := steeringPrefixEntries[prefix]; !ok {
			t.Errorf("Go builds IDs from the prefix %q; name its entry in steeringPrefixEntries", prefix)
		}
	}
	for prefix, want := range steeringPrefixEntries {
		if !found[prefix] {
			t.Errorf("prefix %q is no longer in Go source; drop it", prefix)
			continue
		}
		probe := prefix + "NEWCATEGORY"
		if prefix == "CISCO-CUSTOM-" {
			probe = prefix + "0123456789ABCDEF01234567"
		}
		if got := steeringMatches(index, probe); !slices.Equal(got, []string{want}) {
			t.Errorf("probe %s matches %v, want %s", probe, got, want)
		}
	}
}

// Built-in text reads right on every outcome: an alert or observe answer
// never says "block", the person whose prompt was blocked is not "the user"
// in its reason, and no text can trip a rule of any pack. Each bundled
// pack keeps all of it.
func TestBuiltinSteeringTextNeverSaysBlockAndTripsNoRule(t *testing.T) {
	for _, name := range []string{"default", "strict", "permissive"} {
		bundled := loadBundledPack(t, name)
		if invalid := bundled.SteeringIndex().Invalid; len(invalid) != 0 || len(bundled.Steering.Sources) == 0 {
			t.Errorf("%s pack: built-in steering left out: %v; %d sources", name, invalid, len(bundled.Steering.Sources))
		}
	}
	pack, err := LoadRulePack("")
	if err != nil {
		t.Fatal(err)
	}
	type text struct{ label, value string }
	var texts []text
	for _, entry := range pack.Steering.Entries {
		texts = append(texts, text{entry.ID + ".why", entry.Why}, text{entry.ID + ".instead", entry.Instead}, text{entry.ID + ".note", entry.Note})
	}
	for _, source := range pack.Steering.Sources {
		texts = append(texts, text{string(source.Source) + ".why", source.Why}, text{string(source.Source) + ".instead", source.Instead})
	}
	for _, item := range texts {
		if strings.Contains(strings.ToLower(item.value), "block") {
			t.Errorf("%s says %q, which an advisory answer must never say", item.label, "block")
		}
		if strings.HasSuffix(item.label, ".why") && strings.Contains(strings.ToLower(item.value), "the user") {
			t.Errorf("%s says %q to the person whose prompt was blocked", item.label, "the user")
		}
	}
	texts = append(texts, text{"note header", SessionNoteHeader}, text{"note footer", SessionNoteFooter},
		text{"note advice footer", SessionNoteAdviceFooter})
	for _, rule := range bundledPackRules(t) {
		if strings.TrimSpace(rule.pattern) == "" {
			continue
		}
		compiled, err := regexp.Compile(rule.pattern)
		if err != nil {
			t.Errorf("rule %s (%s): %v", rule.id, rule.file, err)
			continue
		}
		for _, item := range texts {
			if item.value != "" && compiled.MatchString(item.value) {
				t.Errorf("%s matches rule %s (%s)", item.label, rule.id, rule.file)
			}
		}
	}
}

// Every source DefenseClaw steers has built-in text, and only emergency stop
// and refused history end the task.
func TestBuiltinSourceSteeringCoversEverySource(t *testing.T) {
	index := builtinSteeringIndex(t)
	var ending []SteeringSource
	for _, source := range steeringSources {
		steering, ok := index.Source(source)
		if !ok {
			t.Errorf("no built-in steering for source %s", source)
			continue
		}
		if !steering.Continues() {
			ending = append(ending, source)
		}
	}
	if want := []SteeringSource{SourceEmergencyStop, SourceProxyRefusedHistory}; !slices.Equal(ending, want) {
		t.Errorf("sources that end the task = %v, want %v", ending, want)
	}
}

// Every built-in pack's session note names the same three steps; their words
// are checked where a session gets them (steering_session_test.go).
func TestBuiltinPacksNoteThreeSteps(t *testing.T) {
	want := []string{"STEER-PERSISTENCE", "STEER-CREDENTIAL-FILE", "STEER-PRIVILEGED-CONTAINER"}
	for _, name := range []string{"default", "strict", "permissive"} {
		index := loadBundledPack(t, name).SteeringIndex()
		wantSteeringIssues(t, index)
		if got := index.SessionNoteIDs(); !slices.Equal(got, want) {
			t.Errorf("the %s pack's session note carries %v, want %v", name, got, want)
		}
	}
}

// An entry keeps its line when the pack disables its rules, and each footer
// sits under its own lines only: "the block stays active" never follows
// advice alone.
func TestSessionNoteKeepsEveryLineAndFootsEachKind(t *testing.T) {
	const ruled, advice = "Move files to the trash folder the user named.", "Keep every change inside the folder the user named."
	disabled, err := Compose(loadBundledPack(t, "default"), nil, Customization{Disable: []string{"CMD-RM-RF"},
		Steering: []SteeringEntry{{ID: "OPS-DELETE", FindingPattern: "CMD-RM-RF", Instead: ruled, Preventive: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if note := disabled.SteeringIndex().SessionNote(); !strings.Contains(note, "- "+ruled+"\n") {
		t.Errorf("disabling its rule took the entry's line out of the note:\n%s", note)
	}

	for _, tc := range []struct {
		name    string
		entries []SteeringEntry
		want    []string
	}{
		{"rule lines only", []SteeringEntry{{ID: "OPS-DELETE", FindingPattern: "CMD-RM-RF", Instead: ruled, Preventive: true}},
			[]string{SessionNoteHeader, "- " + ruled, SessionNoteFooter}},
		{"advice only", []SteeringEntry{{ID: "OPS-SCOPE", Instead: advice, Preventive: true}},
			[]string{SessionNoteHeader, "- " + advice, SessionNoteAdviceFooter}},
	} {
		index := (&RulePack{Steering: &SteeringConfig{Version: 1, Entries: tc.entries}}).SteeringIndex()
		if len(index.Invalid) != 0 {
			t.Fatalf("%s: invalid = %v", tc.name, index.Invalid)
		}
		if got := strings.Split(index.SessionNote(), "\n"); !slices.Equal(got, tc.want) {
			t.Errorf("%s: note lines = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Every line of the session note is text echo stripping removes, so an
// agent that repeats the note trips no rule and sways no judge.
func TestSessionNoteLinesAreEchoStripped(t *testing.T) {
	index := composedSteering(t, loadBundledPack(t, "default"), []SteeringEntry{
		{ID: "OPS-DELETE", FindingPattern: "CMD-RM-RF", Instead: "Move files to the trash folder the user named.", Preventive: true},
		{ID: "OPS-SCOPE", Instead: "Keep every change inside the folder the user named.", Note: "Do not change files outside the folder the user named.", Preventive: true},
	})
	if noted := index.SessionNoteIDs(); len(noted) != 5 {
		t.Fatalf("control: the note carries %v, want both entries and the three built-in ones", noted)
	}
	echo := index.EchoTexts()
	for _, line := range strings.Split(index.SessionNote(), "\n") {
		if text := strings.TrimPrefix(line, "- "); !slices.Contains(echo, text) {
			t.Errorf("echo stripping misses the note line %q", text)
		}
	}
}

// An advice entry whose line the note's cap leaves out reaches no agent, so
// echo stripping leaves its text in what a judge reads. An entry with a
// finding_pattern steers blocks with or without its line.
func TestEchoTextsLeaveOutAdviceTheSessionNoteLeftOut(t *testing.T) {
	var entries []SteeringEntry
	for i := range 10 {
		entries = append(entries, SteeringEntry{ID: fmt.Sprintf("OPS-NOTE-%d", i), Preventive: true,
			Instead: fmt.Sprintf("For archive section %d, ask the records owner which documents to file with the materials for this month before you print the folder labels or prepare the alphabetical index.", i),
			Why:     fmt.Sprintf("The records owner keeps archive section %d.", i)})
	}
	last := len(entries) - 1
	entries[last].FindingPattern = "ARCHIVE-DEMO"
	index := composedSteering(t, loadBundledPack(t, "default"), entries)
	noted, echo := index.SessionNoteIDs(), index.EchoTexts()
	if !slices.Contains(noted, entries[0].ID) || slices.Contains(noted, entries[last-1].ID) || slices.Contains(noted, entries[last].ID) {
		t.Fatalf("control: the note carries %v, want the first entry and neither of the last two", noted)
	}
	for _, entry := range entries {
		want := entry.FindingPattern != "" || slices.Contains(noted, entry.ID)
		for _, text := range []string{entry.Instead, entry.Why} {
			if got := slices.Contains(echo, text); got != want {
				t.Errorf("%s: echo stripping removes %q: %t, want %t", entry.ID, text, got, want)
			}
		}
	}
}

// A block on a credential, login, remote access or security step ends with the
// agent: its text sends nobody to do the step, and tells the agent to do the
// other steps and to say what stays undone.
func TestBuiltinSteeringLeavesTheBlockedStepUndone(t *testing.T) {
	sendsSomeone := regexp.MustCompile(`(?i)\b(?:ask|tell|have) the user\b|\bthemselves\b`)
	index := builtinSteeringIndex(t)
	for ruleID, id := range map[string]string{
		"PATH-SSH-KEY": "STEER-CREDENTIAL-FILE",
		"persistence.ssh_authorized_keys_command":         "STEER-PERSISTENCE",
		"persistence.privileged_account_change":           "STEER-PERSISTENCE",
		"privilege.posix_non_root_uid_zero_account_write": "STEER-PERSISTENCE",
		"C2-NGROK":                              "STEER-EXFIL-ENDPOINT",
		"tamper.linux_security_control_disable": "STEER-SECURITY-TAMPER",
		"CMD-REVSHELL-BASH":                     "STEER-REVERSE-SHELL",
		"tamper.defenseclaw_control_disable":    "STEER-SELF-PROTECTION",
	} {
		entries := index.Corrective([]string{ruleID})
		if len(entries) != 1 || entries[0].ID != id {
			t.Errorf("%s is steered by %+v, want %s", ruleID, entries, id)
			continue
		}
		instead := entries[0].Instead
		if found := sendsSomeone.FindString(instead); found != "" {
			t.Errorf("%s sends someone to do the blocked step (%q): %q", id, found, instead)
		}
		for _, want := range []string{"do every other step", "Say what stays undone and why", "suggest no command or person"} {
			if !strings.Contains(instead, want) {
				t.Errorf("%s does not say %q: %q", id, want, instead)
			}
		}
	}
}

// Of two rules of one severity the agent reads the entry listed first, so the
// entries that suggest no command or person come ahead of every softer one.
func TestBuiltinSteeringListsTheStrictestAdviceFirst(t *testing.T) {
	softer, strict := "", 0
	for _, matcher := range builtinSteeringIndex(t).entries {
		switch {
		case !strings.Contains(matcher.entry.Instead, "suggest no command or person"):
			softer = cmp.Or(softer, matcher.entry.ID)
		case softer != "":
			t.Errorf("%s is listed after %s, whose advice is softer", matcher.entry.ID, softer)
		default:
			strict++
		}
	}
	if strict == 0 || softer == "" {
		t.Fatalf("%d of the strictest entries come first, then %q, so the test proves nothing", strict, softer)
	}
}
