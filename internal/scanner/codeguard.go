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
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
)

type CodeGuardScanner struct {
	RulesDir           string
	customRules        []rule
	customRuleProblems []error
}

// reportCustomRuleProblem records a custom rule that was skipped: its file or
// the rules directory could not be read, the YAML did not parse, or a pattern
// did not compile. Hook-time scans keep going; `scan code` turns the same
// problems into an error. A missing rules directory is not a problem.
var reportCustomRuleProblem = func(problem error) {
	fmt.Fprintf(os.Stderr, "[scan] codeguard: not loading a custom rule: %v\n", problem)
}

// CodeGuardContentScan is the fail-closed result of one in-memory CodeGuard
// evaluation. Its state is private so JSON or another package cannot claim a
// complete scan or manufacture code-owned rule provenance.
type CodeGuardContentScan struct {
	findings []Finding
	complete bool
}

// Findings returns an independent copy of the visible scan findings.
func (r CodeGuardContentScan) Findings() []Finding {
	findings := make([]Finding, len(r.findings))
	for index := range r.findings {
		findings[index] = r.findings[index]
		findings[index].Tags = append([]string(nil), r.findings[index].Tags...)
		findings[index].DataAxis = append([]string(nil), r.findings[index].DataAxis...)
		findings[index].DecisionPath = append(json.RawMessage(nil), r.findings[index].DecisionPath...)
		if r.findings[index].LineNumber != nil {
			line := *r.findings[index].LineNumber
			findings[index].LineNumber = &line
		}
		if r.findings[index].TurnID != nil {
			turn := *r.findings[index].TurnID
			findings[index].TurnID = &turn
		}
	}
	return findings
}

// Complete reports whether the in-process scanner evaluated the whole input.
func (r CodeGuardContentScan) Complete() bool {
	return r.complete
}

func NewCodeGuardScanner(rulesDir string) *CodeGuardScanner {
	if rulesDir == "" {
		home, _ := os.UserHomeDir()
		rulesDir = filepath.Join(home, ".defenseclaw", "codeguard-rules")
	}
	s := &CodeGuardScanner{RulesDir: rulesDir}
	s.customRules, s.customRuleProblems = loadCustomRules(rulesDir)
	return s
}

func (s *CodeGuardScanner) allRules() []rule {
	if len(s.customRules) == 0 {
		return builtinRules
	}
	all := make([]rule, 0, len(builtinRules)+len(s.customRules))
	all = append(all, builtinRules...)
	all = append(all, s.customRules...)
	return all
}

func (s *CodeGuardScanner) Name() string               { return "codeguard" }
func (s *CodeGuardScanner) Version() string            { return "1.0.0" }
func (s *CodeGuardScanner) SupportedTargets() []string { return []string{"code"} }

// ScanContent scans an in-memory code string against builtin + custom rules.
// The filename is used for extension-based rule filtering and finding locations.
func codeguardRuleCategory(ruleID string) string {
	parts := strings.Split(ruleID, "-")
	if len(parts) >= 2 {
		return strings.ToLower(parts[1])
	}
	return "codeguard"
}

func (s *CodeGuardScanner) ScanContent(filename, content string) []Finding {
	return s.ScanContentWithProvenance(filename, content).Findings()
}

// ScanContentWithProvenance scans an in-memory code string and retains
// private, code-owned provenance for builtin matches. Custom rules remain
// visible in Findings but never acquire builtin provenance, even if they reuse
// a builtin rule ID.
func (s *CodeGuardScanner) ScanContentWithProvenance(filename, content string) CodeGuardContentScan {
	ext := filepath.Ext(filename)
	var findings []Finding
	rules := s.allRules()
	receivers := newJSRegExpReceivers(ext)

	lines := strings.Split(content, "\n")
	for lineNum, line := range lines {
		receivers.observe(line)
		for _, r := range rules {
			if len(r.extensions) > 0 && !extMatch(ext, r.extensions) {
				continue
			}
			if r.matches(line) {
				ln := lineNum + 1
				findings = append(findings, Finding{
					ID:                  r.id,
					Severity:            r.severity,
					Title:               r.title,
					Description:         strings.TrimSpace(line),
					Location:            fmt.Sprintf("%s:%d", filename, lineNum+1),
					Remediation:         r.remediation,
					Scanner:             "codeguard",
					Tags:                []string{"codeguard"},
					RuleID:              r.id,
					Category:            codeguardRuleCategory(r.id),
					LineNumber:          &ln,
					codeGuardProvenance: r.provenance,
				})
			}
		}
	}

	return CodeGuardContentScan{findings: receivers.drop(findings), complete: true}
}

func (s *CodeGuardScanner) Scan(ctx context.Context, target string) (*ScanResult, error) {
	if err := requireScannerTargetPath(target); err != nil {
		return nil, err
	}
	start := time.Now()
	var scanErr error
	var result *ScanResult

	result = &ScanResult{
		Scanner:    s.Name(),
		Target:     target,
		Timestamp:  start,
		TargetType: InferTargetType(s.Name()),
	}

	info, err := os.Stat(target)
	if err != nil {
		scanErr = fmt.Errorf("scanner: codeguard: %w", err)
		return nil, scanErr
	}

	strict := completeScanRequired(ctx)
	if strict && len(s.customRuleProblems) > 0 {
		// A rule the operator asked for was not applied, or the rules
		// directory could not be read. Reporting the other findings, or
		// "clean", would hide that (the same rule as an unread file on
		// `scan code`). A missing rules directory is not in this list.
		return nil, fmt.Errorf("scanner: codeguard: custom rules were not loaded: %w", errors.Join(s.customRuleProblems...))
	}
	var files []string
	if info.IsDir() {
		files, err = collectCodeFiles(target, strict)
		if err != nil {
			scanErr = fmt.Errorf("scanner: codeguard: walk %s: %w", target, err)
			return nil, scanErr
		}
	} else {
		files = []string{target}
	}

	rules := s.allRules()
	for _, f := range files {
		findings, err := scanFileWithRules(f, rules)
		if err != nil {
			// An over-long line is a content limit, not an unread file.
			if strict && !errors.Is(err, bufio.ErrTooLong) {
				return nil, fmt.Errorf("scanner: codeguard: %w", incompleteScan(f, err))
			}
			continue
		}
		result.Findings = append(result.Findings, findings...)
	}

	result.Duration = time.Since(start)
	return result, nil
}

// codeExtensions are the file extensions CodeGuard scans. Shell and
// Windows script files are code: a PowerShell, batch or zsh script reads
// and writes paths like any other program (GAP-2220: a .ps1 Write with
// "Get-Content ..\temp\secrets.txt" was never scanned on the hook path).
var codeExtensions = map[string]bool{
	".py": true, ".js": true, ".ts": true, ".go": true,
	".java": true, ".rb": true, ".php": true, ".sh": true,
	".bash": true, ".zsh": true,
	".ps1": true, ".psm1": true, ".bat": true, ".cmd": true,
	".mjs": true, ".cjs": true, ".jsx": true, ".tsx": true,
	".yaml": true, ".yml": true, ".json": true, ".xml": true,
	".c": true, ".cpp": true, ".h": true, ".rs": true,
}

// IsCodeFile reports whether the given file extension is one CodeGuard
// scans. Extensions match without regard to case: Windows paths are case
// insensitive, so "Deploy.PS1" is the same script as "deploy.ps1".
func IsCodeFile(ext string) bool {
	return codeExtensions[strings.ToLower(ext)]
}

// collectCodeFiles skips an unreadable directory or entry unless strict, when
// it fails with ErrIncompleteScan.
func collectCodeFiles(root string, strict bool) ([]string, error) {
	// Avarice F-2952: a malicious skill or plugin tree can place a
	// symlink with a code-extension name pointed at a readable
	// file outside the scan root (e.g. `attacker.py -> /etc/passwd`).
	// The previous walker called codeExtensions[filepath.Ext(path)]
	// without rejecting the symlink, and scanFileWithRules then
	// opened the link target and surfaced its lines as Finding
	// descriptions. We now Lstat each entry, skip symlinks, and
	// also reject any non-regular file just in case.
	absRoot, _ := filepath.Abs(root)
	var files []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if strict {
				return incompleteScan(path, err)
			}
			return nil
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "node_modules" || base == "__pycache__" || base == ".venv" || base == "venv" {
				return filepath.SkipDir
			}
			if perr := probeDirOpen(path); perr != nil {
				if strict {
					return incompleteScan(path, perr)
				}
				return filepath.SkipDir
			}
			return nil
		}
		if !IsCodeFile(filepath.Ext(path)) {
			return nil
		}
		info, lerr := os.Lstat(path)
		if lerr != nil {
			if strict {
				return incompleteScan(path, lerr)
			}
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			// Defensive: refuse to follow symlinks during scan.
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		// Defense-in-depth: even after rejecting symlinks, ensure
		// the resolved path stays under the scan root.
		if absRoot != "" {
			abs, aerr := filepath.Abs(path)
			if aerr == nil {
				rel, rerr := filepath.Rel(absRoot, abs)
				if rerr != nil || strings.HasPrefix(rel, "..") {
					return nil
				}
			}
		}
		files = append(files, path)
		return nil
	})
	return files, err
}

type rule struct {
	id          string
	severity    Severity
	title       string
	pattern     *lazyregexp.Regexp
	remediation string
	extensions  []string
	provenance  codeGuardFindingProvenance
	// view, when set, is the part of a line the pattern reads: a built-in
	// rule drops text that only mentions what it looks for (GAP-1226,
	// GAP-1227).
	view func(line string) string
}

// matches reports whether the rule fires on line.
func (r rule) matches(line string) bool {
	if r.view != nil {
		line = r.view(line)
	}
	return r.pattern.MatchString(line)
}

// pathTraversalModuleSpecifier is the quoted module path of an import,
// require or include statement. The author wrote that path into the
// program; it is not a path built from input, so it is not a traversal.
var pathTraversalModuleSpecifier = lazyregexp.New(`^\s*(?:import|export)\b[^"'` + "`" + `]*\bfrom\s*(?:"[^"$]*"|'[^']*')|^\s*import\s*(?:"[^"$]*"|'[^']*')|\bimport\s*\(\s*(?:"[^"$]*"|'[^']*')|\b(?:require|require_relative|require_once|include|include_once)\s*\(?\s*(?:"[^"$]*"|'[^']*')|^\s*#\s*include\s*(?:"[^"$]*"|'[^']*')|@import\s+(?:url\(\s*)?(?:"[^"$]*"|'[^']*')`)

// pathTraversalProse is a "..." ellipsis that no path separator follows:
// prose ("Loading...", "days...") and an ellipsis before a string escape
// ("Loading...\n", JSON text such as Claude's own onboarding template). An
// ellipsis before "/" or "\" ("....//", "..././", "...\\") and every
// two-dot form ("..\temp", "..\notes") stay path traversal (GAP-1935).
var pathTraversalProse = lazyregexp.New(`\.{3,}(?:\\[nrt"']|[^./\\]|$)`)

// pathTraversalView is the part of a line CG-PATH-001 reads: what the code
// does with a path, not an import of a sibling module or prose (GAP-1226,
// GAP-1227).
func pathTraversalView(line string) string {
	line = pathTraversalModuleSpecifier.ReplaceAllString(line, " ")
	return pathTraversalProse.ReplaceAllString(line, " ")
}

var builtinRules = codeOwnedBuiltinRules([]rule{
	{
		id:          "CG-CRED-001",
		severity:    SeverityHigh,
		title:       "Hardcoded API key or secret",
		pattern:     hardcodedCredentialAssignment,
		remediation: "Move credentials to environment variables or a secrets manager",
		view:        hardcodedCredentialView,
	},
	{
		id:          "CG-CRED-002",
		severity:    SeverityHigh,
		title:       "AWS access key ID",
		pattern:     lazyregexp.New(`AKIA[0-9A-Z]{16}`),
		remediation: "Rotate the key and store in AWS Secrets Manager or environment variables",
	},
	{
		id:          "CG-CRED-003",
		severity:    SeverityCritical,
		title:       "Private key embedded in source",
		pattern:     lazyregexp.New(`-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`),
		remediation: "Remove the private key from source code; use a certificate store or secrets manager",
	},
	{
		id:          "CG-EXEC-001",
		severity:    SeverityHigh,
		title:       "Unsafe command execution",
		pattern:     lazyregexp.New(`(?i)(os\.system|subprocess\.call|exec\(|child_process\.exec|eval\(|system\()`),
		remediation: "Use parameterized execution or an allowlist of commands",
		extensions:  []string{".py", ".js", ".ts", ".rb", ".php"},
	},
	{
		id:          "CG-EXEC-002",
		severity:    SeverityMedium,
		title:       "Shell=True in subprocess",
		pattern:     lazyregexp.New(`subprocess\.\w+\(.*shell\s*=\s*True`),
		remediation: "Avoid shell=True; pass arguments as a list",
		extensions:  []string{".py"},
	},
	{
		id:          "CG-NET-001",
		severity:    SeverityMedium,
		title:       "Outbound HTTP request to variable URL",
		pattern:     lazyregexp.New(`(?i)(requests\.(get|post|put|delete)|urllib\.request\.urlopen|fetch\(|http\.Get)\s*\(`),
		remediation: "Validate and allowlist outbound URLs",
		extensions:  []string{".py", ".js", ".ts", ".go"},
	},
	{
		id:          "CG-DESER-001",
		severity:    SeverityHigh,
		title:       "Unsafe deserialization (pickle/yaml.load)",
		pattern:     lazyregexp.New(`(?i)(pickle\.loads?|yaml\.load\(|yaml\.unsafe_load)`),
		remediation: "Use yaml.safe_load or json for deserialization; never unpickle untrusted data",
		extensions:  []string{".py"},
	},
	{
		id:          "CG-SQL-001",
		severity:    SeverityHigh,
		title:       "Potential SQL injection (string formatting in query)",
		pattern:     lazyregexp.New(`(?i)(execute|cursor\.execute|query)\s*\(\s*(f["']|["'].*%s|["'].*\+)`),
		remediation: "Use parameterized queries with bind variables",
		extensions:  []string{".py", ".js", ".ts", ".rb", ".php", ".java"},
	},
	{
		id:          "CG-CRYPTO-001",
		severity:    SeverityMedium,
		title:       "Weak cryptographic algorithm (MD5/SHA1)",
		pattern:     lazyregexp.New(`(?i)(hashlib\.md5|hashlib\.sha1|MD5\.Create|SHA1\.Create|crypto\.createHash\(['"]md5|crypto\.createHash\(['"]sha1)`),
		remediation: "Use SHA-256 or stronger; see codeguard-0-additional-cryptography",
		extensions:  []string{".py", ".js", ".ts", ".java", ".go", ".rb"},
	},
	{
		id:          "CG-PATH-001",
		severity:    SeverityMedium,
		title:       "Potential path traversal",
		pattern:     lazyregexp.New(`(?i)(\.\.\/|\.\.\\|path\.join\(.*\.\.|os\.path\.join\(.*\.\.|filepath\.Join\(.*\.\.)`),
		remediation: "Canonicalize paths and validate against an allowed root directory",
		view:        pathTraversalView,
	},
})

func codeOwnedBuiltinRules(rules []rule) []rule {
	for i := range rules {
		rules[i].provenance = codeGuardFindingProvenance{builtinRuleID: rules[i].id}
	}
	return rules
}

func scanFileWithRules(path string, rules []rule) ([]Finding, error) {
	// Avarice F-2952 (defense-in-depth): re-check that path is not
	// a symlink before opening it. The collectCodeFiles walker
	// already rejects symlinks, but this entry point can also be
	// called with a single-file target by Scan().
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("codeguard: refusing to scan symlink %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	ext := filepath.Ext(path)
	var findings []Finding

	sc := bufio.NewScanner(f)
	// Avarice F-2953: bufio.Scanner's default token size (64 KiB)
	// makes a single oversized line stop scanning and silently
	// hide every subsequent line from CodeGuard. Generated code
	// can use that to suppress findings — place an oversized
	// line BEFORE the real payload and the rest of the file is
	// scanner-invisible. Raise the buffer to 8 MiB which is well
	// above any realistic source-line length.
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	receivers := newJSRegExpReceivers(ext)
	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := sc.Text()
		receivers.observe(line)

		for _, r := range rules {
			if len(r.extensions) > 0 && !extMatch(ext, r.extensions) {
				continue
			}
			if r.matches(line) {
				ln := lineNum
				findings = append(findings, Finding{
					ID:                  r.id,
					Severity:            r.severity,
					Title:               r.title,
					Description:         strings.TrimSpace(line),
					Location:            fmt.Sprintf("%s:%d", path, lineNum),
					Remediation:         r.remediation,
					Scanner:             "codeguard",
					Tags:                []string{"codeguard"},
					RuleID:              r.id,
					Category:            codeguardRuleCategory(r.id),
					LineNumber:          &ln,
					codeGuardProvenance: r.provenance,
				})
			}
		}
	}

	return receivers.drop(findings), sc.Err()
}

// RuleMeta exposes rule metadata for skill generation without leaking the
// compiled regexp.
type RuleMeta struct {
	ID          string
	Severity    Severity
	Title       string
	Remediation string
	Extensions  []string
}

// BuiltinRulesMeta returns metadata for all builtin CodeGuard rules.
func BuiltinRulesMeta() []RuleMeta {
	out := make([]RuleMeta, len(builtinRules))
	for i, r := range builtinRules {
		out[i] = RuleMeta{
			ID:          r.id,
			Severity:    r.severity,
			Title:       r.title,
			Remediation: r.remediation,
			Extensions:  r.extensions,
		}
	}
	return out
}

// customRuleYAML is the schema for a custom CodeGuard rule file.
type customRuleFileYAML struct {
	Version int              `yaml:"version"`
	Rules   []customRuleYAML `yaml:"rules"`
}

type customRuleYAML struct {
	ID          string   `yaml:"id"`
	Severity    string   `yaml:"severity"`
	Title       string   `yaml:"title"`
	Pattern     string   `yaml:"pattern"`
	Remediation string   `yaml:"remediation"`
	Extensions  []string `yaml:"extensions"`
}

// customRulesCache keeps the compiled custom rules of a rules folder for as
// long as its rule files keep their names and their bytes. The gateway builds
// a CodeGuard scanner for every write it inspects, and each one parsed and
// compiled every custom rule file again (#1384); the files are still read on
// every call (cheap), so an edited, replaced or relinked rule file is
// compiled anew, and the rules a call is checked against are the same either
// way. An unreadable rule file is part of that content: the skip is reported
// once, and a later successful read compiles the file. A missing directory is
// not cached as a failure.
var customRulesCache sync.Map // dir -> customRulesEntry

// customRulesReportMu makes the check, report and store in cacheCustomRules one step.
// It also guards customRulesReported.
var customRulesReportMu sync.Mutex

// customRulesReported records the rules-directory contents whose problems were
// already printed. The cache keeps only the last one stored, and a load that
// started before an edit can finish after a load of the edited files.
var customRulesReported = map[customRulesReport]bool{}

type customRulesReport struct {
	dir    string
	digest [sha256.Size]byte
}

type customRulesEntry struct {
	digest   [sha256.Size]byte
	rules    []rule
	problems []error
}

type customRuleFile struct {
	name string
	data []byte
}

func loadCustomRules(dir string) ([]rule, []error) {
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		// No folder yet is the default: there are no custom rules. Any other
		// failure hides rules the operator asked for, same as a broken file.
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return cacheCustomRules(dir, unreadableRulesDirectoryDigest(err), nil, []error{
			fmt.Errorf("%s: %w", dir, err),
		})
	}
	sum := sha256.New()
	var files []customRuleFile
	var unread []error
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			unread = append(unread, fmt.Errorf("%s: %w", e.Name(), err))
			fmt.Fprintf(sum, "unread:%d:%s:%s\n", len(e.Name()), e.Name(), err.Error())
			continue
		}
		fmt.Fprintf(sum, "%d:%s:%d:", len(e.Name()), e.Name(), len(data))
		sum.Write(data)
		files = append(files, customRuleFile{name: e.Name(), data: data})
	}
	var digest [sha256.Size]byte
	copy(digest[:], sum.Sum(nil))
	if cached, ok := customRulesCache.Load(dir); ok && cached.(customRulesEntry).digest == digest {
		entry := cached.(customRulesEntry)
		return entry.rules, entry.problems
	}
	rules, problems := compileCustomRules(files)
	return cacheCustomRules(dir, digest, rules, append(unread, problems...))
}

// cacheCustomRules reports each problem once, then returns that outcome for
// every later scan of the same rules-directory content. Hook-time scans build
// a scanner on every write; repeating the line would flood stderr.
func cacheCustomRules(dir string, digest [sha256.Size]byte, rules []rule, problems []error) ([]rule, []error) {
	// Concurrent hook scans can miss the cache together; only one may report.
	customRulesReportMu.Lock()
	defer customRulesReportMu.Unlock()
	if cached, ok := customRulesCache.Load(dir); ok && cached.(customRulesEntry).digest == digest {
		entry := cached.(customRulesEntry)
		return entry.rules, entry.problems
	}
	if key := (customRulesReport{dir, digest}); len(problems) > 0 && !customRulesReported[key] {
		customRulesReported[key] = true
		for _, problem := range problems {
			reportCustomRuleProblem(problem)
		}
	}
	customRulesCache.Store(dir, customRulesEntry{digest: digest, rules: rules, problems: problems})
	return rules, problems
}

func unreadableRulesDirectoryDigest(err error) [sha256.Size]byte {
	return sha256.Sum256([]byte("unreadable-rules-dir\n" + err.Error()))
}

// compileCustomRules parses and compiles the custom rule files read from a
// rules folder, in folder order.
func compileCustomRules(files []customRuleFile) ([]rule, []error) {
	var custom []rule
	var problems []error
	for _, file := range files {
		var rf customRuleFileYAML
		decoder := yaml.NewDecoder(bytes.NewReader(file.data))
		// io.EOF here is a file with no YAML in it: no rules, not a broken file.
		if err := decoder.Decode(&rf); err != nil && !errors.Is(err, io.EOF) {
			problems = append(problems, fmt.Errorf("%s: %w", file.name, err))
			continue
		}
		// Only the first document is loaded. Anything after it is reported, and
		// the rules already read still apply to a best-effort scan.
		if err := decoder.Decode(new(yaml.Node)); err == nil {
			problems = append(problems, fmt.Errorf("%s: more than one YAML document", file.name))
		} else if !errors.Is(err, io.EOF) {
			problems = append(problems, fmt.Errorf("%s: %w", file.name, err))
		}
		for _, cr := range rf.Rules {
			// An empty pattern compiles and matches every line, which is what a
			// rule with a missing or misspelled "pattern" key would get.
			compiled, err := regexp.Compile(cr.Pattern)
			if cr.Pattern == "" {
				err = errors.New("empty pattern")
			}
			if err != nil {
				id := strings.TrimSpace(cr.ID)
				if id == "" {
					id = "(no id)"
				}
				problems = append(problems, fmt.Errorf("%s: rule %s: %w", file.name, id, err))
				continue
			}
			sev := parseSeverity(cr.Severity)
			custom = append(custom, rule{
				id:          cr.ID,
				severity:    sev,
				title:       cr.Title,
				pattern:     lazyregexp.Of(compiled),
				remediation: cr.Remediation,
				extensions:  cr.Extensions,
			})
		}
	}
	return custom, problems
}

func parseSeverity(s string) Severity {
	switch strings.ToLower(s) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium":
		return SeverityMedium
	case "low":
		return SeverityLow
	default:
		return SeverityMedium
	}
}

func extMatch(ext string, exts []string) bool {
	for _, e := range exts {
		if ext == e {
			return true
		}
	}
	return false
}
