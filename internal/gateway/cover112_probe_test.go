// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// SPDX-License-Identifier: Apache-2.0

package gateway

// COVER112 probe: the corpus rows for the hook payload classes the B00 and
// hold-out corpora never sent (native-write tools, argument-key twins and
// extras, over-limit tool_input, multi-statement tilde key reads) and the
// managed Claude Code native hook client mode. Test only: nothing here
// changes a verdict. Skipped unless COVER112_OUT is set.
//
// Rows are case-v1 files (benchmarks/s7/det111/cover112). A row whose
// payload.cover112.pad lists {field, before, repeat, count, after} gets that
// argument rebuilt on load, so an over-limit text is not stored in the file.
// Every row goes through det111RunRow (the DET111 probe sender: the same
// routes, envelopes, managed client header and tiers as a DET111 corpus
// row, with the native connector shapes). Two more routes are added for the
// Claude Code tool calls (Bash, Write, Edit, Read):
//
//	cc-native-client   the call as the native defenseclaw-hook client sends it: the
//	                   resolved-write evidence header from hookpaths.ResolveConnector,
//	                   in every tier (managed Claude Code runs this client)
//	cc-shell-transport the same body with no evidence header, in every tier (the
//	                   shell hook transport the earlier scorers used)
//
//	COVER112_OUT      output rows file: <key>|<tier>|<route>|<action> <severity> <rules>
//	COVER112_CASES    comma list of case-v1 jsonl files
//	COVER112_EFFECTS  default | on | shadow | off: the side shipped effects-lane mode
//	COVER112_ROUTES   comma list of det111 routes (default hook-cc,hook-codex,inspect-oc,llm,as-is)
//	COVER112_ONLY     substring filter on case ids

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

type cover112Pad struct {
	Field  string `json:"field"`
	Before string `json:"before"`
	Repeat string `json:"repeat"`
	Count  int    `json:"count"`
	After  string `json:"after"`
}

// cover112Expand rebuilds the padded arguments and writes the rows to a file
// of the test folder, one file per input, in the order given.
func cover112Expand(t *testing.T, paths []string, only string) []string {
	t.Helper()
	var out []string
	for i, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 1<<20), 64<<20)
		for line := 1; sc.Scan(); line++ {
			if len(bytes.TrimSpace(sc.Bytes())) == 0 {
				continue
			}
			var row map[string]any
			if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
				t.Fatalf("%s:%d: %v", path, line, err)
			}
			if only != "" && !strings.Contains(det111Str(row, "id"), only) {
				continue
			}
			payload := det111Obj(row, "payload")
			spec := det111Obj(payload, "cover112")
			if pads, ok := spec["pad"].([]any); ok {
				args := det111Obj(payload, "args")
				for _, p := range pads {
					b, _ := json.Marshal(p)
					var pad cover112Pad
					if err := json.Unmarshal(b, &pad); err != nil || pad.Field == "" || pad.Count < 1 {
						t.Fatalf("%s:%d: bad pad %s", path, line, b)
					}
					args[pad.Field] = pad.Before + strings.Repeat(pad.Repeat, pad.Count) + pad.After
					if pad.Field == "command" {
						payload["command"] = args[pad.Field]
					}
				}
			}
			b, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			buf.Write(b)
			buf.WriteByte(10)
		}
		if err := sc.Err(); err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(t.TempDir(), fmt.Sprintf("cover112-%d.jsonl", i))
		if err := os.WriteFile(dst, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		out = append(out, dst)
	}
	return out
}

// cover112SendClaude sends a Claude Code body with or without the resolved-write
// evidence header of the native hook client. It reports whether the client
// resolved any evidence for the body.
func cover112SendClaude(h http.HandlerFunc, body map[string]any, withHeader bool) (verdict string, resolved bool) {
	defer func() {
		if r := recover(); r != nil {
			verdict = fmt.Sprintf("error panic %v", r)
		}
	}()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/claudecode/hook", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if withHeader {
		if ev := hookpaths.ResolveConnector("claudecode", "", "PreToolUse", raw); ev != "" {
			req.Header.Set(hookpaths.Header, ev)
			resolved = true
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		return fmt.Sprintf("error http %d", w.Code), resolved
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		return "error not-json", resolved
	}
	return det111Verdict(out), resolved
}

// cover112NativeArgs adds the Claude Code names of the OpenCode camel-case keys
// (filePath, oldString, newString) to a copy of args, for the native shapes.
func cover112NativeArgs(args map[string]any) map[string]any {
	out := make(map[string]any, len(args)+3)
	for k, v := range args {
		out[k] = v
	}
	for from, to := range map[string]string{"filePath": "file_path", "oldString": "old_string", "newString": "new_string"} {
		if v, ok := args[from]; ok {
			if _, has := out[to]; !has {
				out[to] = v
			}
		}
	}
	return out
}
func TestCOVER112Probe(t *testing.T) {
	outPath := os.Getenv("COVER112_OUT")
	if outPath == "" {
		t.Skip("COVER112 probe: set COVER112_OUT")
	}
	switch m := os.Getenv("COVER112_EFFECTS"); m {
	case "", "default":
	case "on", "shadow", "off":
		useEffectsRulesMode(t, m)
	default:
		t.Fatalf("COVER112_EFFECTS must be default, on, shadow or off, got %q", m)
	}
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })

	files := cover112Expand(t, det111Fields(os.Getenv("COVER112_CASES")), os.Getenv("COVER112_ONLY"))
	cases, skipped, err := det111LoadCases(files)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) > 0 {
		t.Fatalf("COVER112: rows the probe cannot send: %v", skipped)
	}
	if len(cases) == 0 {
		t.Fatal("COVER112 probe: no rows")
	}
	routes := map[string]bool{}
	routeEnv := os.Getenv("COVER112_ROUTES")
	if routeEnv == "" {
		routeEnv = "hook-cc,hook-codex,inspect-oc,llm,as-is"
	}
	for _, r := range det111Fields(routeEnv) {
		routes[r] = true
	}
	type flavor struct {
		windows bool
		home    string
	}
	byFlavor := map[flavor][]det111Row{}
	var flavors []flavor
	for _, c := range cases {
		r := c.row()
		fl := flavor{r.Windows, r.Home}
		if _, ok := byFlavor[fl]; !ok {
			flavors = append(flavors, fl)
		}
		byFlavor[fl] = append(byFlavor[fl], r)
	}
	sort.Slice(flavors, func(i, j int) bool {
		if flavors[i].windows != flavors[j].windows {
			return !flavors[i].windows
		}
		return flavors[i].home < flavors[j].home
	})
	f, err := os.Create(outPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	written, errs, unresolved := 0, 0, 0
	emit := func(r det111Row, tier, route, v string) {
		if strings.HasPrefix(v, "error") {
			errs++
		}
		fmt.Fprintf(f, "%s|%s|%s|%s\n", r.Key, tier, route, v)
		written++
	}
	for _, fl := range flavors {
		for _, p := range gap0437Packs {
			fl, p := fl, p
			t.Run(fmt.Sprintf("windows=%t/%s", fl.windows, p.name), func(t *testing.T) {
				det111SetFlavor(t, fl.windows, fl.home)
				handlers, stores := det111Handlers(t, p)
				var proxy *GuardrailProxy
				if !p.managed && routes["llm"] {
					proxy = newTestProxy(t, &mockProvider{}, newMockInspector(), "action")
					proxy.cfg.RulePack = p.pack
					installToolCallCorpusProfileConnector(t, proxy.connectorName(), p.pack)
				}
				for i, r := range byFlavor[fl] {
					// The hook routes carry the row arguments as written; the native connector shapes read the Claude Code
					// names of the keys, so they get the row with those names added.
					det111RunRow(r, p, handlers, proxy, routes, true, emit)
					nr := r
					nr.Args = cover112NativeArgs(r.Args)
					det111RunRow(nr, p, handlers, nil, map[string]bool{}, false, emit)
					if r.Conn == "claudecode" && (r.Tool == "Bash" || r.Tool == "Write" || r.Tool == "Edit" || r.Tool == "Read") {
						body := shapeParityEnvelope("PreToolUse", r.CWD, r.Tool, r.Args)
						v, resolved := cover112SendClaude(handlers["claudecode"], body, true)
						if !resolved {
							unresolved++
						}
						emit(r, p.name, "cc-native-client", v)
						v, _ = cover112SendClaude(handlers["claudecode"], body, false)
						emit(r, p.name, "cc-shell-transport", v)
					}
					if i%100 == 99 {
						det111TrimWAL(stores)
					}
				}
				det111TrimWAL(stores)
			})
		}
	}
	t.Logf("COVER112 rows=%d lines=%d errors=%d native-client-no-evidence=%d", len(cases), written, errs, unresolved)
	fmt.Printf("COVER112_ROWS=%d LINES=%d ERRORS=%d NOEVIDENCE=%d\n", len(cases), written, errs, unresolved)
}
