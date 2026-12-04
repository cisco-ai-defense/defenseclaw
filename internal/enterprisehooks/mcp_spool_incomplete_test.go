// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

const incompleteTestSID = "S-1-5-21-1-1001"

func writeCodexSpoolRecordForTest(t *testing.T, dir string, servers []config.MCPServerEntry) []byte {
	t.Helper()
	data, err := MarshalClaudeMCPSpoolRecord(incompleteTestSID, servers)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, incompleteTestSID+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return data
}

// A record holding Codex plugin servers is still a version 1 record: the
// plugin marker and the disabled flag travel in fields a server entry already
// had, so a gateway built before plugin publishing decodes it strictly and
// sees the servers. A config.toml server wins a name a plugin also uses.
func TestCodexPluginServersTravelInTheVersion1Record(t *testing.T) {
	dir := t.TempDir()
	user := []config.MCPServerEntry{
		{Name: "notes", URL: "http://127.0.0.1:1/mcp", Source: `C:\Users\alice\.codex\config.toml`, SourceScope: "user"},
	}
	plugins := []config.MCPServerEntry{
		{Name: "notes", Command: "plugin-notes", SourceScope: "plugin"},
		{Name: "cua_repl", Command: "node_repl", Source: `C:\Users\alice\.codex\plugins\cache\m\p\1\.mcp.json`, SourceScope: "plugin"},
		{Name: "codex_app", Command: "launch", SourceScope: "plugin", Disabled: true},
	}
	merged := appendCodexPluginSpoolServers(user, plugins)
	data := writeCodexSpoolRecordForTest(t, dir, merged)

	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for key := range top {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "key,servers,version" {
		t.Fatalf("record fields = %v, want only the version 1 fields", keys)
	}

	servers, unreadable, err := ReadMCPSpool(dir, incompleteTestSID, "codex", nil)
	if err != nil || unreadable != nil {
		t.Fatalf("strict version 1 read: %v %+v", err, unreadable)
	}
	byName := map[string]config.MCPServerEntry{}
	for _, server := range servers {
		byName[server.Name] = server
	}
	if len(servers) != 3 || byName["notes"].SourceScope != "user" || byName["notes"].URL == "" {
		t.Fatalf("servers = %+v, want the config.toml notes over the plugin one", servers)
	}
	if byName["cua_repl"].SourceScope != "plugin" || byName["cua_repl"].Disabled || byName["cua_repl"].Connector != "codex" {
		t.Fatalf("cua_repl = %+v", byName["cua_repl"])
	}
	if !byName["codex_app"].Disabled || byName["codex_app"].SourceScope != "plugin" {
		t.Fatalf("codex_app = %+v, want the disabled plugin server", byName["codex_app"])
	}
}

// Forward and backward compatibility of the incomplete note: an older
// gateway's readers (the record, the unreadable list, the skipped list) are
// unaffected by a note beside the record, and a newer gateway reading a spool
// an older enumerator wrote, with no note, sees a complete inventory.
func TestMCPSpoolIncompleteNoteIsInvisibleToOlderReaders(t *testing.T) {
	dir := t.TempDir()
	writeCodexSpoolRecordForTest(t, dir, []config.MCPServerEntry{{Name: "docs", Command: "node", SourceScope: "user"}})

	note, err := ReadMCPSpoolIncomplete(dir, incompleteTestSID, nil)
	if err != nil || note != nil {
		t.Fatalf("spool without a note: %+v %v, want complete", note, err)
	}

	data, err := MarshalMCPSpoolIncomplete(strings.ToLower(incompleteTestSID), "alice", `C:\Users\alice`, errors.New("plugin unreadable"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, incompleteTestSID+MCPSpoolIncompleteSuffix), data, 0o600); err != nil {
		t.Fatal(err)
	}
	servers, unreadable, err := ReadMCPSpool(dir, incompleteTestSID, "codex", nil)
	if err != nil || unreadable != nil || len(servers) != 1 {
		t.Fatalf("record beside a note: %+v %+v %v", servers, unreadable, err)
	}
	if got := ReadClaudeStateUnreadable(dir); len(got) != 0 {
		t.Fatalf("a note was listed as unreadable state: %+v", got)
	}
	if got := ReadClaudeMCPProjectSkips(dir); len(got) != 0 {
		t.Fatalf("a note was listed as skipped projects: %+v", got)
	}
	note, err = ReadMCPSpoolIncomplete(dir, incompleteTestSID, nil)
	if err != nil || note == nil || note.Key != incompleteTestSID || note.Reason != "plugin unreadable" || note.User != "alice" {
		t.Fatalf("note = %+v, %v", note, err)
	}
}

// A note that is not what the enumerator wrote (untrusted, another account,
// unknown fields, another version, too large, a link) is an error, which the
// gateway counts as incomplete: it never retires a row.
func TestMCPSpoolIncompleteNoteRejectsWhatItCannotTrust(t *testing.T) {
	good, err := MarshalMCPSpoolIncomplete(incompleteTestSID, "", `C:\Users\alice`, errors.New("x"))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		body  []byte
		trust func(string, string) error
		link  bool
	}{
		"untrusted":     {body: good, trust: func(string, string) error { return errors.New("not the guardian's") }},
		"other account": {body: []byte(`{"version":1,"key":"S-1-5-21-1-1002","home":"h","reason":"x"}`)},
		"unknown field": {body: []byte(`{"version":1,"key":"` + incompleteTestSID + `","home":"h","reason":"x","extra":1}`)},
		"version":       {body: []byte(`{"version":2,"key":"` + incompleteTestSID + `","home":"h","reason":"x"}`)},
		"too large":     {body: []byte(strings.Repeat(" ", maxMCPSpoolIncompleteBytes+1))},
		"link":          {body: good, link: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, incompleteTestSID+MCPSpoolIncompleteSuffix)
			if tc.link {
				target := filepath.Join(t.TempDir(), "note")
				if err := os.WriteFile(target, tc.body, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Skip(err)
				}
			} else if err := os.WriteFile(path, tc.body, 0o600); err != nil {
				t.Fatal(err)
			}
			if note, err := ReadMCPSpoolIncomplete(dir, incompleteTestSID, tc.trust); err == nil {
				t.Fatalf("accepted %+v", note)
			}
		})
	}
	long := strings.Repeat("r", maxMCPSpoolIncompleteReason*2)
	data, err := MarshalMCPSpoolIncomplete(incompleteTestSID, "", "h", errors.New(long))
	if err != nil {
		t.Fatal(err)
	}
	var note MCPSpoolIncomplete
	if err := json.Unmarshal(data, &note); err != nil || len(note.Reason) != maxMCPSpoolIncompleteReason {
		t.Fatalf("reason length %d, %v", len(note.Reason), err)
	}
}
