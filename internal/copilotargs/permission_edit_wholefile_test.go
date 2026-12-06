// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package copilotargs

import (
	"encoding/json"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2382. Copilot CLI 1.0.109 and later writes
// "copilot:whole-file-v1" between the +++ header and the hunk of a whole-file
// diff (a create, or a replace of a whole file). It is read once, there; the
// proofs of the diff (one file, headers equal to file_path, exact hunk counts,
// a create has no removed line) hold as before.
func TestPermissionEditArgsReadsTheWholeFileMarker(t *testing.T) {
	const path = "/home/alice/project/notes.txt"
	create := "\ndiff --git a" + path + " b" + path + "\ncreate file mode 100644\nindex 0000000..0000000\n--- a/dev/null\n+++ b" + path +
		"\ncopilot:whole-file-v1\n@@ -1,0 +1,2 @@\n+one\n+two\n\n"
	replace := "\ndiff --git a" + path + " b" + path + "\nindex 0000000..0000000 100644\n--- a" + path + "\n+++ b" + path +
		"\ncopilot:whole-file-v1\n@@ -1,1 +1,1 @@\n-old\n+new\n"
	for _, tc := range []struct {
		name, diff string
		valid      bool
	}{
		{"create", create, true},
		{"whole-file replace", replace, true},
		{"marker twice", strings.Replace(create, "copilot:whole-file-v1\n", "copilot:whole-file-v1\ncopilot:whole-file-v1\n", 1), false},
		{"unknown version", strings.Replace(create, "whole-file-v1", "whole-file-v2", 1), false},
		{"marker after the hunk header", strings.Replace(create, "copilot:whole-file-v1\n@@ -1,0 +1,2 @@\n", "@@ -1,0 +1,2 @@\ncopilot:whole-file-v1\n", 1), false},
		{"marker before the headers", strings.Replace(create, "--- a/dev/null\n+++ b"+path+"\ncopilot:whole-file-v1\n", "copilot:whole-file-v1\n--- a/dev/null\n+++ b"+path+"\n", 1), false},
		{"marker with another file's header", strings.Replace(create, "+++ b"+path, "+++ b/home/alice/project/other.txt", 1), false},
		{"marker beside another line", strings.Replace(create, "copilot:whole-file-v1\n", "copilot:whole-file-v1\nsome other line\n", 1), false},
		{"marker with a removed line in a create", strings.Replace(create, "@@ -1,0 +1,2 @@\n+one\n+two\n", "@@ -1,1 +1,1 @@\n-one\n+two\n", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := PermissionEditArgs("edit", map[string]any{"file_path": path, "diff": tc.diff})
			if (len(got) > 0) != tc.valid {
				t.Fatalf("projected=%s, valid=%t", got, tc.valid)
			}
			if !tc.valid {
				return
			}
			var args map[string]string
			if err := json.Unmarshal(got, &args); err != nil {
				t.Fatal(err)
			}
			want := map[string]string{"path": path, "old_str": "", "new_str": "one\ntwo"}
			if tc.name == "whole-file replace" {
				want = map[string]string{"path": path, "old_str": "old", "new_str": "new"}
			}
			for key, value := range want {
				if args[key] != value {
					t.Errorf("%s = %q, want %q", key, args[key], value)
				}
			}
		})
	}
}
