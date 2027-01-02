// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package codeast

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"unicode"
)

const (
	gotreesitterModule = "github.com/odvcencio/gotreesitter"
	vendoredGrammars   = "github.com/defenseclaw/defenseclaw/third_party/gotreesitter/grammars"
)

// forbiddenGrammarPackages are upstream's grammar packages: they link about
// two hundred scanners, two of them GPL-3.0 and one MPL-2.0, and register them
// at package init. third_party/gotreesitter holds the six we use.
var forbiddenGrammarPackages = []string{
	gotreesitterModule + "/grammars",
	gotreesitterModule + "/grammars/runtime",
	gotreesitterModule + "/grammars/grammar_blobs",
}

// copyleftGrammars are the GPL-3.0 and MPL-2.0 grammars of upstream's
// THIRD_PARTY_NOTICES.
var copyleftGrammars = []string{"caddy", "disassembly", "jq", "nim"}

// linkedFiles returns "package/file.go" for every Go file that target links.
func linkedFiles(t *testing.T, goos, target string) []string {
	t.Helper()
	gotool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not on PATH")
	}
	if out, err := exec.Command(gotool, "env", "GOMOD").Output(); err != nil || strings.TrimSpace(string(out)) == os.DevNull || len(strings.TrimSpace(string(out))) == 0 {
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Fatalf("go env GOMOD = %q, %v in CI", out, err)
		}
		t.Skip("no module source here for go list")
	}
	cmd := exec.Command(gotool, "list", "-deps", "-f", `{{$p := .ImportPath}}{{range .GoFiles}}{{$p}}/{{.}}{{"\n"}}{{end}}`, target)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps %s: %v", target, err)
	}
	return strings.Fields(string(out))
}

func TestNoUpstreamOrCopyleftGrammarIsLinked(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, target := range []string{"../../cmd/defenseclaw", "."} {
			t.Run(goos+"/"+target, func(t *testing.T) {
				t.Parallel()
				linked := map[string]bool{}
				for _, file := range linkedFiles(t, goos, target) {
					pkg := file[:strings.LastIndexByte(file, '/')]
					linked[pkg] = true
					if !strings.HasPrefix(file, gotreesitterModule) && !strings.HasPrefix(file, vendoredGrammars) {
						continue
					}
					for _, word := range strings.FieldsFunc(strings.ToLower(file), func(r rune) bool { return !unicode.IsLetter(r) }) {
						for _, name := range copyleftGrammars {
							if word == name {
								t.Errorf("links %s of the copyleft grammar %s", file, name)
							}
						}
					}
				}
				for _, bad := range forbiddenGrammarPackages {
					for pkg := range linked {
						if pkg == bad || strings.HasPrefix(pkg, bad+"/") {
							t.Errorf("links %s: use %s", pkg, vendoredGrammars)
						}
					}
				}
				if target == "." && (!linked[gotreesitterModule] || !linked[vendoredGrammars]) {
					t.Errorf("codeast does not link %s and %s: the check reads the wrong packages", gotreesitterModule, vendoredGrammars)
				}
			})
		}
	}
}
