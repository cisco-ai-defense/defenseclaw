// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package grammars

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path"
	"strings"
	"testing"

	"github.com/odvcencio/gotreesitter"
)

var loadedAtStart int64

func TestMain(m *testing.M) {
	loadedAtStart = LoadedCount()
	os.Exit(m.Run())
}

var languages = []struct {
	name, sha256 string
	blob         *[]byte
	load         func() (*gotreesitter.Language, error)
	snippet      string
}{
	{"python", "cde4a67dc6af6e1232dbbd1eab8618478d1d73727020e8a8002542390a452d37", &pythonBlob, Python,
		"def f(a, *b):\n    if a:\n        return f\"{a!r} {b}\"\n\nprint(f(1))\n"},
	{"javascript", "6706f93890f24d8ea90d6a140df5dde29c02ec8a3213bae16e8cc4df37e33ee0", &javascriptBlob, JavaScript,
		"const f = async (a) => `${a?.b} c`\nlet x = a ? /b+/g : <i>t</i>\n"},
	{"typescript", "3e0f81584b60292daf0687cd54eefc50146a28a5bf7d3f1cc2c537d683c5c53e", &typescriptBlob, TypeScript,
		"interface A<T> { b?: T }\nconst f = <T,>(a: A<T>): string => `${a.b}`\n"},
	{"tsx", "4642dc6a95190584d30ef1928c8dc8b2d72f1b025ef2acaa846090e2b951f42b", &tsxBlob, TSX,
		"const A = (p: { t: string }) => <b id=\"x\">{p.t} text</b>\n"},
	{"ruby", "9f1dc301142506249e7ac340372671f1d5e9ae76b7d378fc049635259bf8fc7f", &rubyBlob, Ruby,
		"def f(a)\n  puts <<~T\n    #{a} text\n  T\nend\nf %w[a b] if a =~ /x/\n"},
	{"perl", "86d67a0890101c16ea75282116915d7fa983272d4c872f404d9fc87ecd3fdea2", &perlBlob, Perl,
		"my %h = (a => 1);\nprint \"$_ $h{$_}\\n\" for sort keys %h;\nprint <<E if $h{a} =~ m{1};\ntext\nE\n"},
}

func TestNothingLoadsBeforeTheFirstCall(t *testing.T) {
	if loadedAtStart != 0 {
		t.Fatalf("%d grammars were loaded before a Language call", loadedAtStart)
	}
}

// The Go runtime traces every package that does work at init. Neither
// package here may be one: the gateway pays for it at every start.
func TestPackagesHaveNoInit(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), "GODEBUG=inittrace=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	traced := false
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "init ") {
			continue
		}
		traced = true
		if strings.Contains(line, "third_party/gotreesitter/grammars/internal") {
			t.Errorf("work at package init: %s", line)
		}
	}
	if !traced {
		t.Fatalf("no init trace:\n%s", out)
	}
}

func TestBlobsAreTheUpstreamBlobs(t *testing.T) {
	entries, err := os.ReadDir("blobs")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(languages) {
		t.Errorf("%d files in blobs, want %d", len(entries), len(languages))
	}
	for _, l := range languages {
		onDisk, err := os.ReadFile(path.Join("blobs", l.name+".bin"))
		if err != nil {
			t.Fatal(err)
		}
		for where, data := range map[string][]byte{"blobs/": onDisk, "embedded ": *l.blob} {
			sum := sha256.Sum256(data)
			if got := hex.EncodeToString(sum[:]); got != l.sha256 {
				t.Errorf("%s%s.bin: SHA-256 %s, want %s", where, l.name, got, l.sha256)
			}
		}
	}
}

func TestLanguagesLoadCompleteAndParse(t *testing.T) {
	for _, l := range languages {
		t.Run(l.name, func(t *testing.T) {
			lang, err := l.load()
			if err != nil {
				t.Fatal(err)
			}
			if lang.ExternalScanner == nil {
				t.Error("no external scanner")
			}
			if len(lang.ExternalLexStates) == 0 {
				t.Error("no external lex states")
			}
			if (l.name == "python" || l.name == "javascript") && len(lang.ReservedWords) == 0 {
				t.Error("no reserved words")
			}
			before := LoadedCount()
			if again, _ := l.load(); again != lang || LoadedCount() != before {
				t.Error("a second call loaded the grammar again")
			}
			tree, err := gotreesitter.NewParser(lang).Parse([]byte(l.snippet))
			if err != nil {
				t.Fatal(err)
			}
			defer tree.Release()
			if root := tree.RootNode(); root.HasErrorOrMissing() || tree.ParseStopReason() != gotreesitter.ParseStopAccepted {
				t.Errorf("stop %s, tree %s", tree.ParseStopReason(), root.SExpr(lang))
			}
		})
	}
	if got := LoadedCount(); got != int64(len(languages)) {
		t.Errorf("LoadedCount = %d, want %d", got, len(languages))
	}
}

// The certified core serves a grammar only when the blob, scanner type and
// configuration all match its certificate; otherwise the parse silently uses
// the older engine, which builds other trees for some programs. A tree of the
// core reports one allocated public node, its root; the older engine reports
// every node, or none on its forest route.
func TestTheCertifiedCoreServesEveryGrammar(t *testing.T) {
	for _, l := range languages {
		lang, err := l.load()
		if err != nil {
			t.Fatal(err)
		}
		nodes := func(older bool) int {
			p := gotreesitter.NewParser(lang)
			if older {
				p.SetAdmissionCandidateRoute(false)
			}
			tree, err := p.Parse([]byte(l.snippet))
			if err != nil {
				t.Fatal(err)
			}
			defer tree.Release()
			return tree.ParseRuntime().NodesAllocated
		}
		if core, older := nodes(false), nodes(true); core != 1 || older == 1 {
			t.Errorf("%s: %d nodes by default and %d with the older engine: the core does not serve this grammar", l.name, core, older)
		}
	}
}
