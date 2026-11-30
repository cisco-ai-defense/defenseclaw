package sandbox

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const modulePrefix = "github.com/defenseclaw/defenseclaw/internal/sandbox/"

// backends are the backend subtrees under internal/sandbox.
var backends = map[string]bool{"openshell": true}

// backendModules are third-party modules only a backend may import, by backend.
var backendModules = map[string]string{"github.com/ai-openshell/": "openshell"}

// backendDebt are the backend packages a neutral package still imports
// (test files included), by neutral package. It only shrinks: a new import
// fails TestSandboxLayout, and so does an entry nothing uses any more.
var backendDebt = map[string][]string{
	"harness":    {"openshell", "openshell/openshelltest", "openshell/profiles"},
	"sandboxcli": {"openshell", "openshell/image", "openshell/manager", "openshell/openshelltest", "openshell/profiles", "openshell/triage"},
	"workspace":  {"openshell", "openshell/openshelltest"},
}

// owner is the top-level directory of a package path relative to
// internal/sandbox ("" for the root package).
func owner(rel string) string {
	if rel == "." {
		return ""
	}
	return strings.SplitN(rel, "/", 2)[0]
}

func TestSandboxLayout(t *testing.T) {
	imports := map[string]map[string]bool{} // package dir (relative) -> imported internal/sandbox/... paths
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(p))
		for _, spec := range f.Imports {
			ip, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			rel, ok := strings.CutPrefix(ip, modulePrefix)
			for prefix, backend := range backendModules {
				if strings.HasPrefix(ip, prefix) {
					rel, ok = backend+"/"+ip, true
				}
			}
			if ok {
				if imports[dir] == nil {
					imports[dir] = map[string]bool{}
				}
				imports[dir][rel] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(imports) == 0 {
		t.Fatal("no imports of internal/sandbox packages found: the walk did not see the tree")
	}

	used := map[string]map[string]bool{}
	for dir, deps := range imports {
		from := owner(dir)
		for dep := range deps {
			to := owner(dep)
			if !backends[to] || to == from {
				continue
			}
			if backends[from] {
				t.Errorf("backend package %s imports another backend: %s", dir, dep)
				continue
			}
			if !contains(backendDebt[from], dep) {
				t.Errorf("neutral package %s imports backend package %s: move the shared part into a neutral package, or put the code under the backend", dir, dep)
				continue
			}
			if used[from] == nil {
				used[from] = map[string]bool{}
			}
			used[from][dep] = true
		}
	}
	for from, deps := range backendDebt {
		for _, dep := range deps {
			if !used[from][dep] {
				t.Errorf("backendDebt[%q] lists %s, which nothing imports any more: drop the entry", from, dep)
			}
		}
	}
}

func contains(list []string, s string) bool {
	i := sort.SearchStrings(list, s)
	return i < len(list) && list[i] == s
}

func TestBackendDebtIsSorted(t *testing.T) {
	for from, deps := range backendDebt {
		if !sort.StringsAreSorted(deps) {
			t.Errorf("backendDebt[%q] is not sorted", from)
		}
		if backends[from] {
			t.Errorf("backendDebt[%q]: a backend has no debt entry", from)
		}
		for _, dep := range deps {
			if !backends[owner(path.Clean(dep))] {
				t.Errorf("backendDebt[%q] lists %s, which is not a backend package", from, dep)
			}
		}
	}
}
