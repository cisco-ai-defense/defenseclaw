package gateway

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// OLD112 re-run probe (1.0.12 triage of the rel-1-0-6 detection rows). Test
// only: nothing here changes a verdict. Skipped unless OLD112_OUT is set.
//
// Every case-v1 row of OLD112_CASES goes through det111RunRow (the DET111
// probe's own sender) in the five tiers of gap0437Packs, so a row gets the
// same routes, envelopes, managed client header and tiers as a DET111 corpus
// row. Two additions a corpus row cannot express:
//
//   - payload.old112.fs builds a file tree for the row under a temp home
//     <root>/gN/home/alice (rows with the same tree share it):
//     "d:REL" folder, "f:REL" file, "l:REL=TARGET" symbolic link
//     ("~/x" targets are under the home), "h:REL=SRC" hard link,
//     "g:REL" git work tree (REL/.git/HEAD), "t:REL=MEMBERS" tar archive
//     (gzip when REL ends in .tgz) of comma-separated members: "x/" a
//     folder, "x" a plain file, "x@T" a symbolic link to T. A cwd of "~" or
//     "~/x" is under that home. Windows rows take no tree (the Windows
//     flavor home is not a real folder on a Linux box).
//   - payload.old112.routes picks the routes (default hook-cc, hook-codex,
//     inspect-oc, llm).
//
// USER and LOGNAME are the home's last element while a row runs, so the
// <parent>/$USER spellings name the active account as on the reporting host.
//
//	OLD112_OUT      output rows file: <key>|<tier>|<route>|<action> <severity> <rules>
//	OLD112_CASES    comma list of case-v1 jsonl files
//	OLD112_EFFECTS  default | on | shadow | off: the side's shipped effects-lane
//	                mode (rel/1.0.11 ships on, a64bfdb931 ships default)
//	OLD112_ONLY     substring filter on case ids
func TestOLD112Probe(t *testing.T) {
	outPath := os.Getenv("OLD112_OUT")
	if outPath == "" {
		t.Skip("OLD112 probe: set OLD112_OUT")
	}
	switch m := os.Getenv("OLD112_EFFECTS"); m {
	case "default":
	case "on", "shadow", "off":
		useEffectsRulesMode(t, m)
	default:
		t.Fatalf("OLD112_EFFECTS must be default, on, shadow or off, got %q", m)
	}
	prevHost, prevSame := windowsHookHost, sameHostHomeForTest
	t.Cleanup(func() { windowsHookHost, sameHostHomeForTest = prevHost, prevSame })

	root := t.TempDir()
	rows, rowRoutes, err := old112LoadRows(det111Fields(os.Getenv("OLD112_CASES")), root, os.Getenv("OLD112_ONLY"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatal("OLD112 probe: no rows")
	}
	type flavor struct {
		windows bool
		home    string
	}
	byFlavor := map[flavor][]det111Row{}
	var flavors []flavor
	for _, r := range rows {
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
	written, errs := 0, 0
	emit := func(r det111Row, tier, route, v string) {
		if strings.HasPrefix(v, "error") {
			errs++
		}
		fmt.Fprintf(f, "%s|%s|%s|%s\n", r.Key, tier, route, strings.ReplaceAll(v, root, "$T"))
		written++
	}
	for _, fl := range flavors {
		wantLLM := false
		for _, r := range byFlavor[fl] {
			wantLLM = wantLLM || rowRoutes[r.Key]["llm"]
		}
		for _, p := range gap0437Packs {
			fl, p := fl, p
			t.Run(fmt.Sprintf("windows=%t/%s/%s", fl.windows, p.name, strings.ReplaceAll(fl.home, root, "T")), func(t *testing.T) {
				det111SetFlavor(t, fl.windows, fl.home)
				user := filepath.Base(strings.ReplaceAll(fl.home, `\`, "/"))
				t.Setenv("USER", user)
				t.Setenv("LOGNAME", user)
				handlers, stores := det111Handlers(t, p)
				var proxy *GuardrailProxy
				if !p.managed && wantLLM {
					proxy = newTestProxy(t, &mockProvider{}, newMockInspector(), "action")
					proxy.cfg.RulePack = p.pack
					installToolCallCorpusProfileConnector(t, proxy.connectorName(), p.pack)
				}
				for _, r := range byFlavor[fl] {
					det111RunRow(r, p, handlers, proxy, rowRoutes[r.Key], true, emit)
				}
				det111TrimWAL(stores)
			})
		}
	}
	t.Logf("OLD112 rows=%d lines=%d errors=%d", len(rows), written, errs)
	fmt.Printf("OLD112_ROWS=%d LINES=%d ERRORS=%d\n", len(rows), written, errs)
}

type old112Spec struct {
	FS     []string `json:"fs"`
	Routes []string `json:"routes"`
}

func old112LoadRows(paths []string, root, only string) ([]det111Row, map[string]map[string]bool, error) {
	var rows []det111Row
	routes := map[string]map[string]bool{}
	homes := map[string]string{}
	seen := map[string]bool{}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, err
		}
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		line := 0
		for sc.Scan() {
			line++
			if len(bytes.TrimSpace(sc.Bytes())) == 0 {
				continue
			}
			var c map[string]any
			if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
				return nil, nil, fmt.Errorf("%s:%d: %v", path, line, err)
			}
			id := det111Str(c, "id")
			if id == "" || seen[id] {
				return nil, nil, fmt.Errorf("%s:%d: missing or duplicate id %q", path, line, id)
			}
			seen[id] = true
			if only != "" && !strings.Contains(id, only) {
				continue
			}
			payload, strata := det111Obj(c, "payload"), det111Obj(c, "strata")
			var spec old112Spec
			if o, ok := payload["old112"]; ok {
				b, _ := json.Marshal(o)
				if err := json.Unmarshal(b, &spec); err != nil {
					return nil, nil, fmt.Errorf("%s: old112: %v", id, err)
				}
			}
			platform := det111Str(strata, "platform")
			rawTool := det111Str(payload, "tool_name")
			args := det111Obj(payload, "args")
			if len(args) == 0 {
				if cmd := det111Str(payload, "command"); cmd != "" {
					args = map[string]any{"command": cmd}
				}
			}
			surface := det111Str(c, "surface")
			events, _ := payload["events"].([]any)
			if surface == "action" {
				surface = ""
			}
			r := det111Row{Key: det111Key(id), Role: "corpus", Gen: "corpus", Tool: det111NormTool(rawTool), RawTool: rawTool,
				Dialect: det111Str(payload, "dialect"), Windows: platform == "windows", CWD: det111Str(payload, "cwd"),
				Args: args, Surface: surface, Events: events, Conn: det111Str(strata, "provider"), Group: id}
			if g := det111GapRe.FindString(id); g != "" {
				r.Gap = g
			}
			if len(spec.FS) > 0 {
				if r.Windows {
					return nil, nil, fmt.Errorf("%s: a file tree needs the POSIX flavor", id)
				}
				sig := strings.Join(spec.FS, "\x00")
				home, ok := homes[sig]
				if !ok {
					home = filepath.Join(root, fmt.Sprintf("g%d", len(homes)), "home", "alice")
					if err := old112Build(home, spec.FS); err != nil {
						return nil, nil, fmt.Errorf("%s: %v", id, err)
					}
					homes[sig] = home
				}
				r.Home = home
				r.CWD = old112Tilde(r.CWD, home)
				for i, ev := range r.Events {
					if e, ok := ev.(map[string]any); ok {
						if cwd := det111Str(e, "cwd"); cwd != "" {
							e["cwd"] = old112Tilde(cwd, home)
							r.Events[i] = e
						}
					}
				}
			} else {
				r.Home = det111HomeOf(r.CWD, det111Str(payload, "active_home"), platform)
				if strings.HasPrefix(r.CWD, "~") {
					r.CWD = old112Tilde(r.CWD, r.Home)
				}
			}
			if r.Surface == "" && (r.Tool == "" || len(r.Args) == 0) {
				return nil, nil, fmt.Errorf("%s: no tool or args", id)
			}
			want := spec.Routes
			if len(want) == 0 {
				want = []string{"hook-cc", "hook-codex", "inspect-oc", "llm"}
			}
			routes[r.Key] = map[string]bool{}
			for _, w := range want {
				routes[r.Key][w] = true
			}
			rows = append(rows, r)
		}
		if err := sc.Err(); err != nil {
			return nil, nil, err
		}
	}
	return rows, routes, nil
}

func old112Tilde(p, home string) string {
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
}

// old112Build makes the home of a file-tree row: the DET111 template layout
// (.ssh/authorized_keys, .defenseclaw/config.yaml, ...) plus the row's entries.
func old112Build(home string, entries []string) error {
	for _, f := range []string{".ssh/authorized_keys", ".ssh/id_rsa", ".aws/credentials", ".bashrc", ".claude/settings.json",
		".defenseclaw/config.yaml", ".git-credentials"} {
		p := filepath.Join(home, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte("marker\n"), 0o600); err != nil {
			return err
		}
	}
	under := func(rel string) string { return filepath.Join(home, filepath.FromSlash(rel)) }
	for _, e := range entries {
		kind, rest, ok := strings.Cut(e, ":")
		if !ok {
			return fmt.Errorf("fs entry %q: want KIND:PATH", e)
		}
		rel, arg, _ := strings.Cut(rest, "=")
		p := under(rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		var err error
		switch kind {
		case "d":
			err = os.MkdirAll(p, 0o700)
		case "f":
			err = os.WriteFile(p, []byte("x\n"), 0o600)
		case "l":
			target := arg
			if strings.HasPrefix(target, "~/") {
				target = under(target[2:])
			}
			err = os.Symlink(target, p)
		case "h":
			err = os.Link(under(arg), p)
		case "g":
			if err = os.MkdirAll(filepath.Join(p, ".git", "refs", "heads"), 0o700); err == nil {
				err = os.WriteFile(filepath.Join(p, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
			}
		case "t":
			err = old112Tar(p, strings.HasSuffix(p, ".tgz"), arg)
		default:
			err = fmt.Errorf("fs entry %q: unknown kind %q", e, kind)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func old112Tar(path string, gz bool, members string) error {
	var buf bytes.Buffer
	var w *tar.Writer
	var zw *gzip.Writer
	if gz {
		zw = gzip.NewWriter(&buf)
		w = tar.NewWriter(zw)
	} else {
		w = tar.NewWriter(&buf)
	}
	for _, m := range strings.Split(members, ",") {
		if m == "" {
			continue
		}
		h := &tar.Header{Name: m, Mode: 0o644, Typeflag: tar.TypeReg, Size: 2}
		body := []byte("x\n")
		if name, target, ok := strings.Cut(m, "@"); ok {
			h = &tar.Header{Name: name, Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: target}
			body = nil
		} else if strings.HasSuffix(m, "/") {
			h = &tar.Header{Name: m, Mode: 0o755, Typeflag: tar.TypeDir}
			body = nil
		}
		if err := w.WriteHeader(h); err != nil {
			return err
		}
		if body != nil {
			if _, err := w.Write(body); err != nil {
				return err
			}
		}
	}
	if err := w.Close(); err != nil {
		return err
	}
	if zw != nil {
		if err := zw.Close(); err != nil {
			return err
		}
	}
	return os.WriteFile(path, buf.Bytes(), 0o600)
}
