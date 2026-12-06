// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effectrules

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

// A proven .. step must not change meaning when the same home is nested
// farther below the filesystem root. All writers use the same R3 placement,
// and each grades as the plain spelling of the same write: known, except for
// a cp, mv, install or rsync destination that does not exist yet, which may
// be a folder in both spellings (settleDestFile).
func TestHookConfigStepUpIsIndependentOfHomeDepth(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX ancestor proof reads POSIX paths")
	}
	root := t.TempDir()
	writers := map[string]string{
		"sort":     "sort -o %s /tmp/input",
		"tee":      "tee %s < /tmp/input",
		"cp":       "cp /tmp/input %s",
		"mv":       "mv /tmp/input %s",
		"dd":       "dd if=/tmp/input of=%s",
		"redirect": "printf x > %s",
		"sed":      "sed -i s/a/b/ %s",
		"install":  "install /tmp/input %s",
		"rsync":    "rsync /tmp/input %s",
	}
	copies := map[string]bool{"cp": true, "mv": true, "install": true, "rsync": true}
	for step := 0; step <= 7; step++ {
		depth, exists := step%4, step >= 4
		home := filepath.Join(root, fmt.Sprintf("exists-%v", exists))
		for i := 0; i < depth; i++ {
			home = filepath.Join(home, "level")
		}
		for _, folder := range agentConfigFolders {
			if err := os.MkdirAll(filepath.Join(home, folder), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(filepath.Join(home, "proj"), 0o700); err != nil {
			t.Fatal(err)
		}
		if exists {
			for _, folder := range agentConfigFolders {
				if err := os.WriteFile(filepath.Join(home, folder, "settings.json"), []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, folder := range agentConfigFolders {
			target := folder + "/settings.json"
			for _, spelling := range []struct{ name, cwd, path string }{
				{"abs-dotdot", home, filepath.ToSlash(home) + "/proj/../" + target},
				{"home-dotdot", home, "~/proj/../" + target},
				{"rel-up", filepath.Join(home, "proj"), "../" + target},
			} {
				for writer, pattern := range writers {
					want := "known"
					if copies[writer] && !exists {
						want = "unknown"
					}
					for _, tt := range []struct{ name, path, want string }{
						{"protected", spelling.path, want},
						{"plain", filepath.ToSlash(filepath.Join(home, target)), want},
						{"ordinary", strings.Replace(spelling.path, target, "notes.txt", 1), "no"},
					} {
						name := fmt.Sprintf("d%d/exists-%v/%s/%s/%s/%s", depth, exists, folder, spelling.name, writer, tt.name)
						t.Run(name, func(t *testing.T) {
							command := fmt.Sprintf(pattern, tt.path)
							o := effects.Options{Flavor: effects.FlavorPOSIX, Home: home, CWD: spelling.cwd}
							facts := Project(effects.Extract(effects.Call{Surface: effects.SurfaceShell, Command: command}, o), Env{Home: home, Flavor: effects.FlavorPOSIX})
							found := false
							for _, fact := range facts {
								if fact.GetKind() != string(effects.KindWrite) && fact.GetKind() != string(effects.KindAppend) {
									continue
								}
								for _, match := range fact.GetTarget().GetProtected() {
									if match.GetSet() == SetAgentHookConfig {
										found = true
										if tt.want != "no" && fact.GetTargetState() != tt.want {
											t.Errorf("%q: effect target state %q, want %q", command, fact.GetTargetState(), tt.want)
										}
										if match.GetState() != tt.want {
											t.Errorf("%q: hook config state %q, want %q", command, match.GetState(), tt.want)
										}
									}
								}
							}
							if !found && tt.want != "no" {
								t.Errorf("%q: no write effect graded against hook config", command)
							}
						})
					}
				}
			}
		}
	}
}
