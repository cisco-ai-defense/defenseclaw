//go:build windows

package gateway

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func symlinkOrSkipWithoutPrivilege(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if errors.Is(err, syscall.Errno(1314)) {
			t.Skipf("Windows symlink privilege is not held (1314): %v", err)
		}
		t.Fatalf("create symlink: %v", err)
	}
}

func TestLoopbackUNCSkillLinkStrictVerdict(t *testing.T) {
	for _, prefix := range []string{"plain", "extended"} {
		t.Run(prefix, func(t *testing.T) {
			f := newOperandContextFixture(t, "held")
			f.inStrictTier(t)
			if f.blocks("Bash", f.proj, bash("grep -R hello .")) {
				t.Fatal("clean project blocked")
			}
			volume := filepath.VolumeName(f.home)
			if len(volume) != 2 || volume[1] != ':' {
				t.Skip("no drive-letter test volume")
			}
			uncHeld := `\\localhost\` + strings.ToLower(volume[:1]) + `$\` + strings.TrimPrefix(f.held, volume+`\`)
			if prefix == "extended" {
				uncHeld = `\\?\UNC\` + strings.TrimPrefix(uncHeld, `\\`)
			}
			if _, err := os.Stat(uncHeld); err != nil {
				t.Fatalf("loopback UNC target unavailable: %v", err)
			}
			symlinkOrSkipWithoutPrivilege(t, uncHeld, filepath.Join(f.proj, "link"))
			if !f.blocks("Bash", f.proj, bash("grep -R hello .")) {
				t.Fatal("strict verdict did not block held skill reached through loopback UNC link")
			}
		})
	}
}

func TestLoopbackUNCAncestorSkillLinkStrictVerdict(t *testing.T) {
	for _, prefix := range []string{"plain", "extended"} {
		for _, ancestor := range []string{"skills-root", "skill-parent"} {
			t.Run(prefix+"-"+ancestor, func(t *testing.T) {
				f := newOperandContextFixture(t, "held")
				f.inStrictTier(t)
				if f.blocks("Bash", f.proj, bash("grep -R hello .")) {
					t.Fatal("clean project blocked")
				}
				volume := filepath.VolumeName(f.home)
				if len(volume) != 2 || volume[1] != ':' {
					t.Skip("no drive-letter test volume")
				}
				target := filepath.Dir(f.held)
				if ancestor == "skill-parent" {
					target = filepath.Dir(target)
				}
				uncTarget := `\\localhost\` + strings.ToLower(volume[:1]) + `$\` + strings.TrimPrefix(target, volume+`\`)
				if prefix == "extended" {
					uncTarget = `\\?\UNC\` + strings.TrimPrefix(uncTarget, `\\`)
				}
				if _, err := os.Stat(uncTarget); err != nil {
					t.Fatalf("loopback UNC target unavailable: %v", err)
				}
				symlinkOrSkipWithoutPrivilege(t, uncTarget, filepath.Join(f.proj, "link"))
				if !f.blocks("Bash", f.proj, bash("grep -R hello .")) {
					t.Fatal("strict verdict did not block held skill reached through loopback UNC ancestor link")
				}
			})
		}
	}
}
