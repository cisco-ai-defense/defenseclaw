//go:build windows

package assetfacts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsDirectoryAncestorSkipsUnansweredShare(t *testing.T) {
	home := t.TempDir()
	volume := filepath.VolumeName(home)
	if len(volume) != 2 || volume[1] != ':' {
		t.Skip("no drive-letter test volume")
	}
	root := filepath.Join(home, ".claude", "skills")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	unc := `\\localhost\` + strings.ToLower(volume[:1]) + `$\` + strings.TrimPrefix(root, volume+`\`)
	old := ShareGate
	t.Cleanup(func() { ShareGate = old })
	checked := false
	ShareGate = func(path string) bool {
		if strings.EqualFold(path, unc) {
			checked = true
			return false
		}
		return true
	}
	if sameWindowsDirectoryAncestor(unc, root) {
		t.Fatal("unanswered UNC share was queried for file identity")
	}
	if !checked {
		t.Fatal("UNC share was not checked before file identity")
	}
}
