// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package avcagentid

import (
	"regexp"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/legacyconnector"
)

// LocationTableVersion names the revision of the install location rules
// below. Bump it when a rule changes: a changed rule changes AVC agent IDs.
const LocationTableVersion = 1

// Type is an install's form factor.
type Type string

const (
	TypeCLI          Type = "cli"
	TypeApp          Type = "app"
	TypeIDEExtension Type = "ide_extension"
)

// The install location of a path, by product layout:
//
//   - an editor extension: the extension's folder under the editor's
//     extensions folder, without its version (~/.vscode/extensions/
//     github.copilot-chat-0.30.0/... -> ~/.vscode/extensions/github.copilot-chat);
//   - a version-managed CLI layout: the stable root above its versions
//     folder (~/.local/share/claude/versions/2.0.1 -> ~/.local/share/claude),
//     so an agent upgrade keeps its ID;
//   - a macOS app: the outermost .app bundle (/Applications/Cursor.app);
//   - a Windows app: its install folder under Program Files or
//     AppData\Local\Programs;
//   - anything else (a CLI on PATH): the literal path.
//
// The path is never resolved through symlinks and never case-folded: a
// Homebrew link stays /opt/homebrew/bin/claude. A caller that wants to match
// a link to the file it points at passes both paths separately.

// editorFolders are the editor profile folders whose extensions folder
// holds editor extensions.
var editorFolders = map[string]bool{
	".vscode": true, ".vscode-insiders": true, ".vscodium": true, ".vscode-server": true,
	".vscode-oss": true, ".cursor": true, ".cursor-server": true,
	legacyconnector.InventoryDotDirs[0]: true,
}

// versionManagedRoots are the folder paths, below a home, whose
// "versions" child holds one folder or file per agent version.
var versionManagedRoots = [][]string{
	{".local", "share", "claude"},
	{".local", "share", "cursor-agent"},
}

// extensionVersion splits an editor extension folder name into its id and
// version (publisher.name-1.2.3, optionally with a platform suffix).
var extensionVersion = regexp.MustCompile(`^(.+?)-[0-9]+(\.[0-9]+)+([-+].*)?$`)

// Location is the install location of path on goos, with its form factor.
// It reports false for an empty or relative path.
func Location(goos, path string) (string, Type, bool) {
	path = strings.TrimSpace(path)
	if path == "" || len(path) > MaxIDBytes || !validLocationText(path) {
		return "", "", false
	}
	sep := "/"
	if goos == "windows" {
		sep = `\`
		path = strings.ReplaceAll(path, "/", `\`)
	}
	if !absolute(goos, path) {
		return "", "", false
	}
	segments := strings.Split(path, sep)
	join := func(n int) string { return strings.Join(segments[:n], sep) }
	equal := func(a, b string) bool {
		if goos == "windows" || goos == "darwin" {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	for i := 1; i+1 < len(segments); i++ {
		if equal(segments[i], "extensions") && editorFolders[strings.ToLower(segments[i-1])] && segments[i+1] != "" {
			id := segments[i+1]
			if match := extensionVersion.FindStringSubmatch(id); match != nil {
				id = match[1]
			}
			return join(i+1) + sep + id, TypeIDEExtension, true
		}
	}
	for _, root := range versionManagedRoots {
		for i := 0; i+len(root) < len(segments)-1; i++ {
			matched := true
			for j, want := range root {
				if !equal(segments[i+j], want) {
					matched = false
					break
				}
			}
			if matched && equal(segments[i+len(root)], "versions") && segments[i+len(root)+1] != "" {
				return join(i + len(root)), TypeCLI, true
			}
		}
	}
	switch goos {
	case "darwin":
		for i := 1; i < len(segments); i++ {
			if len(segments[i]) > len(".app") && strings.HasSuffix(strings.ToLower(segments[i]), ".app") {
				return join(i + 1), TypeApp, true
			}
		}
	case "windows":
		for i := 1; i+2 < len(segments); i++ {
			programFiles := equal(segments[i], "Program Files") || equal(segments[i], "Program Files (x86)")
			localPrograms := i > 1 && equal(segments[i], "Programs") && equal(segments[i-1], "Local")
			if (programFiles || localPrograms) && segments[i+1] != "" {
				return join(i + 2), TypeApp, true
			}
		}
	}
	return strings.TrimRight(path, sep), TypeCLI, true
}

func absolute(goos, path string) bool {
	if goos == "windows" {
		if strings.HasPrefix(path, `\\`) {
			return len(path) > 2
		}
		return len(path) >= 3 && path[1] == ':' && path[2] == '\\' &&
			(path[0] >= 'A' && path[0] <= 'Z' || path[0] >= 'a' && path[0] <= 'z')
	}
	return strings.HasPrefix(path, "/") && len(path) > 1
}

// interpreters are executables that run an agent's script rather than
// being the agent. Their path says nothing about which install runs.
var interpreters = map[string]bool{
	"node": true, "bun": true, "deno": true, "python": true, "python3": true, "ruby": true,
}

// Interpreter reports whether path is a script interpreter, whose image
// path names no install (an npm-installed CLI runs as node).
func Interpreter(goos, path string) bool {
	path = strings.TrimSpace(path)
	if goos == "windows" {
		path = strings.ReplaceAll(path, `\`, "/")
	}
	base := path[strings.LastIndex(path, "/")+1:]
	base = strings.ToLower(base)
	if goos == "windows" {
		base = strings.TrimSuffix(base, ".exe")
	}
	if interpreters[base] {
		return true
	}
	// python3.12, node20 and similar versioned names.
	for name := range interpreters {
		if rest, ok := strings.CutPrefix(base, name); ok && rest != "" && strings.Trim(rest, "0123456789.") == "" {
			return true
		}
	}
	return false
}
