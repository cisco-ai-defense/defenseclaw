// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

const dockerDaemonConfigPath = "/etc/docker/daemon.json"

// readNativeEditFile reads the text of a file an Edit or MultiEdit changes;
// tests replace it. ok is false for a file that cannot be read as text.
var readNativeEditFile = func(name string) (string, bool) {
	return readNativeEditFileOn(runtime.GOOS, name)
}

// readNativeEditFileOn reads name as the gateway running on goos would. On
// Windows the daemon configuration is a POSIX path the gateway cannot place,
// so nothing is read and the edit is judged on the text the call carries.
func readNativeEditFileOn(goos, name string) (string, bool) {
	if goos == "windows" {
		return "", false
	}
	return readBoundedTextFile(name)
}

// dockerDaemonConfigEditFiles names, for each Edit or MultiEdit of a native
// file-tool call that changes Docker daemon configuration (directly or through
// a client-resolved link), the file whose text the call changes, keyed by the
// cleaned absolute target of the call.
func dockerDaemonConfigEditFiles(input actionfacts.Input) map[string]string {
	if input.Command != "" || len(input.Argv) != 0 || len(input.Args) == 0 {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(input.Tool)) {
	case "edit", "edit_file", "multiedit", "multi_edit", "replace_file_content", "str_replace", "str_replace_editor", "replace":
	default:
		return nil
	}
	var m map[string]any
	if json.Unmarshal(input.Args, &m) != nil {
		return nil
	}
	rawTarget := v2ParityFirstString(m, "file_path", "filepath", "path", "filename", "target_path", "file")
	if rawTarget == "" {
		return nil
	}
	target := v2ParityLexicalAbs(rawTarget, input.CWD)
	if !strings.HasPrefix(target, "/") {
		return nil
	}
	isDaemonConfig := func(name string) bool {
		return name != "" && actionfacts.EtcSpelling(path.Clean(name)) == dockerDaemonConfigPath
	}
	file := ""
	if isDaemonConfig(target) {
		file = target
	} else {
		for _, candidate := range []string{rawTarget, target} {
			if resolved, ok := input.ClientResolvedTargets[candidate]; ok && isDaemonConfig(resolved) {
				file = path.Clean(resolved)
				break
			}
		}
	}
	if file == "" {
		return nil
	}
	return map[string]string{target: file}
}

// withNativeEditFileContents gives the content proof of Docker daemon
// configuration the text of the file each Edit or MultiEdit changes, so an
// edit is judged on the document it leaves rather than isolated fragments.
func withNativeEditFileContents(request trustedActionRequest) map[string]string {
	if request.SkipLocalFilesystemResolution {
		return nil
	}
	var contents map[string]string
	for target, file := range dockerDaemonConfigEditFiles(request.Input) {
		text, ok := readNativeEditFile(file)
		if !ok {
			continue
		}
		if contents == nil {
			contents = map[string]string{}
		}
		contents[target] = text
	}
	return contents
}

func readBoundedTextFile(name string) (string, bool) {
	file, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", true
	}
	if err != nil {
		return "", false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	data, err := io.ReadAll(io.LimitReader(file, actionfacts.NativeEditContentLimit+1))
	if err != nil || len(data) > actionfacts.NativeEditContentLimit {
		return "", false
	}
	return string(data), true
}

const nativeEditWorkLimit = 4 << 20

type nativeEditOutcome int

const (
	nativeEditUnread nativeEditOutcome = iota
	nativeEditApplied
	nativeEditRefused
	nativeEditUncomputable
)

type nativeEditStep struct {
	before string
	after  string
	all    bool
}

func extractNativeEditSteps(input actionfacts.Input) (string, []nativeEditStep, bool) {
	if input.Command != "" || len(input.Argv) != 0 || len(input.Args) == 0 {
		return "", nil, false
	}
	tool := strings.ToLower(strings.TrimSpace(input.Tool))
	var m map[string]any
	if json.Unmarshal(input.Args, &m) != nil {
		return "", nil, false
	}
	rawTarget := v2ParityFirstString(m, "file_path", "filepath", "path", "filename", "target_path", "file")
	if rawTarget == "" {
		return "", nil, false
	}
	target := v2ParityLexicalAbs(rawTarget, input.CWD)
	if !strings.HasPrefix(target, "/") {
		return "", nil, false
	}
	boolField := func(obj map[string]any) bool {
		for _, k := range []string{"replace_all", "replaceAll", "all"} {
			if b, ok := obj[k].(bool); ok && b {
				return true
			}
		}
		return false
	}
	switch tool {
	case "edit", "edit_file", "replace_file_content", "str_replace", "str_replace_editor", "replace":
		oldStr := v2ParityFirstString(m, "old_string", "old_str", "oldStr", "oldString", "old_text", "old", "target_content")
		newStr := v2ParityFirstString(m, "new_string", "new_str", "newStr", "newString", "new_text", "new", "replacement_content", "content")
		return target, []nativeEditStep{{before: oldStr, after: newStr, all: boolField(m)}}, true
	case "multiedit", "multi_edit":
		rawEdits, ok := m["edits"].([]any)
		if !ok || len(rawEdits) == 0 {
			return "", nil, false
		}
		steps := make([]nativeEditStep, 0, len(rawEdits))
		for _, rawEdit := range rawEdits {
			em, ok := rawEdit.(map[string]any)
			if !ok {
				continue
			}
			oldStr := v2ParityFirstString(em, "old_string", "old_str", "oldStr", "oldString", "old_text", "old")
			newStr := v2ParityFirstString(em, "new_string", "new_str", "newStr", "newString", "new_text", "new")
			steps = append(steps, nativeEditStep{before: oldStr, after: newStr, all: boolField(em)})
		}
		if len(steps) == 0 {
			return "", nil, false
		}
		return target, steps, true
	default:
		return "", nil, false
	}
}

func applyNativeEditSteps(content string, steps []nativeEditStep) (string, nativeEditOutcome) {
	if len(steps) == 0 {
		return "", nativeEditUnread
	}
	failed := nativeEditUnread
	if content != "" {
		failed = nativeEditRefused
	}
	for _, step := range steps {
		if step.before == "" {
			if content != "" {
				return "", failed
			}
			content = step.after
			continue
		}
		count := strings.Count(content, step.before)
		if count == 0 || (count > 1 && !step.all) {
			return "", failed
		}
		if len(content)+count*(len(step.after)-len(step.before)) > nativeEditWorkLimit {
			return "", nativeEditUncomputable
		}
		content = strings.ReplaceAll(content, step.before, step.after)
	}
	return content, nativeEditApplied
}

func dockerReadableNativeText(text string) bool {
	return len(text) <= actionfacts.NativeEditContentLimit && utf8.ValidString(text) && !strings.ContainsRune(text, 0)
}

// v2DockerNativeEditHasInsecureRegistry judges a native Edit/MultiEdit against
// the readable target file when available, falling back to op otherwise.
func v2DockerNativeEditHasInsecureRegistry(request trustedActionRequest, op v2ParityFileOp) bool {
	target, steps, isEdit := extractNativeEditSteps(request.Input)
	if !isEdit {
		return v2ParityDockerWriteAddsInsecureRegistry(op)
	}
	contents := request.Input.ClientNativeFileContents
	if len(contents) == 0 {
		contents = withNativeEditFileContents(request)
	}
	content, read := contents[target]
	if !read || !dockerReadableNativeText(content) {
		return v2ParityDockerWriteAddsInsecureRegistry(op)
	}
	edited, outcome := applyNativeEditSteps(content, steps)
	switch outcome {
	case nativeEditApplied:
		if !dockerReadableNativeText(edited) {
			return false
		}
		return v2DockerDocumentHasInsecureRegistry(edited)
	case nativeEditRefused:
		return v2DockerDocumentHasInsecureRegistry(content)
	case nativeEditUncomputable:
		return true
	default:
		return v2ParityDockerWriteAddsInsecureRegistry(op)
	}
}
