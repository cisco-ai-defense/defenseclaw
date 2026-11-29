// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var localModelKeyPattern = regexp.MustCompile(`^mdl_[0-9a-f]{64}$`)

func TestLocalModelKeyIsStableAndShapeChecked(t *testing.T) {
	sum := sha256.Sum256([]byte("ai-discovery/model-key/v1\x00ollama\x00llama3.2:3b"))
	want := "mdl_" + hex.EncodeToString(sum[:])
	if got := LocalModelKey("ollama", "llama3.2:3b"); got != want {
		t.Fatalf("LocalModelKey=%q want %q", got, want)
	}
	if !localModelKeyPattern.MatchString(want) {
		t.Fatalf("key %q does not match the registry pattern", want)
	}
}

func TestLocalModelKeySameModelFromFileAndAPI(t *testing.T) {
	// An Ollama manifest yields provider "ollama" and ID "llama3.2:3b"; the
	// loopback /api/tags probe yields the catalog provider key "ollama" and the
	// same model ID. Both must collapse to one key.
	fileKey := LocalModelKey("ollama", "llama3.2:3b")
	apiKey := LocalModelKey(" Ollama ", "llama3.2:3b ")
	if fileKey == "" || fileKey != apiKey {
		t.Fatalf("file key %q != api key %q", fileKey, apiKey)
	}
	if LocalModelKey("lmstudio", "llama3.2:3b") == fileKey {
		t.Fatal("a different runtime must give a different key")
	}
	if LocalModelKey("lm-studio", "x") != LocalModelKey("lmstudio", "x") {
		t.Fatal("provider spellings must normalize before hashing")
	}
}

func TestLocalModelKeyEmptyOrInvalidID(t *testing.T) {
	for _, id := range []string{"", "   ", "bad\nid", "bad\x00id"} {
		if got := LocalModelKey("ollama", id); got != "" {
			t.Fatalf("LocalModelKey(%q)=%q want empty", id, got)
		}
	}
}

func TestLocalModelExportIDCapsAtRuneBoundary(t *testing.T) {
	long := strings.Repeat("é", 400) // 800 bytes
	got := LocalModelExportID(long)
	if len(got) > 512 || !strings.HasPrefix(long, got) || len(got)%2 != 0 {
		t.Fatalf("export id len=%d not capped on a rune boundary", len(got))
	}
}

func TestLocalModelKeyHashesTheCompleteID(t *testing.T) {
	prefix := strings.Repeat("a", 512)
	first, second := LocalModelKey("huggingface", prefix+"-one"), LocalModelKey("huggingface", prefix+"-two")
	if first == "" || first == second {
		t.Fatalf("IDs that differ past the export cap share key %q", first)
	}
	if LocalModelExportID(prefix+"-one") != LocalModelExportID(prefix+"-two") {
		t.Fatal("the exported ID is still capped at 512 bytes")
	}
	sum := sha256.Sum256([]byte("ai-discovery/model-key/v1\x00huggingface\x00" + prefix + "-one"))
	if want := "mdl_" + hex.EncodeToString(sum[:]); first != want {
		t.Fatalf("LocalModelKey=%q want the hash of the complete ID %q", first, want)
	}
}

func TestNormalizeLocalModelProvider(t *testing.T) {
	cases := map[string]string{
		"":                "",
		"ollama":          "ollama",
		"LMStudio":        "lmstudio",
		"lm-studio":       "lmstudio",
		"huggingface":     "huggingface",
		"mlx":             "mlx",
		"llamacpp":        "llamacpp",
		"lemonade-server": "lemonade",
		"localai":         "localai",
		"vllm":            "vllm",
		"flm":             "flm",
		"filesystem":      "filesystem",
		"coreml":          "coreml",
		"something-new":   "other",
	}
	for in, want := range cases {
		if got := NormalizeLocalModelProvider(in); got != want {
			t.Errorf("NormalizeLocalModelProvider(%q)=%q want %q", in, got, want)
		}
	}
}

func TestNormalizeLocalModelFormatModalityRelevanceStatus(t *testing.T) {
	formats := map[string]string{
		"": "", "GGUF": "gguf", ".safetensors": "safetensors", "pt": "pytorch", "pth": "pytorch",
		"ckpt": "pytorch", "bin": "bin", "ollama": "ollama", "ollama-blob": "ollama-blob",
		"mlmodel": "coreml", "coreml": "coreml", "weird": "other",
	}
	for in, want := range formats {
		if got := NormalizeLocalModelFormat(in); got != want {
			t.Errorf("NormalizeLocalModelFormat(%q)=%q want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"": "", "generative": "generative", "Speech": "speech", "text": "unknown"} {
		if got := NormalizeLocalModelModality(in); got != want {
			t.Errorf("NormalizeLocalModelModality(%q)=%q want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"": "", "embedded": "embedded", "PRIMARY": "primary", "x": "unknown"} {
		if got := NormalizeLocalModelRelevance(in); got != want {
			t.Errorf("NormalizeLocalModelRelevance(%q)=%q want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"installed": "installed", "Loaded": "loaded", "running": "", "": ""} {
		if got := NormalizeLocalModelStatus(in); got != want {
			t.Errorf("NormalizeLocalModelStatus(%q)=%q want %q", in, got, want)
		}
	}
}

func TestLocalModelExportOwnerRejectsPaths(t *testing.T) {
	if got := LocalModelExportOwner("LM Studio"); got != "LM Studio" {
		t.Fatalf("owner=%q", got)
	}
	for _, bad := range []string{"/Applications/X.app", `C:\Users\x`, "a\nb", ""} {
		if got := LocalModelExportOwner(bad); got != "" {
			t.Fatalf("LocalModelExportOwner(%q)=%q want empty", bad, got)
		}
	}
}

// TestLocalModelExportRejectsPathIDs: a loopback runtime may report a file
// path as its model ID; neither the exported ID nor the key may come from it.
func TestLocalModelExportRejectsPathIDs(t *testing.T) {
	for _, id := range []string{
		`C:\models\example.gguf`,
		`c:/models/example.gguf`,
		`D:`,
		`C:models/example.gguf`,
		`c:example.gguf`,
		`\\server\share\model.gguf`,
		`\models\x.gguf`,
		`/home/user/models/x.gguf`,
		`~/models/x.gguf`,
		`./x.gguf`,
		`../x.gguf`,
		`models/../../etc/passwd`,
		`file:///Users/a/x.gguf`,
	} {
		if got := LocalModelExportID(id); got != "" {
			t.Errorf("LocalModelExportID(%q) = %q, want empty", id, got)
		}
		if got := LocalModelKey("ollama", id); got != "" {
			t.Errorf("LocalModelKey(%q) = %q, want empty", id, got)
		}
	}
	for _, id := range []string{
		"qwen2.5:0.5b",
		"llama3.2:1b",
		"Qwen/Qwen2.5-0.5B-Instruct-GGUF",
		"hf.co/bartowski/Llama-3.2-1B-Instruct-GGUF:Q4_K_M",
		"library/llama3:latest",
		"x:latest",
		"q:7b",
	} {
		if got := LocalModelExportID(id); got != id {
			t.Errorf("LocalModelExportID(%q) = %q, want unchanged", id, got)
		}
		if LocalModelKey("ollama", id) == "" {
			t.Errorf("LocalModelKey(%q) is empty", id)
		}
	}
}

// TestLocalModelFileExtensionsCoverScannerFormats keeps the path check in step
// with every extension modelArtifactFormat admits without a content check.
func TestLocalModelFileExtensionsCoverScannerFormats(t *testing.T) {
	root := modelScanRoot{path: t.TempDir(), provider: "filesystem", specialized: true}
	for _, ext := range []string{".gguf", ".ggml", ".safetensors", ".mlmodel", ".q4nx"} {
		if _, _, ok := modelArtifactFormat(filepath.Join(root.path, "m"+ext), root); !ok {
			t.Fatalf("scanner no longer admits %s; update this test", ext)
		}
		if !localModelIDHasFileExtension("m" + ext) {
			t.Errorf("%s is a scanner model extension but not in localModelFileExtensions", ext)
		}
		if got := LocalModelExportID("C:private-model" + ext); got != "" {
			t.Errorf("drive-relative %s path exported as %q", ext, got)
		}
	}
}

// TestLoopbackAPIPathModelIDIsNotExported drives a path-form ID through the
// OpenAI-compatible loopback parser and the export boundary.
func TestLoopbackAPIPathModelIDIsNotExported(t *testing.T) {
	body := []byte(`{"object":"list","data":[` +
		`{"id":"C:private-model.q4nx","object":"model"},` +
		`{"id":"C:\\models\\example.gguf","object":"model"},` +
		`{"id":"/home/user/models/x.gguf","object":"model"},` +
		`{"id":"qwen2.5:0.5b","object":"model"}]}`)
	observations, _, _, _, _, err := parseOpenAIModels(body, false, 16, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(observations) != 4 {
		t.Fatalf("parser returned %d models, want all 4 so the export boundary is exercised", len(observations))
	}
	exported := map[string]bool{}
	for _, observation := range observations {
		id := observation.model.ID
		if got := LocalModelExportID(id); got != "" {
			exported[got] = true
		}
		if strings.ContainsAny(id, `\/`) || strings.HasPrefix(id, "C:") {
			if LocalModelKey("other", id) != "" {
				t.Errorf("path ID %q produced a key", id)
			}
		}
	}
	if len(exported) != 1 || !exported["qwen2.5:0.5b"] {
		t.Fatalf("exported IDs = %v, want only qwen2.5:0.5b", exported)
	}
}
