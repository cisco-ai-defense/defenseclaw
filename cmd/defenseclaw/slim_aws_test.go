// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestDefenseClawNoHeavyAWSServiceClients guards the main binary size by
// ensuring it never pulls in the multi-megabyte aws-sdk-go-v2/service/s3 or
// aws-sdk-go-v2/service/ecr clients (both are replaced by lightweight SigV4
// HTTP calls).
func TestDefenseClawNoHeavyAWSServiceClients(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps .: %v\n%s", err, out)
	}
	forbidden := []string{
		"github.com/aws/aws-sdk-go-v2/service/s3",
		"github.com/aws/aws-sdk-go-v2/service/ecr",
	}
	var hits []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		dep := strings.TrimSpace(line)
		for _, prefix := range forbidden {
			if dep == prefix || strings.HasPrefix(dep, prefix+"/") {
				hits = append(hits, dep)
			}
		}
	}
	if len(hits) > 0 {
		t.Fatalf("cmd/defenseclaw pulled forbidden heavy AWS service client packages:\n%s", strings.Join(hits, "\n"))
	}
}

// TestDefenseClawNoHeavyBifrostBloat ensures cmd/defenseclaw never re-links
// bytedance/sonic (and its JIT assembler), Starlark/mcp-go from bifrost/core/mcp,
// or unreachable vendored Bifrost providers.
func TestDefenseClawNoHeavyBifrostBloat(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps .: %v\n%s", err, out)
	}
	forbidden := []string{
		"github.com/bytedance/sonic",
		"github.com/twitchyliquid64/golang-asm",
		"github.com/cloudwego/base64x",
		"go.starlark.net",
		"github.com/mark3labs/mcp-go",
		"github.com/invopop/jsonschema",
		"github.com/maximhq/bifrost/core/mcp",
		"github.com/maximhq/bifrost/core/providers/bedrockmantle",
		"github.com/maximhq/bifrost/core/providers/deepseek",
		"github.com/maximhq/bifrost/core/providers/elevenlabs",
		"github.com/maximhq/bifrost/core/providers/opencode",
		"github.com/maximhq/bifrost/core/providers/parasail",
		"github.com/maximhq/bifrost/core/providers/runware",
		"github.com/maximhq/bifrost/core/providers/runway",
		"github.com/maximhq/bifrost/core/providers/sarvam",
		"github.com/maximhq/bifrost/core/providers/sgl",
		"github.com/maximhq/bifrost/core/providers/wafer",
	}
	var hits []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		dep := strings.TrimSpace(line)
		for _, prefix := range forbidden {
			if dep == prefix || strings.HasPrefix(dep, prefix+"/") {
				hits = append(hits, dep)
			}
		}
	}
	if len(hits) > 0 {
		t.Fatalf("cmd/defenseclaw pulled forbidden heavy Bifrost/JIT/MCP packages:\n%s", strings.Join(hits, "\n"))
	}
}
