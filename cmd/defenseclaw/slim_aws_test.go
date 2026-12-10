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
