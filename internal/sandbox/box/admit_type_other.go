//go:build !linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"github.com/defenseclaw/defenseclaw/internal/sandbox/credplan"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/harness"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/packs"
)

type createAdmission struct {
	name       string
	project    string
	harness    *harness.Spec
	eff        *packs.Effective
	llm        *credplan.LLM
	repoDigest string
}
