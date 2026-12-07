// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package cli

import (
	"fmt"
	"strings"
)

// joinMessages and countNoun word the Unix enterprise lifecycle reports.

func joinMessages(parts []string) string { return strings.Join(parts, "; ") }

func countNoun(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", count, noun)
}
