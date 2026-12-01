// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"strings"
	"testing"
)

// GAP-2406: profile-explain --agent narrows an explanation of --user; its help
// says so instead of listing the agent identity as something to explain alone.
func TestProfileExplainAgentHelpSaysItNarrowsTheUser(t *testing.T) {
	if enterpriseIdentityViews[0].use != "profile-explain" {
		t.Fatalf("view 0 is %q", enterpriseIdentityViews[0].use)
	}
	cmd := newEnterpriseIdentityViewCommand("windows", enterpriseIdentityViews[0])
	flag := cmd.Flags().Lookup("agent")
	if flag == nil || !strings.Contains(flag.Usage, "narrow the explanation") || !strings.Contains(flag.Usage, "--user") {
		t.Fatalf("--agent usage = %+v", flag)
	}
}
