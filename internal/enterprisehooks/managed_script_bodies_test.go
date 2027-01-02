// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// Secure Client never records the switch, although the lane is off there: its
// runtime generations keep the bytes they had before the field existed.
func TestCodeASTScriptBodiesDisabledFollowsTheLaneOutsideSecureClient(t *testing.T) {
	managedConfig := func(profile, lane, inspection string) *config.Config {
		cfg := &config.Config{DeploymentMode: "managed_enterprise"}
		cfg.Enterprise.Profile = profile
		cfg.Enterprise.Inspection.CodeAST = inspection
		if lane != "" {
			cfg.Guardrail.Cascade.Lanes = config.CascadeLaneValues{config.CascadeLaneCodeAST: lane}
		}
		return cfg
	}
	for name, tc := range map[string]struct {
		cfg  *config.Config
		want bool
	}{
		"default":        {managedConfig("standalone", "", ""), false},
		"shadow":         {managedConfig("standalone", config.CascadeLaneShadow, ""), false},
		"lane off":       {managedConfig("standalone", config.CascadeLaneOff, ""), true},
		"inspection off": {managedConfig("standalone", config.CascadeLaneBlock, config.EnterpriseInspectionCodeASTOff), true},
		"secure client":  {managedConfig("secure_client", "", ""), false},
		"no config":      {nil, false},
	} {
		if got := CodeASTScriptBodiesDisabled(tc.cfg); got != tc.want {
			t.Errorf("%s: disabled = %v, want %v", name, got, tc.want)
		}
	}
}
