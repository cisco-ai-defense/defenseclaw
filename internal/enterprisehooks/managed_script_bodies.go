// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import "github.com/defenseclaw/defenseclaw/internal/config"

// CodeASTScriptBodiesDisabled reports that the managed hooks of cfg must not
// read and forward script files, because the administrator turned the code_ast
// lane off. It is the value the runtime generation records
// (InstallOptions.CodeASTScriptBodiesDisabled).
//
// It is false under Secure Client, although the lane is off there too: a
// Secure Client hook never forwards, and its runtime generation must stay
// byte-identical to one written before this field existed.
func CodeASTScriptBodiesDisabled(cfg *config.Config) bool {
	return cfg != nil && !cfg.SecureClientIntegration() && cfg.EffectiveCodeASTMode("") == config.CascadeLaneOff
}
