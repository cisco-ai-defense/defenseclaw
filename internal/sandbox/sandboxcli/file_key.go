// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"os"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"gopkg.in/yaml.v3"
)

// fileKey is a config_version 10 sandbox key as config.yaml spells it: the
// config writer stores sandbox.* keys under openshell: in a file older than
// config_version 10, so a message names the key the file really holds. An
// unreadable file keeps the config_version 10 name.
func (a *App) fileKey(key string) string {
	raw, err := os.ReadFile(a.ConfigPath)
	if err != nil {
		return key
	}
	var doc yaml.Node
	if yaml.Unmarshal(raw, &doc) != nil || len(doc.Content) == 0 {
		return key
	}
	return config.SandboxDisplayKey(config.DocumentConfigVersion(doc.Content[0]), key)
}
