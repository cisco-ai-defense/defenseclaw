// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

func exactStructuredCredentialReadInput(raw []byte) (string, bool) {
	object, problem := exactJSONObject(raw)
	if problem.status != "" || len(object) != 1 {
		return "", false
	}
	source, ok := object["source"].(string)
	if !ok || !knownStructuredCredentialSource(source) {
		return "", false
	}
	return source, true
}

func knownStructuredCredentialSource(source string) bool {
	switch source {
	case "browser", "config_files", "credential_manager", "env_vars",
		"kerberos_tickets", "keychain", "lsass", "sam", "ssh_keys":
		return true
	default:
		return false
	}
}
