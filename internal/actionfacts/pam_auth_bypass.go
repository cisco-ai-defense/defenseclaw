// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"path"
	"strings"
	"unicode/utf8"
)

// PAMAuthenticationBypassProof is a value-safe classification of an exact
// structured mutation that installs pam_permit.so in an active PAM auth line.
// It deliberately retains neither the protected path nor any file content.
type PAMAuthenticationBypassProof string

const (
	// PAMAuthenticationBypassFullReplacement proves a closed Write operation
	// that replaces an entire protected PAM configuration file.
	PAMAuthenticationBypassFullReplacement PAMAuthenticationBypassProof = "full_replacement"
	// PAMAuthenticationBypassLiteralInsertion proves a closed Edit operation
	// whose literal replacement adds a new active matching PAM line. The
	// surrounding file is not known, so callers can give this weaker proof a
	// stricter posture than a full replacement.
	PAMAuthenticationBypassLiteralInsertion PAMAuthenticationBypassProof = "literal_insertion"
)

type exactPAMLine struct {
	fingerprint string
	permitAuth  bool
}

func exactProtectedPAMPath(value string) bool {
	if value == "" || len(value) > maxScalarBytes || !utf8.ValidString(value) ||
		strings.TrimSpace(value) != value || strings.IndexByte(value, 0) >= 0 ||
		path.Clean(value) != value || hasUnresolvedPathSyntax(value) {
		return false
	}
	value = EtcSpelling(value)
	if value == "/etc/pam.conf" {
		return true
	}
	const directory = "/etc/pam.d/"
	if !strings.HasPrefix(value, directory) {
		return false
	}
	leaf := strings.TrimPrefix(value, directory)
	if !exactPAMServiceName(leaf) || pamDocumentationOrScriptName(leaf) {
		return false
	}
	return true
}

func exactPAMServiceName(value string) bool {
	if value == "" || value == "." || value == ".." {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' ||
			character == '_' || character == '-' || character == '.' {
			continue
		}
		return false
	}
	return true
}

func pamDocumentationOrScriptName(value string) bool {
	lower := strings.ToLower(value)
	if lower == "readme" || strings.HasPrefix(lower, "readme.") {
		return true
	}
	for _, suffix := range []string{
		".bash", ".md", ".markdown", ".pl", ".py", ".rb", ".rst", ".sh", ".txt", ".zsh",
	} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}
