// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package schemas

import (
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

// TestGAP2304GatewaylogSchemaCopiesKeepLFInAWindowsCheckout is
// rel-1-0-10:GAP-2304. internal/gatewaylog/schemas holds copies of the event
// schemas that tests compare byte for byte with schemas/. .gitattributes pins
// the canonical files to eol=lf; a copy that is not pinned too is checked out
// with CRLF under core.autocrlf=true and the byte comparison fails on the
// Windows Go suite (TestGatewayEventEnvelopeInternalCopyMatchesCanonical).
// The rule is read from .gitattributes (the last line that matches wins), so
// the test is red on any host the moment a copy loses its pin, not only on a
// Windows checkout.
func TestGAP2304GatewaylogSchemaCopiesKeepLFInAWindowsCheckout(t *testing.T) {
	root := ".."
	raw, err := os.ReadFile(filepath.Join(root, ".gitattributes"))
	if err != nil {
		t.Fatal(err)
	}
	type rule struct{ pattern, attrs string }
	var rules []rule
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		rules = append(rules, rule{pattern: f[0], attrs: " " + strings.Join(f[1:], " ") + " "})
	}
	attrsOf := func(rel string) string {
		got := ""
		for _, r := range rules {
			if ok, _ := path.Match(r.pattern, rel); ok {
				got = r.attrs
			}
		}
		return got
	}
	copies, err := filepath.Glob(filepath.Join(root, "internal", "gatewaylog", "schemas", "*.json"))
	if err != nil || len(copies) == 0 {
		t.Fatalf("no schema copies under internal/gatewaylog/schemas (err %v)", err)
	}
	for _, c := range copies {
		name := filepath.Base(c)
		canonical := path.Join("schemas", name)
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(canonical))); err != nil {
			continue // no canonical twin, nothing is compared byte for byte
		}
		for _, rel := range []string{canonical, path.Join("internal", "gatewaylog", "schemas", name)} {
			if !strings.Contains(attrsOf(rel), " eol=lf ") {
				t.Errorf("%s is compared byte for byte with its twin but .gitattributes does not pin it to eol=lf (attributes %q)", rel, strings.TrimSpace(attrsOf(rel)))
			}
		}
	}
}
