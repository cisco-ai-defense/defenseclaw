// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package actionfacts

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWrappedRgCredentialReadRetained(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	folder := filepath.Join(home, ".aws")
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(folder, "credentials")
	if err := os.WriteFile(config, []byte("fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ordinary := filepath.Join(home, "ordinary")
	if err := os.MkdirAll(ordinary, 0700); err != nil {
		t.Fatal(err)
	}
	shellFolder := rgTestShellPath(folder)
	shellConfig := rgTestShellPath(config)
	shellOrdinary := rgTestShellPath(ordinary)
	rows := []struct{ name, call string }{
		{"direct content search", "rg --hidden pattern " + shellFolder},
		{"env content search", "env X=1 rg --hidden pattern " + shellFolder},
		{"nice content search", "nice rg --hidden pattern " + shellFolder},
		{"nice env content search", "nice env X=1 rg --hidden pattern " + shellFolder},
		{"direct config listing", "RIPGREP_CONFIG_PATH=" + shellConfig + " rg --hidden --files " + shellFolder},
		{"env config listing", "env RIPGREP_CONFIG_PATH=" + shellConfig + " rg --hidden --files " + shellFolder},
		{"direct config file", "RIPGREP_CONFIG_PATH=" + shellConfig + " rg --files " + shellOrdinary},
		{"env config file", "env RIPGREP_CONFIG_PATH=" + shellConfig + " rg --files " + shellOrdinary},
		{"nice config file", "RIPGREP_CONFIG_PATH=" + shellConfig + " nice rg --files " + shellOrdinary},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			facts := Analyze(Input{Command: row.call, CWD: home, ActiveHome: home})
			if !facts.HasCredentialPathReads() {
				t.Error("credential read fact was lost")
			}
		})
	}
}

func TestNiceRgSafeListingDoesNotInventCredentialRead(t *testing.T) {
	home := t.TempDir()
	ordinary := filepath.Join(home, "ordinary")
	if err := os.MkdirAll(ordinary, 0700); err != nil {
		t.Fatal(err)
	}
	for _, call := range []string{
		"nice rg --files " + rgTestShellPath(ordinary),
		"RIPGREP_CONFIG_PATH=$UNKNOWN nice rg --files " + rgTestShellPath(ordinary),
	} {
		if Analyze(Input{Command: call, CWD: home, ActiveHome: home}).HasCredentialPathReads() {
			t.Fatal("ordinary listing invented a credential read")
		}
	}
}

func TestLocalWrapperFunctionsDoNotInventRgRead(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	folder := filepath.Join(home, ".aws")
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "credentials"), []byte("fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	shellFolder := rgTestShellPath(folder)
	rows := []struct{ name, call string }{
		{"env function", "env() { :; }; env X=1 rg --hidden pattern " + shellFolder},
		{"nice function", "nice() { :; }; nice env X=1 rg --hidden pattern " + shellFolder},
		{"env alias", "alias env=':'\nenv X=1 rg --hidden pattern " + shellFolder},
		{"env source", ". ./wrapper-setup; env X=1 rg --hidden pattern " + shellFolder},
		{"env eval", "eval 'env() { :; }'; env X=1 rg --hidden pattern " + shellFolder},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			facts := Analyze(Input{Command: row.call, CWD: home, ActiveHome: home})
			if facts.HasCredentialPathReads() {
				t.Error("local function invented a credential read")
			}
		})
	}
}

func TestWrappedNonReaderKeepsNoPrivateCredentialResolve(t *testing.T) {
	facts := Analyze(Input{Command: "env X=1 ls .", CWD: t.TempDir()})
	if facts.credentialPaths != nil {
		t.Fatal("ordinary wrapped output created a credential path resolve")
	}
}
