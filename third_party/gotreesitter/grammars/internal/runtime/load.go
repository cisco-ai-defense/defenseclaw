// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Package grammarruntime holds the scanners, tables and load steps of
// gotreesitter's grammars/runtime package for six grammars. The package
// keeps upstream's name because the parser core compares the scanner's type
// name (grammarruntime.PythonExternalScanner) with its certificate.
package grammarruntime

import (
	"crypto/sha256"
	"fmt"
	"sync"

	"github.com/odvcencio/gotreesitter"
)

var registerOnce sync.Once

// Load decodes a grammar blob and attaches the scanner, external lex states,
// reserved words and runtime profile of name, in the order of upstream's
// embedded loader. It refuses a blob whose SHA-256 is not want.
func Load(name string, blob []byte, want string) (*gotreesitter.Language, error) {
	registerOnce.Do(registerAll)
	sum := sha256.Sum256(blob)
	if got := fmt.Sprintf("%x", sum); got != want {
		return nil, fmt.Errorf("grammar %s: blob SHA-256 %s, want %s", name, got, want)
	}
	lang, err := decodeLanguageBlobData(name+".bin", blob)
	if err != nil {
		return nil, err
	}
	if !attachExternalScannerForLanguage(name, lang) {
		return nil, fmt.Errorf("grammar %s: no external scanner", name)
	}
	attachRegisteredExternalLexStates(name, lang)
	if !attachBuiltinLanguageRuntimeProfile(name, sum, lang) {
		return nil, fmt.Errorf("grammar %s: no runtime profile for blob %s", name, want)
	}
	return lang, nil
}
