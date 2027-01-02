// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Package grammars serves six MIT-licensed tree-sitter grammars for the
// gotreesitter runtime: Python, JavaScript, TypeScript, TSX, Ruby and Perl.
//
// It replaces github.com/odvcencio/gotreesitter/grammars, which links about
// two hundred scanners (two of them GPL-3.0) and registers them at package
// init. Here nothing runs at init: a grammar is decoded on the first call of its
// function and kept for the life of the process. See ../README.md.
package grammars

import (
	_ "embed"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/odvcencio/gotreesitter"

	grammarruntime "github.com/defenseclaw/defenseclaw/third_party/gotreesitter/grammars/internal/runtime"
)

// SHA-256 of the grammar blobs of gotreesitter v0.59.0. The runtime profiles and
// the parser core's certificates are keyed by the same digests.
const (
	PythonSHA256     = "cde4a67dc6af6e1232dbbd1eab8618478d1d73727020e8a8002542390a452d37"
	JavaScriptSHA256 = "6706f93890f24d8ea90d6a140df5dde29c02ec8a3213bae16e8cc4df37e33ee0"
	TypeScriptSHA256 = "3e0f81584b60292daf0687cd54eefc50146a28a5bf7d3f1cc2c537d683c5c53e"
	TSXSHA256        = "4642dc6a95190584d30ef1928c8dc8b2d72f1b025ef2acaa846090e2b951f42b"
	RubySHA256       = "9f1dc301142506249e7ac340372671f1d5e9ae76b7d378fc049635259bf8fc7f"
	PerlSHA256       = "86d67a0890101c16ea75282116915d7fa983272d4c872f404d9fc87ecd3fdea2"
)

var (
	//go:embed blobs/python.bin
	pythonBlob []byte
	//go:embed blobs/javascript.bin
	javascriptBlob []byte
	//go:embed blobs/typescript.bin
	typescriptBlob []byte
	//go:embed blobs/tsx.bin
	tsxBlob []byte
	//go:embed blobs/ruby.bin
	rubyBlob []byte
	//go:embed blobs/perl.bin
	perlBlob []byte
)

// grammar loads once. It is a plain struct and not a sync.OnceValue because
// a struct literal is static data and a sync.OnceValue is a call at init.
type grammar struct {
	name, sha256 string
	blob         *[]byte

	once sync.Once
	lang *gotreesitter.Language
	err  error
}

var (
	python     = grammar{name: "python", sha256: PythonSHA256, blob: &pythonBlob}
	javascript = grammar{name: "javascript", sha256: JavaScriptSHA256, blob: &javascriptBlob}
	typescript = grammar{name: "typescript", sha256: TypeScriptSHA256, blob: &typescriptBlob}
	tsx        = grammar{name: "tsx", sha256: TSXSHA256, blob: &tsxBlob}
	ruby       = grammar{name: "ruby", sha256: RubySHA256, blob: &rubyBlob}
	perl       = grammar{name: "perl", sha256: PerlSHA256, blob: &perlBlob}
)

var loaded atomic.Int64

// LoadedCount returns how many grammars this process has decoded.
func LoadedCount() int64 { return loaded.Load() }

func (g *grammar) load() (*gotreesitter.Language, error) {
	g.once.Do(func() {
		// Every later call must see an error, not a nil grammar, if Load panics.
		g.err = fmt.Errorf("grammar %s: load did not finish", g.name)
		g.lang, g.err = grammarruntime.Load(g.name, *g.blob, g.sha256)
		if g.err == nil {
			loaded.Add(1)
		}
	})
	return g.lang, g.err
}

// Python returns the Python grammar.
func Python() (*gotreesitter.Language, error) { return python.load() }

// JavaScript returns the JavaScript (and JSX) grammar.
func JavaScript() (*gotreesitter.Language, error) { return javascript.load() }

// TypeScript returns the TypeScript grammar.
func TypeScript() (*gotreesitter.Language, error) { return typescript.load() }

// TSX returns the TypeScript with JSX grammar.
func TSX() (*gotreesitter.Language, error) { return tsx.load() }

// Ruby returns the Ruby grammar.
func Ruby() (*gotreesitter.Language, error) { return ruby.load() }

// Perl returns the Perl grammar.
func Perl() (*gotreesitter.Language, error) { return perl.load() }
