// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

// Command v8compileprobe compiles one v8 source with config.ParseCompileObservabilityV8
// and prints the verdict class (TestV8ObservabilityCompileVerdictPerLinkSet).
// Built without tags it links internal/config as the hook does: no
// internal/config/fullconfig. With -tags v8probefull it links fullconfig, as
// every other program that links internal/config does.
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: v8compileprobe <config.yaml> <data-dir>")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	_, err = config.ParseCompileObservabilityV8(os.Args[1], raw, config.ObservabilityV8CompileOptions{DefaultDataDir: os.Args[2]})
	fmt.Println(verdict(err))
}

func verdict(err error) string {
	var (
		schemaError   *config.V8SchemaError
		semanticError *config.V8SemanticError
	)
	switch {
	case err == nil:
		return "accepted"
	case strings.Contains(err.Error(), "not linked into this program"):
		return "refused:not-linked"
	case errors.As(err, &schemaError):
		return "refused:schema"
	case errors.As(err, &semanticError) && strings.Contains(err.Error(), "unregistered"):
		return "refused:semantic:unregistered"
	case errors.As(err, &semanticError):
		return "refused:semantic"
	default:
		return "refused:other"
	}
}
