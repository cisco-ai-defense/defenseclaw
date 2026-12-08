// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Package sandboxname holds the name grammar shared by sandbox backends.
package sandboxname

import "github.com/defenseclaw/defenseclaw/internal/lazyregexp"

var pattern = lazyregexp.New(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Valid reports a DNS-label sandbox name of at most 63 bytes.
func Valid(name string) bool { return pattern.MatchString(name) }
