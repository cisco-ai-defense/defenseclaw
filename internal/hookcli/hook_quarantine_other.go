// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hookcli

import "github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"

func applyNativeAgentQuarantine(*hookexec.Options) {}
