// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package ipc

import (
	"context"
	"net"

	"github.com/defenseclaw/defenseclaw/internal/ipc/securedlisten"
)

// ListenSpec describes a local socket to bind with this package's
// hardening discipline. Re-exported from internal/ipc/securedlisten so
// callers that only need secured socket binding do not pull in the full
// UI IPC server or gateway graph.
type ListenSpec = securedlisten.ListenSpec

// ListenSecured binds a local socket with this package's hardening
// discipline.
func ListenSecured(ctx context.Context, spec ListenSpec) (net.Listener, error) {
	return securedlisten.ListenSecured(ctx, spec)
}
