// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package connector

import _ "embed"

//go:embed hooks/_secure-client-quarantine.sh
var secureClientShellQuarantine string
