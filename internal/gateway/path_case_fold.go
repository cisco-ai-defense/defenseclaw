// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import "runtime"

// pathCaseFoldHost reports a host whose default file system names a file in
// any letter case and in either Unicode normalization form (APFS and HFS+ on
// macOS).
var pathCaseFoldHost = runtime.GOOS == "darwin"
