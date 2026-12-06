// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package kernelpolicy

// RootTrusted reports whether path, every folder on the way and every link
// it follows are root-owned and not writable by group or others (always
// false on Windows). The Shirudo backend checks its runtime binary, rules
// file and export file with it.
func RootTrusted(path string) bool { return pathTrustedFor(path, 0) }
