// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import "os"

// fileID is 0 on Windows, which has no Shirudo: a shrunk file still resets
// the reader.
func fileID(os.FileInfo) uint64 { return 0 }
