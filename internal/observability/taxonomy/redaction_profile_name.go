// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package taxonomy

// RedactionProfileName is a stable route-selectable projection identity
// (internal/observability/redaction.ProfileName). It lives here so that the v8
// plan of internal/config resolves a bucket's local profile without linking
// the redaction runtime (rel-1-0-10:GAP-1829).
type RedactionProfileName string
