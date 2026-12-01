// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package observability

import "github.com/defenseclaw/defenseclaw/internal/observability/taxonomy"

// The runtime capability tuple lives in internal/observability/taxonomy
// (semantic_profile.go there); these are its names here.
const (
	RuntimeSemanticProfileID                 = taxonomy.RuntimeSemanticProfileID
	RuntimeTraceSchemaVersion                = taxonomy.RuntimeTraceSchemaVersion
	RuntimeGenAISemconvProfile               = taxonomy.RuntimeGenAISemconvProfile
	RuntimeOpenInferenceProfile              = taxonomy.RuntimeOpenInferenceProfile
	RuntimeOpenInferenceCompatibilityProfile = taxonomy.RuntimeOpenInferenceCompatibilityProfile
	RuntimeGalileoCompatibilityProfile       = taxonomy.RuntimeGalileoCompatibilityProfile
	RuntimeLocalObservabilityDestination     = taxonomy.RuntimeLocalObservabilityDestination
	RuntimeLocalObservabilityProfile         = taxonomy.RuntimeLocalObservabilityProfile
)
