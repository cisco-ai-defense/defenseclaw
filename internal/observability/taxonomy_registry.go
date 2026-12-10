// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package observability

import (
	"github.com/defenseclaw/defenseclaw/internal/observability/taxonomy"
	publicschemas "github.com/defenseclaw/defenseclaw/schemas"
)

// The v8 observability compile of internal/config reads the generated
// registries through taxonomy.Registry, so internal/config links none of this
// package (rel-1-0-10:GAP-1829). Every program that compiles a v8 source links
// this package (internal/config/fullconfig imports it).
func init() {
	taxonomy.Register(taxonomy.Registry{
		IsRegisteredEventName:          IsRegisteredEventName,
		IsRegisteredEventNameForSignal: IsRegisteredEventNameForSignal,
		IsGatewayEvent: func(key ProducerKey) bool {
			_, ok := GatewayEventClassification(key)
			return ok
		},
		IsAuditAction: func(key ProducerKey) bool {
			_, ok := AuditActionClassification(key)
			return ok
		},
		CheckCustomResourceAttributes: func(values map[string]string) error {
			_, err := NewTelemetryCustomResourceAttributes(values)
			return err
		},
	})
	taxonomy.RegisterSchemaAssets(taxonomy.SchemaAssets{
		ConfigV8Schema:      publicschemas.DefenseClawConfigV8Schema,
		TelemetryV8Catalog:  publicschemas.TelemetryV8Catalog,
		TelemetryV8Registry: publicschemas.TelemetryV8Registry,
		TelemetryV8Semconv:  publicschemas.TelemetryV8SemconvLock,
	})
}
