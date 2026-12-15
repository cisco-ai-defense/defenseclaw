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

package taxonomy

import "sync/atomic"

// SchemaAssets supplies the embedded JSON/YAML schema assets that
// internal/config reads when compiling or validating v8 observability config.
// Both internal/observability and internal/config/v8schema register them at
// init so slim binaries (defenseclaw-hook, defenseclaw-sensor-helper) that
// link neither package do not embed the schemas package.
type SchemaAssets struct {
	ConfigV8Schema      func() []byte
	TelemetryV8Catalog  func() []byte
	TelemetryV8Registry func() []byte
	TelemetryV8Semconv  func() []byte
}

var registeredSchemaAssets atomic.Pointer[SchemaAssets]

// RegisterSchemaAssets installs the embedded schema asset loaders.
// Safe to call from both internal/observability and internal/config/v8schema.
func RegisterSchemaAssets(assets SchemaAssets) {
	if assets.ConfigV8Schema == nil || assets.TelemetryV8Catalog == nil ||
		assets.TelemetryV8Registry == nil || assets.TelemetryV8Semconv == nil {
		panic("taxonomy: RegisterSchemaAssets with a nil loader")
	}
	a := assets
	registeredSchemaAssets.CompareAndSwap(nil, &a)
}

// RegisteredSchemaAssets returns the registered schema asset loaders, or nil
// when no schema-bearing package was linked into this binary.
func RegisteredSchemaAssets() *SchemaAssets {
	return registeredSchemaAssets.Load()
}
