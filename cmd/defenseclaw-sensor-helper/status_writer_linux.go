//go:build linux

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

package main

import (
	"context"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelbackend/shirudo"
	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
)

func writeShirudoStatus() error {
	return shirudo.WriteStatusFile(context.Background(), shirudo.RuntimeRunner(kernelpolicy.RootTrusted))
}
