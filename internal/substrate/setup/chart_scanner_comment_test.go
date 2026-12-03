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

package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The release publishes and signs the skill scanner sidecar image and pins
// its digest in the chart (scripts/release/substrate-images.sh), so the
// chart's own comment must not tell an administrator it is unpublished.
func TestChartSkillScannerCommentSaysTheImageIsPublished(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(chartDir, "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(strings.ReplaceAll(string(raw), "#", " ")), " ")
	if strings.Contains(text, "image is not published yet") {
		t.Error("values.yaml still says the skill scanner image is not published yet")
	}
	if !strings.Contains(text, "Each release publishes the sidecar image, signed with cosign") {
		t.Error("values.yaml does not say the release publishes the signed skill scanner image")
	}
}
