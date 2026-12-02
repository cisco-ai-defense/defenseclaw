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

package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/cli/substratecli/api"
	"github.com/defenseclaw/defenseclaw/internal/cliusage"
)

// TestGAP1182BundleRefusalSaysWhy: a refused bundle apply (422) prints the
// cluster's reason text, not only "the cluster answered 422 (key_unknown)",
// and keeps exit code 1.
func TestGAP1182BundleRefusalSaysWhy(t *testing.T) {
	err := substrateBundleFail(&api.Error{Status: 422, Reason: "key_unknown", Path: "bundle",
		Detail: "bundle key_unknown: key hme-2 is not a trust anchor key"})
	msg := err.Error()
	if !strings.Contains(msg, "key hme-2 is not a trust anchor key") || !strings.Contains(msg, "(key_unknown)") {
		t.Fatalf("message %q does not say why the bundle was refused", msg)
	}
	if strings.Contains(msg, "bundle key_unknown:") || strings.Contains(msg, "answered 422") {
		t.Fatalf("message %q repeats the raw answer", msg)
	}
	var ec *cliusage.ExitCodeError
	if !errors.As(err, &ec) || ec.ExitCode() != 1 {
		t.Fatalf("exit code: %v", err)
	}
	// No detail (an older gateway): the reason alone, still not a bare status.
	if msg := substrateBundleFail(&api.Error{Status: 422, Reason: "version_not_newer"}).Error(); !strings.Contains(msg, "refused the bundle (version_not_newer)") {
		t.Fatalf("no-detail message %q", msg)
	}
	// Control characters in the detail are not printed raw.
	if msg := substrateBundleFail(&api.Error{Status: 422, Reason: "stage_invalid", Detail: "bad\x1b[2Jstage"}).Error(); strings.Contains(msg, "\x1b") {
		t.Fatalf("raw escape in %q", msg)
	}
}
