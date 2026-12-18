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

package sandboxapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

// The Emergency Stop refusal is a 410 with the canonical reason, says it is
// an Emergency Stop and quotes the directive's reason bounded and
// printable; it is recognized through wrapping.
func TestEmergencyStopRefusal(t *testing.T) {
	err := EmergencyStopRefusal("INC-1: pause\x1b[31m agents")
	if err.HTTPStatus() != http.StatusGone || err.Detail != ReasonEmergencyStop || err.Code != CodeAdminViolation {
		t.Fatalf("refusal = %+v", err)
	}
	if !strings.HasPrefix(err.Message, "Emergency Stop is engaged (INC-1: pause") || strings.Contains(err.Message, "\x1b") {
		t.Fatalf("message = %q", err.Message)
	}
	if !IsEmergencyStop(fmt.Errorf("start: %w", err)) || IsEmergencyStop(errors.New("x")) ||
		IsEmergencyStop(&Error{Code: CodeAdminViolation, Detail: "sandbox_not_allowed"}) {
		t.Fatal("IsEmergencyStop")
	}
	if msg := EmergencyStopMessage(""); !strings.HasPrefix(msg, "Emergency Stop is engaged: ") {
		t.Fatalf("message without a reason = %q", msg)
	}
	long := EmergencyStopMessage(strings.Repeat("é", 400))
	if !utf8.ValidString(long) || len(long) > 2*maxEmergencyStopWhy+200 {
		t.Fatalf("a long reason is not bounded: %d bytes", len(long))
	}
}
