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
	"net/http"
	"strings"
)

// ReasonEmergencyStop is the canonical reason of everything the Emergency
// Stop sandbox layer does: the refusal of a sandbox create, start, restart
// or bind (HTTP 410, Error.Detail), the refusal of a relayed call of a
// suspended registration, the egress proxy's refusal while a sandbox is
// suspended, and the activity feed's lifecycle event. The managed relay
// protocol uses the same token (sandboxrelay.ReasonEmergencyStop).
const ReasonEmergencyStop = "sandbox_emergency_stop"

// emergencyStopLead starts every user sentence of the sandbox layer, so a
// person never takes an Emergency Stop for an ordinary policy refusal.
const emergencyStopLead = "Emergency Stop is engaged"

// maxEmergencyStopWhy bounds the directive reason a sentence quotes.
const maxEmergencyStopWhy = 300

// EmergencyStopMessage is the user sentence of an Emergency Stop refusal
// or suspension. why is the directive's reason as the gateway gave it (""
// when it gave none); it is made printable and bounded.
func EmergencyStopMessage(why string) string {
	why = strings.TrimSpace(DisplayText(why))
	if len(why) > maxEmergencyStopWhy {
		why = strings.ToValidUTF8(why[:maxEmergencyStopWhy], "") + "..."
	}
	const tail = "; sandboxes cannot start and running ones lose web egress until it is released"
	if why == "" {
		return emergencyStopLead + ": your organization halted AI agent sandboxes on this computer" + tail
	}
	return emergencyStopLead + " (" + why + ")" + tail
}

// EmergencyStopRefusal is the structured refusal of a sandbox create, start
// or restart while Emergency Stop covers it: HTTP 410 with
// ReasonEmergencyStop in Detail, the status the managed gateway answers a
// relayed call of a suspended registration with.
func EmergencyStopRefusal(why string) *Error {
	return &Error{Code: CodeAdminViolation, Status: http.StatusGone, Message: EmergencyStopMessage(why), Detail: ReasonEmergencyStop}
}

// IsEmergencyStop reports an Emergency Stop refusal (EmergencyStopRefusal).
func IsEmergencyStop(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Detail == ReasonEmergencyStop
}
