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

package hookexec

import (
	"path/filepath"
	"runtime"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop/latch"
)

// emergencyLatchNow returns the wall clock used when evaluating latch files.
// Kept separate from Options.Now, which failure-log tests may block to
// synchronize asynchronous log writes.
var emergencyLatchNow = time.Now

// emergencyLatchCheck evaluates the zero-PII public Emergency Stop outage latch
// for opts. Secure Client hooks are deliberately excluded in M1-M4 so their
// fail-open contract and outage golden rows stay byte-identical.
func emergencyLatchCheck(opts Options) latch.Result {
	if opts.SecureClient {
		return latch.Result{}
	}
	if opts.ManagedEnterprise {
		path := managedEmergencyLatchPath()
		if path == "" {
			return latch.Result{}
		}
		return latch.Check(path, opts.Connector, emergencyLatchNow(), latch.Options{
			RequireTrustedOwner: runtime.GOOS != "windows",
			TrustCheck:          managedEmergencyLatchTrustCheck,
		})
	}
	if opts.Home == "" {
		return latch.Result{}
	}
	return latch.Check(filepath.Join(opts.Home, ".emergency-stop"), opts.Connector, emergencyLatchNow(), latch.Options{})
}

// emergencyLatchActive reports whether an engaged (or corrupt/untrusted)
// Emergency Stop outage latch requires failing closed for opts, overriding any
// administrator hook_fail_mode: open.
func emergencyLatchActive(opts Options) bool {
	return emergencyLatchCheck(opts).Held
}

// emergencyLatchHeldWithin bounds emergencyLatchActive by wait for watchdog and
// no-answer deadline checks (a check that exceeds wait fails closed).
func emergencyLatchHeldWithin(opts Options, wait time.Duration) bool {
	return heldWithin(func() bool { return emergencyLatchActive(opts) }, wait)
}
