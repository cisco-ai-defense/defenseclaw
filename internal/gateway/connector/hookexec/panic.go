// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"fmt"
	"io"
)

// managedHookInternalErrorReason is the stable reason of a managed hook that
// panicked. The value and stack are never recorded: they can carry payload
// or path fragments.
const managedHookInternalErrorReason = "managed hook internal error"

// HookPanicExit is the decision of a hook entrypoint that recovered a panic,
// for os.Exit. A managed hook records a boundary decision and fails closed
// with the connector's fail-closed output and one fixed sentence, and prints
// no stack: agents show hook stderr to the user. The failure path's own
// diagnostic is discarded. An unmanaged hook prints one line and exits 2, the
// exit status an unrecovered panic had.
//
// A Secure Client hook (opts.SecureClient) never fails closed
// (secureClientFailsOpen): its panic is recorded and the call is allowed,
// with nothing on the agent's stderr.
func HookPanicExit(opts Options, recovered any) int {
	opts = withDefaults(opts)
	if !opts.ManagedEnterprise {
		fmt.Fprintf(opts.Stderr, "defenseclaw: hook internal error: %q\n", fmt.Sprint(recovered))
		return blockExit
	}
	if secureClientFailsOpen(opts) {
		sp, ok := specFor(opts.Connector)
		if !ok {
			return 0
		}
		return failUnreachable(opts, sp, "open", managedHookInternalErrorReason)
	}
	message := managedHookPanicMessage(opts)
	// Every other managed hook answers as before the Secure Client host
	// check was passed in (GAP-0074).
	opts.SecureClient = false
	stderr := opts.Stderr
	sp, ok := specFor(opts.Connector)
	if !ok {
		fmt.Fprintln(stderr, message)
		return blockExit
	}
	opts.Stderr = io.Discard
	code := failUnreachable(opts, sp, "closed", managedHookInternalErrorReason)
	fmt.Fprintln(stderr, message)
	return code
}

// managedHookPanicMessage is the block sentence of a standalone managed hook
// that panicked: DefenseClaw's own text that the check failed internally. It
// is not one of managedStandaloneFailClosedText's causes: that text is also
// the stdout reason some connectors (Hermes) give on every managed host.
func managedHookPanicMessage(opts Options) string {
	return "DefenseClaw blocked this " + hookEventSubject(opts.Event) +
		": the DefenseClaw hook stopped on an internal error before it could finish checking it." +
		" Try again; if this continues, contact your administrator."
}
