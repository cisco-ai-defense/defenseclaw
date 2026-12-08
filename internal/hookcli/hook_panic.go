// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"os"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
)

// RecoverHookPanic is deferred by the hook entrypoints (defenseclaw-hook's
// main and the hook subcommand). It turns a panic into the hook's failure
// decision (hookexec.HookPanicExit) instead of Go's stack dump on stderr,
// which an agent would show the user as the block message.
func RecoverHookPanic() {
	if recovered := recover(); recovered != nil {
		os.Exit(hookPanicExit(os.Args[1:], recovered))
	}
}

// hookPanicExit reads the connector, event and managed flag straight from
// args: a panic may come before Cobra parsed them. A Codex notification is
// best-effort and exits 0 silently.
func hookPanicExit(args []string, recovered any) int {
	if len(args) > 0 && args[0] == "notify" {
		return 0
	}
	return hookexec.HookPanicExit(hookPanicOptions(args), recovered)
}

// hookPanicOptions are the hook options a panic answers with, read from args.
func hookPanicOptions(args []string) hookexec.Options {
	managed := hookPanicManagedFlag(args)
	return hookexec.Options{
		Connector:         strings.ToLower(strings.TrimSpace(hookPanicFlagValue(args, "--connector"))),
		Event:             hookPanicFlagValue(args, "--event"),
		ManagedEnterprise: managed,
		SecureClient:      managed && hookPanicSecureClientHost(),
		// The Windows standalone binary on a Secure Client host is no Secure
		// Client hook (hook.go sets the same flag): its panic keeps the
		// standalone closed answer.
		ExplainUnenrolledAccount: managed && hookPanicStandaloneHook(),
	}
}

// hookPanicStandaloneHook is implicitEnterpriseManagedHook for the panic
// path. A check that panics itself counts as no standalone hook, so a
// Secure Client hook's answer never changes.
func hookPanicStandaloneHook() (standalone bool) {
	defer func() {
		if recover() != nil {
			standalone = false
		}
	}()
	return implicitEnterpriseManagedHook()
}

// hookPanicSecureClientHost is the hook's Secure Client host check
// (secureClientHost, as armHookAnswerWatchdog uses it), for the block
// sentence of a managed panic (GAP-0074). A check that panics itself counts
// as a Secure Client host, so that host's sentence never changes.
func hookPanicSecureClientHost() (secureClient bool) {
	defer func() {
		if recover() != nil {
			secureClient = true
		}
	}()
	return SecureClientHost()
}

func hookPanicFlagValue(args []string, flag string) string {
	value := ""
	for index := 0; index < len(args); index++ {
		switch arg := args[index]; {
		case arg == flag && index+1 < len(args):
			index++
			value = args[index]
		case strings.HasPrefix(arg, flag+"="):
			value = strings.TrimPrefix(arg, flag+"=")
		}
	}
	return value
}

func hookPanicManagedFlag(args []string) bool {
	for _, arg := range args {
		if arg == "--enterprise-managed" || arg == "--enterprise-managed=true" {
			return true
		}
	}
	return false
}
