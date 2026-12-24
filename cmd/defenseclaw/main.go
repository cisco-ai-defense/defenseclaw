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
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	// Its init raises a Windows launcher-guard start to above-normal
	// priority before the CLI packages initialize (GAP-0050).
	_ "github.com/defenseclaw/defenseclaw/cmd/internal/hookpriority"
	// Its init keeps the collector off until main starts (GAP-0050).
	"github.com/defenseclaw/defenseclaw/cmd/internal/initgc"
	"github.com/defenseclaw/defenseclaw/internal/cli"
	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/nativeinstallstate"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/secretclient"
)

var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"

	loadNativeInstallState = nativeinstallstate.LoadForExecutable
)

func main() {
	// Box invokes this tiny trusted path before any normal CLI/config or
	// service startup can read ambient state or print a credential.
	if secretclient.IsInvocation(os.Args[1:]) {
		os.Exit(secretclient.Run(os.Args[3:], os.Stdout, os.Stderr))
	}
	initgc.Restore()
	if handled, code := runDarwinHookQuarantine(os.Args[1:]); handled {
		os.Exit(code)
	}
	// An elevated per-user run creates its files as its user, as the CLI
	// does (GAP-0063); before anything below writes or starts a process.
	managed.UseCurrentUserAsWindowsDefaultOwner(os.Args[1:])
	// The one-line install's Windows Claude Code PreToolUse handler runs this
	// binary as its launcher guard, so a launcher removed in the middle of a
	// turn blocks the next tool call. It runs before anything that could print
	// or fail, so Cursor's argument-free start of the handler gets no answer.
	if code, handled := connector.ClaudeCodeGatewayPreToolGuard(runtime.GOOS, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}
	if handled, code := runWindowsPerUserCLI(); handled {
		os.Exit(code)
	}
	if commandName := releaseCommandNameForExecutable(); commandName != "" {
		cli.SetCommandName(commandName)
	}
	executable, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "defenseclaw: resolve executable path: %v\n", err)
		os.Exit(1)
	}
	environment, packaged, err := nativeGatewayProcessEnvironment(executable, os.Environ())
	if err != nil {
		fmt.Fprintf(os.Stderr, "defenseclaw: validate native install state: %v\n", err)
		os.Exit(1)
	}
	if packaged {
		if err := replaceProcessEnvironment(environment); err != nil {
			fmt.Fprintf(os.Stderr, "defenseclaw: apply native install environment: %v\n", err)
			os.Exit(1)
		}
	}
	// A stray deployment pin exported in a user's shell is not a managed host
	// (a managed service loads a machine-owned config, never a per-user one).
	if home, err := os.UserHomeDir(); err == nil {
		managed.IgnoreUnmanagedPins(config.ConfigPath(), home)
	}
	cli.SetVersion(version)
	cli.SetBuildInfo(commit, date)
	if handled, code := runWindowsService(func(ctx context.Context) int {
		return cli.ExecuteContext(ctx)
	}); handled {
		os.Exit(code)
	}
	os.Exit(cli.Execute())
}

func nativeGatewayProcessEnvironment(executable string, base []string) ([]string, bool, error) {
	state, packaged, err := loadNativeInstallState(executable)
	if err != nil || !packaged {
		return base, packaged, err
	}
	return state.Environment(base), true, nil
}

func replaceProcessEnvironment(environment []string) error {
	os.Clearenv()
	for _, entry := range environment {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || name == "" {
			continue
		}
		if err := os.Setenv(name, value); err != nil {
			return fmt.Errorf("set %s: %w", name, err)
		}
	}
	return nil
}

func releaseCommandNameForExecutable() string {
	executable, err := os.Executable()
	if err != nil {
		return ""
	}
	return releaseCommandNameForPath(executable)
}

func releaseCommandNameForPath(executable string) string {
	base := filepath.Base(executable)
	extension := filepath.Ext(base)
	base = strings.TrimSuffix(base, extension)
	if strings.EqualFold(base, "defenseclaw") {
		return "defenseclaw"
	}
	return ""
}
