// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func flagSummary(cmd *cobra.Command) string {
	var b strings.Builder
	cmd.Flags().VisitAll(func(f *pflag.Flag) { b.WriteString(f.Name + "|" + f.Usage + "|" + f.DefValue + "\n") })
	return b.String()
}

// `enterprise linux kernel` is the command; `enterprise linux tetragon`, its
// old name, stays as a hidden alias with the same actions, flags and code,
// and says so on stderr. The new name prints nothing extra.
func TestUnixKernelCommandAndTetragonAlias(t *testing.T) {
	kernel, _, err := rootCmd.Find([]string{"enterprise", "linux", "kernel"})
	if err != nil || kernel.Name() != "kernel" || kernel.Hidden {
		t.Fatalf("enterprise linux kernel: %v hidden=%v", err, kernel != nil && kernel.Hidden)
	}
	alias, _, err := rootCmd.Find([]string{"enterprise", "linux", "tetragon"})
	if err != nil || alias.Name() != "tetragon" || !alias.Hidden {
		t.Fatalf("enterprise linux tetragon: %v", err)
	}
	if kernel.Long != alias.Long || kernel.Short != alias.Short {
		t.Fatal("the alias does not describe the same command")
	}
	for _, action := range []string{"verify", "status", "pause", "resume", "shield-policy"} {
		k, _, err1 := rootCmd.Find([]string{"enterprise", "linux", "kernel", action})
		a, _, err2 := rootCmd.Find([]string{"enterprise", "linux", "tetragon", action})
		if err1 != nil || err2 != nil || k.Name() != action || a.Name() != action {
			t.Fatalf("%s: %v %v", action, err1, err2)
		}
		if k.Short != a.Short || flagSummary(k) != flagSummary(a) {
			t.Fatalf("%s: alias differs:\n%s\nvs\n%s", action, flagSummary(k), flagSummary(a))
		}
		var kernelErr, aliasErr bytes.Buffer
		k.SetErr(&kernelErr)
		a.SetErr(&aliasErr)
		if kernel.PersistentPreRunE != nil {
			if err := kernel.PersistentPreRunE(k, nil); err != nil {
				t.Fatal(err)
			}
		}
		if err := alias.PersistentPreRunE(a, nil); err != nil {
			t.Fatal(err)
		}
		k.SetErr(nil)
		a.SetErr(nil)
		if kernelErr.Len() != 0 {
			t.Fatalf("kernel %s printed %q", action, kernelErr.String())
		}
		if lines := strings.Split(strings.TrimSpace(aliasErr.String()), "\n"); len(lines) != 1 ||
			!strings.Contains(lines[0], "`enterprise linux tetragon` is the old name of `enterprise linux kernel`") {
			t.Fatalf("alias %s stderr = %q", action, aliasErr.String())
		}
	}
	if cmd, _, err := rootCmd.Find([]string{"enterprise", "macos", "kernel"}); err == nil && cmd.Name() == "kernel" {
		t.Fatal("the kernel controls are Linux only; the macOS group must not have them")
	}
}
