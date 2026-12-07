// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import "testing"

func TestGAP2826NullRedirectDependsOnFlavorAndDialect(t *testing.T) {
	for _, row := range []struct {
		flavor  Flavor
		dialect Dialect
		target  string
		want    TargetType
	}{
		{FlavorPOSIX, DialectPOSIX, "/dev/null", TargetNone},
		{FlavorPOSIX, DialectPOSIX, "nul", TargetPath},
		{FlavorPOSIX, DialectPOSIX, "NUL", TargetPath},
		{FlavorWindows, DialectPOSIX, "nul", TargetPath},
		{FlavorWindows, DialectPOSIX, "NUL", TargetPath},
		{FlavorWindows, DialectCMD, "nul", TargetNone},
		{FlavorWindows, DialectPowerShell, "NUL", TargetNone},
	} {
		opts := Options{Flavor: row.flavor, Dialect: row.dialect, Home: "/home/u", CWD: "/home/u/proj"}
		if row.flavor == FlavorWindows {
			opts.Home, opts.CWD = `C:\Users\u`, `C:\Users\u\proj`
		}
		result := Extract(Call{Surface: SurfaceShell, Command: "echo x > " + row.target}, opts)
		found := false
		for _, effect := range result.Effects {
			if effect.Kind != KindWrite {
				continue
			}
			found = true
			if effect.Target.Type != row.want {
				t.Errorf("%s %s %q: target %s, want %s", row.flavor, row.dialect, row.target, effect.Target.Type, row.want)
			}
		}
		if !found {
			t.Errorf("%s %q: no write effect", row.flavor, row.target)
		}
	}
}
