// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package fsres

import (
	"errors"
	"io/fs"
	"maps"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/effects"
)

func TestClientResolvesEvidenceAndFailsClosedWhenMissingOrIncomplete(t *testing.T) {
	evidence := map[string]string{
		clientCWDKey:                                           "/home/alice/proj",
		"/home/alice/proj/out.txt":                             "/home/alice/proj/out.txt",
		"/home/alice/proj/link.txt":                            "/home/alice/.ssh/authorized_keys",
		"/home/alice/proj/replaced":                            "/home/alice/proj/replaced",
		clientReplacedLinkPrefix + "/home/alice/proj/replaced": "1",
		"/home/alice/proj/bad":                                 "?",
		clientDirectoryFactPrefix + "/home/alice/proj":         "/home/alice/proj",
	}
	c := NewClient(evidence, "/home/alice/proj")
	if c.Incomplete() {
		t.Fatal("complete evidence reported Incomplete")
	}

	// Plain target -> LinkNone, no Physical rewrite.
	gotPlain := c.Resolve("/home/alice/proj/out.txt", effects.FlavorPOSIX)
	if gotPlain.Link != effects.LinkNone || gotPlain.Physical != "" || gotPlain.Unanswered {
		t.Errorf("plain client entry = %+v", gotPlain)
	}

	// Linked target -> LinkFollowed + Physical.
	gotLink := c.Resolve("/home/alice/proj/link.txt", effects.FlavorPOSIX)
	if gotLink.Link != effects.LinkFollowed || gotLink.Physical != "/home/alice/.ssh/authorized_keys" || gotLink.Unanswered {
		t.Errorf("linked client entry = %+v", gotLink)
	}

	// Replaced link fact -> IsSymlink Yes.
	gotRep := c.Resolve("/home/alice/proj/replaced", effects.FlavorPOSIX)
	if gotRep.Link != effects.LinkNone || gotRep.IsSymlink != Yes {
		t.Errorf("replaced link entry = %+v", gotRep)
	}

	// Directory fact -> Exists Yes, IsDir Yes.
	gotDir := c.Resolve("/home/alice/proj", effects.FlavorPOSIX)
	if gotDir.Link != effects.LinkNone || gotDir.Exists != Yes || gotDir.IsDir != Yes {
		t.Errorf("dir fact entry = %+v", gotDir)
	}

	// "?" entry -> fail closed with Unanswered.
	gotBad := c.Resolve("/home/alice/proj/bad", effects.FlavorPOSIX)
	if gotBad.Link != effects.LinkUnresolved || !gotBad.Unanswered {
		t.Errorf("unresolved client entry = %+v, want unresolved+unanswered", gotBad)
	}

	// Missing entry -> fail closed with Unanswered.
	gotMissing := c.Resolve("/home/alice/proj/undescribed.txt", effects.FlavorPOSIX)
	if gotMissing.Link != effects.LinkUnresolved || !gotMissing.Unanswered {
		t.Errorf("missing client entry = %+v, want unresolved+unanswered", gotMissing)
	}

	// Client never implements Lstatter and never touches local disk.
	if _, ok := any(c).(Lstatter); ok {
		t.Fatal("Client must not implement Lstatter")
	}
	if _, err := LstatFrom(c, "/etc/hosts"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("LstatFrom(Client) err = %v, want ErrPermission", err)
	}
}

func TestClientEvidenceInCWDSpelling(t *testing.T) {
	orig := map[string]string{
		clientCWDKey:                            "/tmp/proj",
		clientDirectoryFactPrefix + "/tmp/proj": "/private/tmp/proj",
		"/tmp/proj/out.txt":                     "/private/tmp/proj/out.txt",
		"/tmp/proj/link.txt":                    "/home/alice/.ssh/authorized_keys",
		"/tmp/proj/sub/../escape":               "/home/alice/.ssh/authorized_keys",
		"/private/tmp/proj/keep.txt":            "/private/tmp/proj/explicit.txt",
		"/tmp/proj/keep.txt":                    "/private/tmp/proj/should-not-overwrite.txt",
	}
	snapshot := maps.Clone(orig)
	c := NewClient(orig, "/private/tmp/proj")

	// Caller map must not be mutated.
	if !maps.Equal(orig, snapshot) {
		t.Fatal("NewClient mutated caller evidence map")
	}

	// Clean entry under logical CWD is reachable under physical CWD.
	gotPlain := c.Resolve("/private/tmp/proj/out.txt", effects.FlavorPOSIX)
	if gotPlain.Link != effects.LinkNone || gotPlain.Physical != "" || gotPlain.Unanswered {
		t.Errorf("respelled plain = %+v, want LinkNone", gotPlain)
	}

	// Linked entry under logical CWD resolves under physical CWD too.
	gotLink := c.Resolve("/private/tmp/proj/link.txt", effects.FlavorPOSIX)
	if gotLink.Link != effects.LinkFollowed || gotLink.Physical != "/home/alice/.ssh/authorized_keys" {
		t.Errorf("respelled link = %+v, want LinkFollowed to authorized_keys", gotLink)
	}

	// Existing physical entry is never overwritten by logical alias.
	gotKeep := c.Resolve("/private/tmp/proj/keep.txt", effects.FlavorPOSIX)
	if gotKeep.Link != effects.LinkFollowed || gotKeep.Physical != "/private/tmp/proj/explicit.txt" {
		t.Errorf("existing physical entry = %+v, want explicit.txt", gotKeep)
	}

	// Unclean ".." tail under logical CWD is NOT respelled onto physical CWD.
	gotUnclean := c.Resolve("/private/tmp/proj/sub/../escape", effects.FlavorPOSIX)
	if gotUnclean.Link != effects.LinkUnresolved || !gotUnclean.Unanswered {
		t.Errorf("unclean .. tail = %+v, want unresolved+unanswered", gotUnclean)
	}
}

func TestClientIncompleteEvidenceFailsClosed(t *testing.T) {
	// Nil evidence (missing header under ProtectedHomeHook).
	nilClient := NewClient(nil, "/home/alice")
	if !nilClient.Incomplete() {
		t.Fatal("nil evidence must be Incomplete")
	}
	if got := nilClient.Resolve("/home/alice/x", effects.FlavorPOSIX); got.Link != effects.LinkUnresolved || !got.Unanswered {
		t.Errorf("nil evidence resolve = %+v, want unresolved+unanswered", got)
	}

	// Truncated evidence: explicit entry still resolves, omitted entry fails closed.
	trunc := NewClient(map[string]string{
		clientTruncatedKey: "1",
		"/home/alice/l":    "/home/alice/.ssh/authorized_keys",
	}, "/home/alice")
	if !trunc.Incomplete() {
		t.Fatal("truncated evidence must be Incomplete")
	}
	if got := trunc.Resolve("/home/alice/l", effects.FlavorPOSIX); got.Link != effects.LinkFollowed || got.Physical != "/home/alice/.ssh/authorized_keys" {
		t.Errorf("truncated explicit entry = %+v", got)
	}
	if got := trunc.Resolve("/home/alice/omitted", effects.FlavorPOSIX); got.Link != effects.LinkUnresolved || !got.Unanswered {
		t.Errorf("truncated omitted entry = %+v, want unresolved+unanswered", got)
	}
}
