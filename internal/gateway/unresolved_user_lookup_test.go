// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"testing"
)

func TestLocalAccountAbsenceRequiresDefiniteLocalGetentMiss(t *testing.T) {
	for _, row := range []struct {
		name, sources string
		status        int
		err           error
		want          bool
	}{
		{"local not found", "passwd: files\n", 2, nil, true},
		{"local systemd not found", "passwd: files systemd\n", 2, nil, true},
		{"systemd alone is not a file source", "passwd: systemd\n", 2, nil, false},
		{"local account found", "passwd: files\n", 0, nil, false},
		{"directory account source", "passwd: files sss\n", 2, nil, false},
		{"NIS account source", "passwd: files nis\n", 2, nil, false},
		{"getent error", "passwd: files\n", -1, errors.New("unavailable"), false},
		{"getent timeout", "passwd: files\n", -1, context.DeadlineExceeded, false},
		{"unknown account source", "passwd: files [NOTFOUND=return] unknown\n", 2, nil, false},
		{"invalid account word", "passwd: files\n", 2, nil, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			account := "absentfixture"
			if row.name == "invalid account word" {
				account = "-option"
			}
			got := localAccountNotFound(account, []byte(row.sources), func(context.Context, string) (int, error) {
				return row.status, row.err
			})
			if got != row.want {
				t.Fatalf("definite absence=%t want %t", got, row.want)
			}
		})
	}
}

func TestNumericTildeCannotUseGetentMiss(t *testing.T) {
	got := localAccountNotFound("9", []byte("passwd: files\n"), func(context.Context, string) (int, error) {
		return 2, nil
	})
	if got {
		t.Fatal("numeric tilde may expand to a Bash directory-stack entry")
	}
}
