// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

// userSentences is an error whose text is one or more whole sentences shown
// to the user as they are: it may end with a period, which an ordinary Go
// error string does not.
type userSentences string

func (s userSentences) Error() string { return string(s) }
