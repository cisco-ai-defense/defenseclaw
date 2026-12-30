// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package unixidentity

import "testing"

func TestParsePasswdLine(t *testing.T) {
	account, err := ParsePasswdLine("alice:x:1001:1002:Alice Example,,,:/home/alice:/bin/bash\n")
	if err != nil {
		t.Fatal(err)
	}
	want := Account{Name: "alice", UID: 1001, GID: 1002, Gecos: "Alice Example,,,", Home: "/home/alice", Shell: "/bin/bash"}
	if account != want {
		t.Fatalf("ParsePasswdLine = %+v, want %+v", account, want)
	}
	for _, bad := range []string{
		"",
		"alice:x:1001:1002:/home/alice:/bin/bash",          // 6 fields
		"alice:x:1001:1002:g:/home/alice:/bin/bash:extra",  // 8 fields
		":x:1001:1002:g:/home/alice:/bin/bash",             // empty name
		"al ice:x:1001:1002:g:/home/alice:/bin/bash",       // space
		"alice:x:-1:1002:g:/home/alice:/bin/bash",          // negative
		"alice:x:1001:abc:g:/home/alice:/bin/bash",         // non-numeric gid
		"alice:x:99999999999:1002:g:/home/alice:/bin/bash", // overflow
		"alice:x:4294967295:1002:g:/home/alice:/bin/bash",  // (uid_t)-1
		"ali/ce:x:1001:1002:g:/home/alice:/bin/bash",       // slash
	} {
		if _, err := ParsePasswdLine(bad); err == nil {
			t.Errorf("ParsePasswdLine(%q) accepted a malformed entry", bad)
		}
	}
}
