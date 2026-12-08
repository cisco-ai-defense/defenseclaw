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

//go:build !windows

package install

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func privateStageParent(dataDir string) (string, error) {
	return privateStageParentWithSync(dataDir, syncStageDirectory)
}

func TestStageRejectsLinkedDataAncestorBeforeDownload(t *testing.T) {
	root := t.TempDir()
	realRoot := filepath.Join(root, "real")
	realData := filepath.Join(realRoot, "data")
	if err := os.MkdirAll(realData, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := privateStageParent(realData); err != nil {
		t.Fatalf("private direct data root refused: %v", err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(realRoot, alias); err != nil {
		t.Fatal(err)
	}
	linkedData := filepath.Join(alias, "data")
	_, err := Stage(context.Background(), linkedData, "linux", "amd64", staticTransport{body: []byte("download must not start")})
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("linked data ancestor accepted before the download check: %v", err)
	}
}
