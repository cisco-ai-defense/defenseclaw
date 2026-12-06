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

package gateway

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/configwrite"
)

// On a chart install config.yaml is a read-only ConfigMap mount: every
// reload applies the change, and recording it can only fail. The gateway
// says so once, as information, not as an error on every reload; any other
// failure to record is still logged each time.
func TestRecordHandEditReadOnlyMountSaysSoOnce(t *testing.T) {
	var log bytes.Buffer
	prevRec, prevLog := handEditRecorder, handEditLog
	t.Cleanup(func() { handEditRecorder, handEditLog, handEditReadOnly = prevRec, prevLog, sync.Once{} })
	handEditLog, handEditReadOnly = &log, sync.Once{}
	const path = "/etc/defenseclaw/config.yaml"
	fail := error(&fs.PathError{Op: "open", Path: path + ".lock", Err: syscall.EROFS})
	handEditRecorder = func(context.Context, string, []byte, configwrite.Options) (bool, error) { return false, fail }
	raw := []byte("config_version: 9\n# changed in the ConfigMap\n")
	for range 3 {
		recordHandEdit(context.Background(), &config.Config{}, path, raw)
	}
	out := log.String()
	if strings.Contains(out, "could not record") || strings.Count(out, "\n") != 1 || !strings.Contains(out, "read-only mount") {
		t.Fatalf("three reloads on a read-only mount logged:\n%s", out)
	}
	log.Reset()
	fail = errors.New("disk full")
	for range 2 {
		recordHandEdit(context.Background(), &config.Config{}, path, raw)
	}
	if strings.Count(log.String(), "could not record the hand edit") != 2 {
		t.Fatalf("another failure to record is not logged each time:\n%s", log.String())
	}
}
