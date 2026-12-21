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

package contain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/emergencystop"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

// QueueSchema is the emergency-enforcement-queue.json schema id.
const QueueSchema = "emergency-enforcement-queue-v1"

// MaxQueueRows bounds the offline enforcement queue.
const MaxQueueRows = 256

const maxQueueBytes = 1 << 20

// EnforcementReport is the zero-PII row posted to the gateway's
// POST /api/v1/managed/emergency-stop-enforcement. Its JSON fields mirror
// gateway.EmergencyStopEnforcementReport exactly (the gateway decodes with
// DisallowUnknownFields): no account names, only counts and connector.
type EnforcementReport struct {
	Epoch        uint64   `json:"epoch"`
	DirectiveID  string   `json:"directive_id,omitempty"`
	Mode         string   `json:"mode"`
	Layer        string   `json:"layer"`
	Connector    string   `json:"connector,omitempty"`
	Outcome      string   `json:"outcome"`
	Count        int64    `json:"count"`
	Summary      string   `json:"summary,omitempty"`
	DirectiveIDs []string `json:"directive_ids,omitempty"`
}

// PostFunc delivers one report row. An error keeps the row queued, except
// ErrRejected (the gateway refused the row itself), which drops it.
type PostFunc func(ctx context.Context, row EnforcementReport) error

// ErrRejected marks a permanent refusal of one row (HTTP 400/413/415/422).
var ErrRejected = errors.New("contain: gateway rejected the enforcement report")

type queuedRow struct {
	QueuedAt string            `json:"queued_at"`
	Report   EnforcementReport `json:"report"`
}

type queueFile struct {
	Schema  string      `json:"schema"`
	Dropped int64       `json:"dropped,omitempty"`
	Rows    []queuedRow `json:"rows"`
}

// Queue is the bounded offline enforcement queue: report rows the gateway
// could not take are kept (oldest dropped past MaxQueueRows, with a count)
// and delivered in order once it answers again.
type Queue struct {
	Path string
	Now  func() time.Time
}

func (q Queue) now() time.Time {
	if q.Now != nil {
		return q.Now()
	}
	return time.Now()
}

func (q Queue) lockPath() string { return q.Path + ".lock" }

// Len returns how many rows wait (0 when the file is absent).
func (q Queue) Len() int {
	if q.Path == "" {
		return 0
	}
	if _, err := os.Lstat(q.Path); err != nil {
		return 0
	}
	doc, err := q.load()
	if err != nil {
		return 0
	}
	n := len(doc.Rows)
	if doc.Dropped > 0 {
		n++
	}
	return n
}

// Enqueue appends rows, dropping the oldest past MaxQueueRows.
func (q Queue) Enqueue(ctx context.Context, rows ...EnforcementReport) error {
	if q.Path == "" || len(rows) == 0 {
		return nil
	}
	unlock, err := acquireLock(ctx, q.lockPath(), 5*time.Second)
	if err != nil {
		return err
	}
	defer unlock()
	doc, err := q.load()
	if err != nil {
		// A corrupt queue is replaced; its rows cannot be delivered anyway.
		doc = queueFile{Schema: QueueSchema, Dropped: 1}
	}
	stamp := q.now().UTC().Format(time.RFC3339)
	for _, r := range rows {
		doc.Rows = append(doc.Rows, queuedRow{QueuedAt: stamp, Report: r})
	}
	if over := len(doc.Rows) - MaxQueueRows; over > 0 {
		doc.Dropped += int64(over)
		doc.Rows = append([]queuedRow(nil), doc.Rows[over:]...)
	}
	return q.save(doc)
}

// Flush delivers queued rows in order and stops at the first failure,
// keeping that row and every later one. A dropped count is delivered first
// as one "dropped" row so loss is visible in audit.
func (q Queue) Flush(ctx context.Context, post PostFunc) (sent int, err error) {
	if q.Path == "" || post == nil {
		return 0, nil
	}
	if _, statErr := os.Lstat(q.Path); errors.Is(statErr, os.ErrNotExist) {
		return 0, nil
	}
	unlock, err := acquireLock(ctx, q.lockPath(), 5*time.Second)
	if err != nil {
		return 0, err
	}
	defer unlock()
	doc, err := q.load()
	if err != nil {
		_ = os.Remove(q.Path)
		return 0, err
	}
	if doc.Dropped > 0 {
		row := EnforcementReport{
			Layer:   emergencystop.LayerProcess,
			Mode:    string(emergencystop.ModeContain),
			Outcome: OutcomeDropped,
			Count:   doc.Dropped,
			Summary: "offline enforcement queue overflowed",
		}
		perr := post(ctx, row)
		if perr != nil && !errors.Is(perr, ErrRejected) {
			return 0, perr
		}
		doc.Dropped = 0
		if perr == nil {
			sent++
		}
	}
	i := 0
	for ; i < len(doc.Rows); i++ {
		perr := post(ctx, doc.Rows[i].Report)
		if errors.Is(perr, ErrRejected) {
			continue // the gateway will never take this row; do not let it block the rest
		}
		if perr != nil {
			err = perr
			break
		}
		sent++
	}
	doc.Rows = doc.Rows[i:]
	if serr := q.save(doc); serr != nil && err == nil {
		err = serr
	}
	return sent, err
}

// Deliver flushes the queue, then posts rows; anything not delivered is queued.
func (q Queue) Deliver(ctx context.Context, post PostFunc, rows []EnforcementReport) (sent int, queued int, err error) {
	pending := rows
	if post == nil {
		err = errors.New("contain: no enforcement report transport")
	} else {
		n, ferr := q.Flush(ctx, post)
		sent += n
		if ferr != nil {
			err = ferr
		} else {
			for len(pending) > 0 {
				perr := post(ctx, pending[0])
				if perr != nil && !errors.Is(perr, ErrRejected) {
					err = perr
					break
				}
				if perr == nil {
					sent++
				}
				pending = pending[1:]
			}
		}
	}
	if len(pending) > 0 {
		if qerr := q.Enqueue(ctx, pending...); qerr != nil {
			return sent, 0, errors.Join(err, qerr)
		}
		queued = len(pending)
	}
	return sent, queued, err
}

func (q Queue) load() (queueFile, error) {
	empty := queueFile{Schema: QueueSchema}
	info, err := os.Lstat(q.Path)
	if errors.Is(err, os.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		return empty, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > maxQueueBytes {
		return empty, fmt.Errorf("contain: %s is not a bounded regular file", q.Path)
	}
	f, err := os.Open(q.Path)
	if err != nil {
		return empty, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxQueueBytes+1))
	_ = f.Close()
	if err != nil {
		return empty, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc queueFile
	if err := dec.Decode(&doc); err != nil || doc.Schema != QueueSchema || len(doc.Rows) > MaxQueueRows || doc.Dropped < 0 {
		return empty, fmt.Errorf("contain: %s does not decode", q.Path)
	}
	return doc, nil
}

func (q Queue) save(doc queueFile) error {
	if len(doc.Rows) == 0 && doc.Dropped == 0 {
		if err := os.Remove(q.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	doc.Schema = QueueSchema
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(q.Path), 0o700); err != nil {
		return err
	}
	return safefile.Write(q.Path, append(raw, '\n'))
}
