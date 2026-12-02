// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// maxOutput bounds what a shirudo command may print to DefenseClaw.
const maxOutput = 1 << 20

// runTimeout bounds one shirudo command.
const runTimeout = 10 * time.Second

// RuntimeRunner runs the trusted runtime binary. A host without it costs one
// lstat and runs nothing: the binary is only executed when it exists and
// trusted says it, and every folder above it, is root-owned and not writable
// by others.
func RuntimeRunner(trusted func(string) bool) Runner {
	return func(ctx context.Context, args ...string) ([]byte, error) {
		if _, err := os.Lstat(RuntimeBinary); err != nil {
			return nil, fmt.Errorf("%s is not on this host", RuntimeBinary)
		}
		if trusted == nil || !trusted(RuntimeBinary) {
			return nil, ErrUntrusted
		}
		ctx, cancel := context.WithTimeout(ctx, runTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, RuntimeBinary, args...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		cmd.Dir = "/"
		stdout := &capped{limit: maxOutput}
		stderr := &capped{limit: 4096}
		cmd.Stdout, cmd.Stderr = stdout, stderr
		err := cmd.Run()
		if stdout.over {
			return nil, fmt.Errorf("shirudo %s printed more than %d bytes", strings.Join(args, " "), maxOutput)
		}
		if err != nil {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = err.Error()
			}
			return nil, errors.New(msg)
		}
		return stdout.Bytes(), nil
	}
}

// capped keeps at most limit bytes and notes when more came.
type capped struct {
	bytes.Buffer
	limit int
	over  bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.limit - c.Len(); room < len(p) {
		c.over = true
		if room > 0 {
			c.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return c.Buffer.Write(p)
}

// StatusCache answers status for kernel_status requests without running
// shirudo for each one.
type StatusCache struct {
	Run Runner
	TTL time.Duration
	Now func() time.Time

	mu     sync.Mutex
	at     time.Time
	status Status
	err    error
}

// Get returns the last status younger than TTL, or reads a new one.
func (c *StatusCache) Get(ctx context.Context) (Status, error) {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	ttl := c.TTL
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && now().Sub(c.at) < ttl {
		return c.status, c.err
	}
	c.status, c.err = ReadStatus(ctx, c.Run)
	c.at = now()
	return c.status, c.err
}
