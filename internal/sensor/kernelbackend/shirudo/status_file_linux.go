//go:build linux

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

package shirudo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// StatusPath is the root-owned snapshot consumed by the confined helper.
const StatusPath = "/var/lib/defenseclaw-sensor/shirudo-status.json"

const statusMaxAge = 90 * time.Second

// StatusFileRunner never executes Shirudo in the sensor helper. Only the
// status command is supported, so a future caller cannot turn this into an
// arbitrary command bridge.
func StatusFileRunner(binaryTrusted func(string) bool) Runner {
	return statusFileRunner(binaryTrusted, StatusPath, 0, time.Now)
}

// statusFileRunner is StatusFileRunner reading path, owned by owner, at
// now(). Every call reads and checks the file again: nothing is kept between
// calls, so a snapshot older than statusMaxAge never answers (GAP-2896).
func statusFileRunner(binaryTrusted func(string) bool, path string, owner uint32, now func() time.Time) Runner {
	return func(_ context.Context, args ...string) ([]byte, error) {
		if len(args) != 2 || args[0] != "status" || args[1] != "--json" {
			return nil, errors.New("shirudo: the status snapshot only supports status --json")
		}
		if binaryTrusted == nil || !binaryTrusted(RuntimeBinary) {
			return nil, ErrUntrusted
		}
		return readStatusFile(path, owner, now())
	}
}

func readStatusFile(path string, owner uint32, now time.Time) ([]byte, error) {
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 {
		return nil, errors.New("shirudo: status snapshot directory is not trusted")
	}
	if st, ok := dir.Sys().(*syscall.Stat_t); !ok || st.Uid != owner {
		return nil, errors.New("shirudo: status snapshot directory is not root-owned")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("shirudo: status snapshot unavailable: %w", err)
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("shirudo: inspect status snapshot: %w", err)
	}
	if err := trustedStatusStat(st, owner, now); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maxOutput+1))
	if err != nil || len(data) != int(st.Size) {
		return nil, errors.New("shirudo: status snapshot changed while reading")
	}
	return data, nil
}

func trustedStatusStat(st unix.Stat_t, owner uint32, now time.Time) error {
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != owner || st.Mode&0022 != 0 || st.Size <= 0 || st.Size > maxOutput {
		return errors.New("shirudo: status snapshot is not a trusted regular file")
	}
	modified := time.Unix(st.Mtim.Sec, st.Mtim.Nsec)
	if age := now.Sub(modified); age < 0 || age > statusMaxAge {
		return errors.New("shirudo: status snapshot is stale")
	}
	return nil
}

// WriteStatusFile publishes one trusted status result. The service runs this
// as root outside the helper sandbox; a failed run leaves the previous file
// to expire rather than publishing a partial or invented status.
func WriteStatusFile(ctx context.Context, run Runner) error {
	if os.Geteuid() != 0 {
		return errors.New("shirudo: status snapshot writer requires root")
	}
	return writeStatusFile(ctx, run, StatusPath, 0)
}

func writeStatusFile(ctx context.Context, run Runner, path string, owner uint32) error {
	data, err := run(ctx, "status", "--json")
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > maxOutput {
		return errors.New("shirudo: status output is empty or oversized")
	}
	if _, err := ParseStatus(data); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return errors.New("shirudo: status output directory is not trusted")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != owner {
		return errors.New("shirudo: status output directory is not root-owned")
	}
	tmp, err := os.CreateTemp(dir, ".shirudo-status-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	_, writeErr := tmp.Write(data)
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
