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
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/defenseclaw/defenseclaw/internal/sensor/kernelpolicy"
	"golang.org/x/sys/unix"
)

// WritePlan publishes a policy and its rule table in an existing trusted
// directory on Linux. Both files are owned by root and the rule table is
// readable by the sensor. Concurrent calls for the same directory serialize.
func WritePlan(dir string, p Policy) error {
	if os.Geteuid() != 0 || !kernelpolicy.RootTrusted(dir) {
		return fmt.Errorf("shirudo: plan output requires root and an absolute root-owned directory with no group or other writers")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("shirudo: open plan output directory: %w", err)
	}
	defer root.Close()
	return writePlanIn(root, p)
}

func writePlanIn(root *os.Root, p Policy) error {
	policy, rules, err := planArtifacts(p)
	if err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("shirudo: open plan directory: %w", err)
	}
	defer dir.Close()
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX); err != nil {
		return fmt.Errorf("shirudo: lock plan directory: %w", err)
	}

	policyExists, err := planDestination(root, PolicyFilename)
	if err != nil {
		return err
	}
	if _, err := planDestination(root, RulesFilename); err != nil {
		return err
	}
	stage := ".shirudo-plan-" + rand.Text()
	if err := root.Mkdir(stage, 0o700); err != nil {
		return fmt.Errorf("shirudo: create plan staging directory: %w", err)
	}
	defer root.RemoveAll(stage)

	newPolicy, newRules := stage+"/"+PolicyFilename, stage+"/"+RulesFilename
	if err := stagePlanFile(root, newPolicy, policy, 0o600); err != nil {
		return fmt.Errorf("shirudo: stage policy: %w", err)
	}
	if err := stagePlanFile(root, newRules, rules, 0o644); err != nil {
		return fmt.Errorf("shirudo: stage rule table: %w", err)
	}
	oldPolicy := stage + "/previous-policy"
	if policyExists {
		if err := root.Link(PolicyFilename, oldPolicy); err != nil {
			return fmt.Errorf("shirudo: preserve previous policy: %w", err)
		}
	}
	if err := root.Rename(newPolicy, PolicyFilename); err != nil {
		return fmt.Errorf("shirudo: publish policy: %w", err)
	}
	if err := root.Rename(newRules, RulesFilename); err != nil {
		publishErr := fmt.Errorf("shirudo: publish rule table: %w", err)
		var rollbackErr error
		if policyExists {
			rollbackErr = root.Rename(oldPolicy, PolicyFilename)
		} else {
			rollbackErr = root.Remove(PolicyFilename)
		}
		if rollbackErr == nil {
			rollbackErr = dir.Sync()
		}
		if rollbackErr != nil {
			return errors.Join(publishErr, fmt.Errorf("shirudo: restore previous policy state: %w", rollbackErr))
		}
		return publishErr
	}
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("shirudo: sync plan directory: %w", err)
	}
	return nil
}

func planDestination(root *os.Root, name string) (bool, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("shirudo: inspect plan destination %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("shirudo: plan destination %s must be a regular file", name)
	}
	return true, nil
}

func stagePlanFile(root *os.Root, name string, data []byte, mode fs.FileMode) error {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = file.Write(data); err == nil {
		err = file.Chmod(mode)
	}
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}
