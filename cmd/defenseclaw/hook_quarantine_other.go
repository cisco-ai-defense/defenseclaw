// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin

package main

func runDarwinHookQuarantine([]string) (bool, int) { return false, 0 }
