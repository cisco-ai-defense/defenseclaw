//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"slices"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

func optionsFromCreate(req sandboxapi.CreateRequest) *boxCreateOptions {
	return &boxCreateOptions{Safe: req.Safe, Yolo: req.Yolo, Unmask: slices.Clone(req.Unmask),
		HostPorts: slices.Clone(req.HostPorts), NoMCP: req.NoMCP, Learn: req.Learn,
		CPU: req.CPU, Memory: req.Memory, ProcessTree: req.ProcessTree}
}

func (o boxCreateOptions) applyTo(req *sandboxapi.CreateRequest) {
	req.Safe, req.Yolo, req.NoMCP, req.Learn, req.ProcessTree = o.Safe, o.Yolo, o.NoMCP, o.Learn, o.ProcessTree
	req.Unmask, req.HostPorts = slices.Clone(o.Unmask), slices.Clone(o.HostPorts)
	req.CPU, req.Memory = o.CPU, o.Memory
}
