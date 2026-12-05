// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"slices"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// boxCreateOptions retains every admitted create flag that can change a
// later policy resolution. Secret values and one-shot start controls never
// enter the record. A nil pointer means that the origin cannot be proven and
// Start must refuse it.
type boxCreateOptions struct {
	Safe        bool     `json:"safe,omitempty"`
	Yolo        bool     `json:"yolo,omitempty"`
	Unmask      []string `json:"unmask,omitempty"`
	HostPorts   []int    `json:"host_ports,omitempty"`
	NoMCP       bool     `json:"no_mcp,omitempty"`
	Learn       bool     `json:"learn,omitempty"`
	CPU         string   `json:"cpu,omitempty"`
	Memory      string   `json:"memory,omitempty"`
	ProcessTree bool     `json:"process_tree,omitempty"`
}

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
