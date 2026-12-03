// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

// Command afview prints the live PowerShell reading of internal/actionfacts
// (the reading the gateway's verdict is made from) for every script of a
// base64 file (one script per line), as JSONL: the parse status and issues,
// and each top-level command's program, argv and redirects. afcompare.py
// compares it with the real parser's reading view (oracle_view.py), so the
// rows where our reader disagrees with PowerShell are counted by class.
// Test-only tooling for the PowerShell differential oracle; it changes no
// verdict.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"github.com/defenseclaw/defenseclaw/internal/actionfacts"
)

type redirectView struct {
	FD      int64  `json:"fd"`
	Access  string `json:"access"`
	Target  string `json:"target"`
	Expands bool   `json:"expands,omitempty"`
}

type commandView struct {
	ID       int64          `json:"id"`
	Parent   int64          `json:"parent,omitempty"`
	Program  string         `json:"program"`
	Argv     []string       `json:"argv"`
	Complete bool           `json:"complete"`
	Rd       []redirectView `json:"rd"`
}

type rowView struct {
	I      int           `json:"i"`
	Status string        `json:"status"`
	Issues []string      `json:"issues"`
	Cmds   []commandView `json:"cmds"`
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: afview <scripts.b64> <out.jsonl>")
		os.Exit(2)
	}
	in, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer in.Close()
	out, err := os.Create(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	w := bufio.NewWriterSize(out, 1<<20)
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 1<<20), 64<<20)
	enc := json.NewEncoder(w)
	for i := 0; scanner.Scan(); i++ {
		raw, err := base64.StdEncoding.DecodeString(scanner.Text())
		if err != nil {
			fmt.Fprintf(os.Stderr, "row %d: %v\n", i, err)
			os.Exit(1)
		}
		args, err := json.Marshal(map[string]string{"command": string(raw)})
		if err != nil {
			fmt.Fprintf(os.Stderr, "row %d: %v\n", i, err)
			os.Exit(1)
		}
		// The call as the Claude Code PowerShell tool sends it.
		facts := actionfacts.Analyze(actionfacts.Input{
			Tool: "PowerShell", Args: args, DialectHint: actionfacts.DialectPowerShell,
			CWD: `C:\work`, ActiveHome: `C:\Users\oracle`, WindowsHookHost: true,
		})
		row := rowView{I: i, Status: string(facts.Parse.Status), Issues: []string{}, Cmds: []commandView{}}
		for _, issue := range facts.Parse.Issues {
			row.Issues = append(row.Issues, string(issue))
		}
		for _, command := range facts.Commands {
			view := commandView{ID: command.ID, Parent: command.ParentCommandID, Program: command.Program,
				Argv: append([]string{}, command.Argv...), Complete: command.ArgvComplete, Rd: []redirectView{}}
			for _, redirect := range command.Redirects {
				view.Rd = append(view.Rd, redirectView{FD: redirect.FD, Access: string(redirect.Access), Target: redirect.Target, Expands: redirect.Expands})
			}
			row.Cmds = append(row.Cmds, view)
		}
		if err := enc.Encode(row); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_ = out.Close()
}
