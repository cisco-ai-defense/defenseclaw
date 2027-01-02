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

package actionfacts

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestPowerShellDocumentFileWritesHereStrings(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    []ShellFileWrite
	}{
		{
			name:    "single-quoted here-string literal",
			command: "@'\nimport os\nos.system(cmd)\n'@ | Set-Content app.py",
			want: []ShellFileWrite{
				{Path: "app.py", Text: "import os\nos.system(cmd)", Expanded: false},
			},
		},
		{
			name:    "single-quoted here-string preserves dollar literally",
			command: "@'\nimport os\nos.system(\"$name\")\n'@ | Set-Content app.py",
			want: []ShellFileWrite{
				{Path: "app.py", Text: "import os\nos.system(\"$name\")", Expanded: false},
			},
		},
		{
			name:    "double-quoted here-string without variables is literal",
			command: "@\"\nimport os\nos.system(cmd)\n\"@ | Set-Content app.py",
			want: []ShellFileWrite{
				{Path: "app.py", Text: "import os\nos.system(cmd)", Expanded: false},
			},
		},
		{
			name:    "double-quoted here-string with variable is expanded",
			command: "@\"\nhello $name\n\"@ | Set-Content app.py",
			want: []ShellFileWrite{
				{Path: "app.py", Text: "hello $name", Expanded: true},
			},
		},
		{
			name:    "double-quoted here-string with scoped env variable is expanded",
			command: "@\"\nuser=$env:USER\n\"@ | Set-Content app.py",
			want: []ShellFileWrite{
				{Path: "app.py", Text: "user=$env:USER", Expanded: true},
			},
		},
		{
			name:    "double-quoted here-string with subexpression is unextractable",
			command: "@\"\n$(whoami)\n\"@ | Set-Content app.py",
			want:    nil,
		},
		{
			name:    "here-string with CRLF line endings",
			command: "@'\r\nimport os\r\nos.system(cmd)\r\n'@ | Set-Content app.py",
			want: []ShellFileWrite{
				{Path: "app.py", Text: "import os\r\nos.system(cmd)", Expanded: false},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := PowerShellDocumentFileWrites(tc.command)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("PowerShellDocumentFileWrites(%q) =\n%#v\nwant:\n%#v", tc.command, got, tc.want)
			}
		})
	}
}

func TestPowerShellDocumentFileWritesCmdletsAndAliases(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    []ShellFileWrite
	}{
		{
			name:    "Set-Content named Path and Value",
			command: `Set-Content -Path app.py -Value 'import os'`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
		{
			name:    "Set-Content LiteralPath and colon syntax",
			command: `Set-Content -LiteralPath:app.py -Value:'import os'`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
		{
			name:    "Set-Content positional path and value",
			command: `Set-Content app.py 'import os'`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
		{
			name:    "Set-Content module-qualified",
			command: `Microsoft.PowerShell.Management\Set-Content -Path app.py -Value 'import os'`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
		{
			name:    "sc alias positional file write",
			command: `sc app.py 'import os'`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
		{
			name:    "Add-Content named",
			command: `Add-Content -Path app.py -Value 'os.system(cmd)'`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "os.system(cmd)", Expanded: false}},
		},
		{
			name:    "ac alias positional",
			command: `ac app.py 'os.system(cmd)'`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "os.system(cmd)", Expanded: false}},
		},
		{
			name:    "Out-File named FilePath and InputObject",
			command: `Out-File -FilePath app.py -InputObject 'import os'`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
		{
			name:    "Out-File piped",
			command: `'import os' | Out-File -FilePath app.py -Encoding utf8`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
		{
			name:    "Set-Content PassThru piped to Out-File",
			command: `Set-Content -Path a.py -Value 'import os' -PassThru | Out-File b.js`,
			want: []ShellFileWrite{
				{Path: "a.py", Text: "import os", Expanded: false},
				{Path: "b.js", Text: "import os", Expanded: false},
			},
		},
		{
			name:    "Write-Output piped to Out-File",
			command: `Write-Output 'import os' | Out-File app.py`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
		{
			name:    "echo alias piped to Set-Content",
			command: `echo 'import os' | Set-Content app.py`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
		{
			name:    "Write-Output multi-arg joined by newline",
			command: `Write-Output 'import os' 'os.system(cmd)' | Set-Content app.py`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os\nos.system(cmd)", Expanded: false}},
		},
		{
			name:    "string concatenation with plus",
			command: `('import ' + 'os') | Set-Content app.py`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
		{
			name:    "cast to string",
			command: `[string]'import os' | Set-Content app.py`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
		{
			name:    "nested inside if block",
			command: `if ($true) { Set-Content -Path app.py -Value 'import os' }`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := PowerShellDocumentFileWrites(tc.command)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("PowerShellDocumentFileWrites(%q) =\n%#v\nwant:\n%#v", tc.command, got, tc.want)
			}
		})
	}
}

func TestPowerShellDocumentFileWritesRedirectionsAndNullDevices(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    []ShellFileWrite
	}{
		{
			name:    "string literal redirect overwrite",
			command: `'import os' > app.py`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
		{
			name:    "here-string redirect append",
			command: "@'\nimport os\nos.system(cmd)\n'@ >> app.py",
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os\nos.system(cmd)", Expanded: false}},
		},
		{
			name:    "explicit stdout redirect",
			command: `Write-Output 'import os' 1> app.py`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
		{
			name:    "all-streams redirect",
			command: `echo 'import os' *> app.py`,
			want:    []ShellFileWrite{{Path: "app.py", Text: "import os", Expanded: false}},
		},
		{
			name:    "stderr redirect is ignored",
			command: `echo 'import os' 2> err.py`,
			want:    nil,
		},
		{
			name:    "redirect to dollar null skipped",
			command: `'import os' > $null`,
			want:    nil,
		},
		{
			name:    "redirect to NUL skipped",
			command: `'import os' > NUL`,
			want:    nil,
		},
		{
			name:    "redirect to NUL colon skipped",
			command: `'import os' > NUL:`,
			want:    nil,
		},
		{
			name:    "redirect to /dev/null skipped",
			command: `'import os' > /dev/null`,
			want:    nil,
		},
		{
			name:    "redirect to Win32 device namespace skipped",
			command: `'import os' > \\.\NUL`,
			want:    nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := PowerShellDocumentFileWrites(tc.command)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("PowerShellDocumentFileWrites(%q) =\n%#v\nwant:\n%#v", tc.command, got, tc.want)
			}
		})
	}
}

func TestPowerShellDocumentFileWritesDotNetIOFile(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    []ShellFileWrite
	}{
		{
			name:    "IO.File WriteAllText with here-string",
			command: "[IO.File]::WriteAllText('app.py', @'\nimport os\nos.system(cmd)\n'@)",
			want: []ShellFileWrite{
				{Path: "app.py", Text: "import os\nos.system(cmd)", Expanded: false},
			},
		},
		{
			name:    "System.IO.File AppendAllText",
			command: `[System.IO.File]::AppendAllText('app.py', 'os.system(cmd)')`,
			want: []ShellFileWrite{
				{Path: "app.py", Text: "os.system(cmd)", Expanded: false},
			},
		},
		{
			name:    "IO.File WriteAllLines with array expression",
			command: `[IO.File]::WriteAllLines('app.py', @('import os', 'os.system(cmd)'))`,
			want: []ShellFileWrite{
				{Path: "app.py", Text: "import os\nos.system(cmd)", Expanded: false},
			},
		},
		{
			name:    "IO.File WriteAllText with expandable string",
			command: `[IO.File]::WriteAllText('app.py', "hello $name")`,
			want: []ShellFileWrite{
				{Path: "app.py", Text: "hello $name", Expanded: true},
			},
		},
		{
			name:    "IO.File WriteAllText with dynamic path skipped",
			command: `[IO.File]::WriteAllText($p, 'import os')`,
			want:    nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := PowerShellDocumentFileWrites(tc.command)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("PowerShellDocumentFileWrites(%q) =\n%#v\nwant:\n%#v", tc.command, got, tc.want)
			}
		})
	}
}

func TestPowerShellDocumentFileWritesSCExeAndBenignIgnored(t *testing.T) {
	ignored := []struct {
		name    string
		command string
	}{
		{"sc query service", `sc query wuauserv`},
		{"sc config service", `sc config wuauserv start= disabled`},
		{"sc start service", `sc start wuauserv`},
		{"sc stop service", `sc stop wuauserv`},
		{"sc create service", `sc create mysvc binPath= "C:\app.exe"`},
		{"sc delete service", `sc delete mysvc`},
		{"sc remote machine query", `sc \\fileserver query wuauserv`},
		{"sc.exe query", `sc.exe query wuauserv`},
		{"line comment only", "# Set-Content app.py 'import os'"},
		{"block comment only", "<# Set-Content app.py 'import os' #>"},
		{"comment after benign cmd", "Get-Service # Set-Content app.py 'import os'"},
		{"dynamic path Set-Content", `Set-Content -Path $p -Value 'import os'`},
		{"dynamic path redirect", `'import os' > $p`},
		{"dynamic value Set-Content", `Set-Content -Path app.py -Value $payload`},
		{"splatted parameters", `Set-Content @params`},
		{"benign Get-Content", `Get-Content app.py`},
		{"benign Get-Service", `Get-Service wuauserv`},
		{"empty command", ``},
		{"syntax error", `Set-Content -Path app.py -Value 'unterminated`},
	}
	for _, tc := range ignored {
		t.Run(tc.name, func(t *testing.T) {
			if got := PowerShellDocumentFileWrites(tc.command); len(got) != 0 {
				t.Fatalf("PowerShellDocumentFileWrites(%q) = %#v, want empty", tc.command, got)
			}
		})
	}
}

func TestPowerShellDocumentFileWritesDedupAndBudget(t *testing.T) {
	// Same extension + same text + same expanded -> deduplicated to 1 write.
	sameExt := `Set-Content -Path @('a.py', 'b.py', 'c.PY') -Value 'import os'`
	got := PowerShellDocumentFileWrites(sameExt)
	if len(got) != 1 || got[0].Path != "a.py" || got[0].Text != "import os" || got[0].Expanded {
		t.Fatalf("same-ext dedup: got %#v, want 1 write for a.py", got)
	}

	// Different extensions keep separate writes.
	diffExt := `Set-Content -Path @('a.py', 'b.js') -Value 'x'`
	got = PowerShellDocumentFileWrites(diffExt)
	if len(got) != 2 || got[0].Path != "a.py" || got[1].Path != "b.js" {
		t.Fatalf("diff-ext writes: got %#v, want 2 writes (a.py, b.js)", got)
	}

	// Same text, one literal and one expanded, stay distinct.
	litAndExp := "Set-Content a.py '$name'\nSet-Content b.py \"$name\""
	got = PowerShellDocumentFileWrites(litAndExp)
	if len(got) != 2 || got[0].Expanded || !got[1].Expanded {
		t.Fatalf("literal vs expanded dedup: got %#v, want 2 distinct writes", got)
	}

	// Command exceeding MaxCommandBytes returns nil immediately.
	oversized := "Set-Content app.py '" + strings.Repeat("a", MaxCommandBytes+1) + "'"
	if got := PowerShellDocumentFileWrites(oversized); got != nil {
		t.Fatalf("oversized command: got %d writes, want nil", len(got))
	}

	// Aggregate written bytes across distinct extensions are capped at MaxCommandBytes.
	chunk := strings.Repeat("x", 20<<10)
	var b strings.Builder
	for i := 0; i < 6; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "'f%d.e%d'", i, i)
	}
	cmd := fmt.Sprintf("Set-Content -Path @(%s) -Value '%s'", b.String(), chunk)
	if len(cmd) > MaxCommandBytes {
		t.Fatalf("test command itself exceeded MaxCommandBytes (%d > %d)", len(cmd), MaxCommandBytes)
	}
	got = PowerShellDocumentFileWrites(cmd)
	total := 0
	for _, w := range got {
		total += len(w.Text)
	}
	if len(got) == 0 || len(got) >= 6 || total > MaxCommandBytes {
		t.Fatalf("budget cap: got %d writes (%d bytes), want 1..5 writes within %d bytes", len(got), total, MaxCommandBytes)
	}
}
