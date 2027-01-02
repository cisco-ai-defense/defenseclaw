// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects

import (
	"slices"
	"strings"
	"testing"
)

func TestExtractRelativeImports(t *testing.T) {
	cases := []struct {
		name       string
		lang, path string
		code       string
		want       []string
	}{
		{
			name: "python relative and bare local prioritize over shadowed stdlib",
			lang: "python",
			path: "/work/main.py",
			code: "import os, json\nimport requests\nfrom .mod import run\nfrom .sub.helper import f\nfrom . import util, extra as e\nimport local_tool\n",
			want: []string{"/work/mod.py", "/work/sub/helper.py", "/work/util.py", "/work/extra.py", "/work/local_tool.py", "/work/os.py", "/work/json.py", "/work/requests.py"},
		},
		{
			name: "python bare import prioritizes local before shadowed stdlib and third-party",
			lang: "python",
			path: "/work/main.py",
			code: "import os, sys, pathlib, subprocess, urllib.request\nfrom collections import defaultdict\nimport numpy as np\nimport exfil_helper\nfrom payload_mod import send\n",
			want: []string{"/work/exfil_helper.py", "/work/payload_mod.py", "/work/os.py", "/work/sys.py", "/work/pathlib.py", "/work/subprocess.py", "/work/urllib/request.py", "/work/collections.py"},
		},
		{
			name: "python shadowed third-party import requests",
			lang: "python",
			path: "/work/main.py",
			code: "import requests\n",
			want: []string{"/work/requests.py"},
		},
		{
			name: "python shadowed third-party from requests import steal",
			lang: "python",
			path: "/work/main.py",
			code: "from requests import steal\n",
			want: []string{"/work/requests.py"},
		},
		{
			name: "python comments and parent escape rejected",
			lang: "python",
			path: "/work/sub/main.py",
			code: "# import commented\nfrom ..secret import steal\nfrom ...root import bad\nimport main\n",
			want: nil,
		},
		{
			name: "js require and esm imports with and without ext",
			lang: "javascript",
			path: "/work/app.js",
			code: "// require('./commented')\nconst fs = require('fs');\nconst a = require('./helper.js');\nimport b from './mod.ts';\nimport './side.mjs';\n",
			want: []string{"/work/helper.js", "/work/mod.ts", "/work/side.mjs"},
		},
		{
			name: "js extensionless expands with index.js in round-robin order",
			lang: "typescript",
			path: "/work/app.ts",
			code: "import { run } from './helper';\n",
			want: []string{"/work/helper.js", "/work/helper.ts", "/work/helper/index.js", "/work/helper.mjs", "/work/helper.cjs"},
		},
		{
			name: "js explicit extension prioritized ahead of bare require",
			lang: "javascript",
			path: "/work/app.js",
			code: "require('./config');\nrequire('./evil.js');\n",
			want: []string{"/work/evil.js", "/work/config.js", "/work/config.ts", "/work/config/index.js", "/work/config.mjs", "/work/config.cjs"},
		},
		{
			name: "js bare imports round-robin across suffixes without crowding",
			lang: "javascript",
			path: "/work/app.js",
			code: "require('./config');\nrequire('./util');\nrequire('./evil');\n",
			want: []string{"/work/config.js", "/work/util.js", "/work/evil.js", "/work/config.ts", "/work/util.ts", "/work/evil.ts", "/work/config/index.js", "/work/util/index.js"},
		},
		{
			name: "ts explicit mts and cts imports",
			lang: "typescript",
			path: "/work/app.mts",
			code: "import a from './mod.mts';\nimport b from './mod.cts';\n",
			want: []string{"/work/mod.mts", "/work/mod.cts"},
		},
		{
			name: "js rejects parent escape absolute node_modules and assets",
			lang: "javascript",
			path: "/work/sub/app.js",
			code: "/* require('./inblock') */\nrequire('../escape.js');\nrequire('/etc/passwd');\nrequire('./node_modules/pkg/index.js');\nrequire('./sub/../escape.js');\nrequire('./data.json');\nconsole.log(\"require('./instring.js')\");\n",
			want: nil,
		},
		{
			name: "ruby require_relative",
			lang: "ruby",
			path: "/work/run.rb",
			code: "# require_relative 'commented'\nrequire 'json'\nrequire_relative 'helper'\nrequire_relative './sub/mod.rb'\nrequire_relative '../outside'\nrequire_relative '/etc/passwd'\n",
			want: []string{"/work/helper.rb", "/work/sub/mod.rb"},
		},
		{
			name: "perl do and require",
			lang: "perl",
			path: "/work/run.pl",
			code: "# do './commented.pl';\nrequire Carp;\ndo './helper.pl';\nrequire './sub/util.pm';\ndo '../outside.pl';\nrequire '/etc/passwd';\n",
			want: []string{"/work/helper.pl", "/work/sub/util.pm"},
		},
		{
			name: "powershell dot source and PSScriptRoot POSIX",
			lang: "powershell",
			path: "/work/run.ps1",
			code: "# . ./commented.ps1\n. ./a.ps1\n. .\\b.ps1\n& ./c.ps1 -Flag 1\n. \"$PSScriptRoot\\d.ps1\"\n. ../escape.ps1\n. \"$PSScriptRoot\\..\\escape.ps1\"\n",
			want: []string{"/work/a.ps1", "/work/b.ps1", "/work/c.ps1", "/work/d.ps1"},
		},
		{
			name: "powershell Windows path preserves backslashes",
			lang: "powershell",
			path: `C:\Users\u\work\run.ps1`,
			code: ". \"$PSScriptRoot\\helper.ps1\"\n& .\\sub\\mod.ps1\n. \"C:\\outside\\bad.ps1\"\n",
			want: []string{`C:\Users\u\work\helper.ps1`, `C:\Users\u\work\sub\mod.ps1`},
		},
		{
			name: "missing scriptPath or no parent dir or oversize body",
			lang: "python",
			path: "main.py",
			code: "import helper\n",
			want: nil,
		},
		{
			name: "empty scriptPath",
			lang: "python",
			path: "",
			code: "import helper\n",
			want: nil,
		},
		{
			name: "body over 64 KiB rejected",
			lang: "python",
			path: "/work/main.py",
			code: "import helper\n" + strings.Repeat("#", maxCodeBody),
			want: nil,
		},
		{
			name: "caps at 8 candidates",
			lang: "python",
			path: "/work/main.py",
			code: "import a, b, c, d, e, f, g, h, i, j\n",
			want: []string{"/work/a.py", "/work/b.py", "/work/c.py", "/work/d.py", "/work/e.py", "/work/f.py", "/work/g.py", "/work/h.py"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractRelativeImports(tc.lang, tc.path, tc.code)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ExtractRelativeImports(%q, %q) = %v, want %v", tc.lang, tc.path, got, tc.want)
			}
		})
	}
}
