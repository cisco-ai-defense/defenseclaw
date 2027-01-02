// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package effects

// The code reader seam. This package never parses Python, JavaScript, Ruby,
// Perl or PowerShell programs itself: it is linked into the hook binary, which
// must stay free of the grammars. The gateway injects a CodeReader for its
// second pass only, and the walker hands it the code an interpreter runs and
// lowers the operations it proves into ordinary effects.

// CodeReader is injected by the gateway during Pass 2 only; nil in hooks and when code_ast is off.
type CodeReader func(CodeSource) CodeReading

// CodeSource is one program text an interpreter runs, and the context it
// runs in.
type CodeSource struct {
	Program   string // canonical interpreter: python, javascript, typescript, tsx, ruby, perl, powershell
	File      string // resolved script path when reading a file operand, else ""
	Code      string // script text (bounded <= 64 KiB)
	Args      []Word // positional argv passed to the script (e.g. sys.argv / process.argv / @ARGV)
	CWD       string // current working directory at invocation
	Home      string // user home directory
	Foreign   bool   // true under ssh, chroot, nsenter, docker/kubectl exec: never a local host path
	FromStdin bool   // true when script body came from stdin/heredoc (relevant for Python PEP 263 cookies)
}

// CodeStop says why a reading is not complete.
type CodeStop string

const (
	CodeStopNone     CodeStop = ""
	CodeStopSyntax   CodeStop = "syntax"
	CodeStopLimit    CodeStop = "limit"
	CodeStopEncoding CodeStop = "encoding"
	CodeStopUnread   CodeStop = "unread"
)

// CodeOpKind is the closed vocabulary of operations a reader proves.
type CodeOpKind string

const (
	CodeOpFileRead   CodeOpKind = "file_read"
	CodeOpFileWrite  CodeOpKind = "file_write"
	CodeOpFileAppend CodeOpKind = "file_append"
	CodeOpFileDelete CodeOpKind = "file_delete"
	CodeOpExec       CodeOpKind = "exec"
	CodeOpShell      CodeOpKind = "shell"
	CodeOpHTTP       CodeOpKind = "http"
	CodeOpNetConnect CodeOpKind = "net_connect"
)

// CodeOp is one statically proved operation of a program.
type CodeOp struct {
	Kind  CodeOpKind
	Path  string   // normalized/raw local path (when filesystem op); a leading ~/ is the home
	URL   string   // literal URL (when HTTP)
	Host  string   // literal host[:port] (when raw socket)
	Argv  []string // literal child argv (when exec)
	Shell string   // literal shell command string -> re-enters mvdan.cc/sh / pwshparse
	Data  string   // optional literal payload written to a file (reserved for #1608)
	Cond  bool     // true if inside if/loop/try/function body
	Line  int      // 1-based line number
}

// DynamicKind classifies code the program builds or resolves at run time.
type DynamicKind string

const (
	DynamicEval         DynamicKind = "eval"          // direct alert: eval/exec/compile/new Function/iex/Add-Type/Assembly.Load/s///ee/do $var
	DynamicComputedCall DynamicKind = "computed_call" // record-only (escalates on cred/net): getattr/__import__/importlib/ctypes/computed send/computed member
)

// DynamicUse is one use of a dynamic-code primitive.
type DynamicUse struct {
	Kind      DynamicKind `json:"kind"`
	Primitive string      `json:"primitive"` // closed identifier e.g. "eval", "exec", "new_function", "getattr", "iex", "add_type"
	Line      int         `json:"line,omitempty"`
}

// CodeReading is what a CodeReader proved about one CodeSource.
type CodeReading struct {
	Language string       // canonical language parsed (python, javascript, typescript, tsx, ruby, perl, powershell)
	Ops      []CodeOp     // statically proved operations only
	Dynamic  []DynamicUse // closed enum + line number; never raw code or values
	Complete bool         // false on ERROR/MISSING, NUL/bidi, unsupported cookie, work/mem limit
	Stop     CodeStop     // "" | syntax | limit | encoding | unread
}

// CodeASTOutcome is the telemetry of one program text of the call: what was
// read and how far. It holds no code and no value of the code. Its 1-based
// position in Result.CodeASTOutcomes is Origin.CodeASTIndex of the effects the
// reading proved, and CodeASTDynamicReport.Outcome.
type CodeASTOutcome struct {
	Language string   `json:"language"`
	File     string   `json:"file,omitempty"` // resolved script path, "" for inline and stdin code
	Foreign  bool     `json:"foreign,omitempty"`
	Bytes    int      `json:"bytes,omitempty"`
	Ops      int      `json:"ops,omitempty"`
	Dynamic  int      `json:"dynamic,omitempty"`
	Complete bool     `json:"complete"`
	Stop     CodeStop `json:"stop,omitempty"`
}

// CodeASTDynamicReport is one DynamicUse with what else the same program
// does, including the shell text and child programs it starts. The two
// Touches fields are this package's own lexical reading; a caller with a
// policy classifier applies it to the effects of the same Outcome.
type CodeASTDynamicReport struct {
	DynamicUse
	Language          string `json:"language"`
	File              string `json:"file,omitempty"`
	Foreign           bool   `json:"foreign,omitempty"`
	Cond              bool   `json:"cond,omitempty"` // the program itself runs only on some paths
	TouchesCredential bool   `json:"touches_credential,omitempty"`
	TouchesNetwork    bool   `json:"touches_network,omitempty"`
	Outcome           int    `json:"outcome"` // 1-based index into Result.CodeASTOutcomes
}

// ScriptOperand is a script file an interpreter of the call runs.
type ScriptOperand struct {
	Program     string `json:"program"`        // canonical language, as CodeSource.Program
	Path        string `json:"path,omitempty"` // resolved absolute path; "" when foreign or not placed
	RawSpelling string `json:"raw_spelling,omitempty"`
	Foreign     bool   `json:"foreign,omitempty"`      // the file is not on this host's file system
	InSameCall  bool   `json:"in_same_call,omitempty"` // an earlier statement of the call wrote the file
	BodyKnown   bool   `json:"body_known,omitempty"`   // the text was available (same call or SessionFiles)
	Cond        bool   `json:"cond,omitempty"`
}

// codeASTOn reports that this extraction is the gateway's second pass.
func (o Options) codeASTOn() bool { return o.CodeASTPass || o.CodeReader != nil }
