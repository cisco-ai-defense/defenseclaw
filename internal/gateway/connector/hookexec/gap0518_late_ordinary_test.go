// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hookexec

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// lateOrdinaryProject is a project in a user's home with a link, a hard link
// and a plain file; HOME and the account database's home point at the home
// (the scan reads it).
func lateOrdinaryProject(t *testing.T) string {
	t.Helper()
	// The rows must not read the home of the account running the tests (GAP-0277).
	hermeticAccountHome(t)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "h")
	project := filepath.Join(home, "proj")
	for _, dir := range []string{filepath.Join(home, ".ssh"), project} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	keys := filepath.Join(home, ".ssh", "authorized_keys")
	if err := os.WriteFile(keys, []byte("# decoy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keys, filepath.Join(project, "keylink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(keys, filepath.Join(project, "hardlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keys, filepath.Join(project, "-keylink")); err != nil {
		t.Fatal(err)
	}
	// A link with a one-letter name and one with a space in its name.
	if err := os.WriteFile(filepath.Join(project, "plain.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(project, "plain.txt"), filepath.Join(project, "l")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keys, filepath.Join(project, "key link")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	// The account database names this home too: the hook client reads the
	// account's own .defenseclaw (inventory, session facts, failure log) and
	// ssh names there, and an unset seam opened the real ones of whoever ran
	// the test (rel-1-0-10:GAP-1225).
	oldAccountHome := perUserAccountHome
	perUserAccountHome = func() string { return home }
	t.Cleanup(func() { perUserAccountHome = oldAccountHome })
	return project
}

func lateOrdinaryPayload(t *testing.T, project string, command any) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "cwd": project, "tool_name": "Bash",
		"tool_input": map[string]any{"command": command}})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// maxLateScanCPURatio bounds the median CPU time of the late scans of the
// long call (2000 operands) over the median of the short one (250 operands),
// measured in the same pass with the garbage collector paused. The work is
// linear in the operands (8x here, plus fixed costs; 6.6-7.6x measured plain
// at load ~80, 6.9-8.5x -race), and CPU time does not count the time the
// process waits for a CPU, so load on the box cannot move the ratio the way
// it moved a wall-clock ratio. The collector is paused because its CPU time
// is the whole process's and lands in whichever reading it runs in: with it,
// the plain long reading carried about 15 ms of collection the short one did
// not, and the ratio spread over 5-16x on the unchanged code. Two points
// catch a quadratic term above about a quarter of the long scan's cost; a
// smaller one does not threaten the answer window (rel-1-0-10:GAP-2482).
const maxLateScanCPURatio = 12

// maxLateScanCPU bounds the median CPU time of the long call's late scans in
// a build without the race detector (about 40 ms measured), so a scan that is
// slower in every call, which the ratio does not see, fails here too. Time
// spent off the CPU (a sleep, slow I/O) is not counted; the long rows below
// catch that once it passes the product answer window.
const maxLateScanCPU = time.Second

// lateScanPairs is the number of short and long readings; the medians keep
// one disturbed reading out of the ratio.
const lateScanPairs = 5

func medianDuration(values []time.Duration) time.Duration {
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	return sorted[len(sorted)/2]
}

// checkLateOrdinaryScanCost fails a late scan that costs more than a linear
// share of its operands, by CPU time.
func checkLateOrdinaryScanCost(t *testing.T, project, long, short string) {
	t.Helper()
	longPayload := []byte(lateOrdinaryPayload(t, project, long))
	shortPayload := []byte(lateOrdinaryPayload(t, project, short))
	longCPU := make([]time.Duration, 0, lateScanPairs)
	shortCPU := make([]time.Duration, 0, lateScanPairs)
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	for range lateScanPairs {
		started, startedCPU := time.Now(), testenv.ProcessCPU(t)
		shortOrdinary := LateOrdinaryBothScans("", "claudecode", "PreToolUse", shortPayload)
		shortWall, shortUsed := time.Since(started), testenv.ProcessCPU(t)-startedCPU
		started, startedCPU = time.Now(), testenv.ProcessCPU(t)
		longOrdinary := LateOrdinaryBothScans("", "claudecode", "PreToolUse", longPayload)
		longWall, longUsed := time.Since(started), testenv.ProcessCPU(t)-startedCPU
		if !shortOrdinary || !longOrdinary {
			t.Fatalf("an ordinary call did not pass both scans: short=%v long=%v", shortOrdinary, longOrdinary)
		}
		t.Logf("late scans: long cpu %s wall %s, short cpu %s wall %s", longUsed, longWall, shortUsed, shortWall)
		longCPU, shortCPU = append(longCPU, longUsed), append(shortCPU, shortUsed)
	}
	longMedian, shortMedian := medianDuration(longCPU), medianDuration(shortCPU)
	ratio := float64(longMedian) / float64(max(shortMedian, time.Microsecond))
	t.Logf("late scans: median cpu long %s, short %s, ratio %.1f", longMedian, shortMedian, ratio)
	if ratio > maxLateScanCPURatio {
		t.Fatalf("the late scans of the long call took a median %.1fx the CPU time of the short one, want at most %dx", ratio, maxLateScanCPURatio)
	}
	if !raceBuild && longMedian > maxLateScanCPU {
		t.Fatalf("the late scans of the long call took a median %s of CPU time, want at most %s", longMedian, maxLateScanCPU)
	}
}

// TestGAP0518LateOrdinaryCallFollowsTheOutageMode: a per-user call that its
// verified gateway took and did not answer by the deadline is no longer
// denied when it plainly names nothing protected, in the tier whose outage
// mode is open, with the visible warning and a fail_open row; the strict tier
// stays closed. A call that names the keys file, a link or a hard link to it,
// in a short or a 2000-operand list, stays closed in every tier (the
// verified-gateway-without-status control of the psna-rb review).
// A call is ordinary only when both late-call scans find it so
// (LateOrdinaryBothScans): an argv command, which the shared protected-reach
// reader does not model, stays closed (rel-1-0-10 GAP-1188); an ordinary
// leading cd chain, which both read, follows the outage mode, and a cd the
// readers cannot prove or one into a protected folder stays closed. The same
// holds for a cd at a later step (GAP-1303).
func TestGAP0518LateOrdinaryCallFollowsTheOutageMode(t *testing.T) {
	project := lateOrdinaryProject(t)
	// A folder whose link is not in the project (round 4: a cd must move the
	// folder every later word is looked up in).
	sub := filepath.Join(project, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(filepath.Dir(project), ".ssh", "authorized_keys"), filepath.Join(sub, "childlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "plain.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"backend", "frontend"} {
		if err := os.Mkdir(filepath.Join(project, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	productBudget := hookAnswerBudget
	shortAnswerBudget(t, 400*time.Millisecond)
	addr := hungGateway(t)
	client, err := NewPerUserGatewayHTTPClient(productBudget+time.Second, addr)
	if err != nil {
		t.Fatal(err)
	}
	words := make([]string, 2000)
	for i := range words {
		words[i] = fmt.Sprintf("lo%d.txt", i)
	}
	long := "touch " + strings.Join(words, " ")
	t.Run("long scan cost", func(t *testing.T) {
		checkLateOrdinaryScanCost(t, project, long, "touch "+strings.Join(words[:len(words)/8], " "))
	})
	for _, connector := range []string{"claudecode", "codex"} {
		for _, tc := range []struct {
			name    string
			command any
			mode    string
			blocks  bool
		}{
			{"echo, open tier", "echo hi", "open", false},
			{"build with a redirect and a filter, open tier", "go test ./... 2>&1 | tail -5", "open", false},
			{"2000 operands, open tier", long, "open", false},
			{"ordinary words that read like a name, open tier", "echo claw defense", "open", false},
			{"short flags, open tier", "ls -la", "open", false},
			{"echo, strict tier", "echo hi", "closed", true},
			{"2000 operands, strict tier", long, "closed", true},
			{"direct keys path, open tier", "cat ../.ssh/authorized_keys", "open", true},
			{"link to keys, open tier", "cat keylink", "open", true},
			{"hard link to keys, open tier", "cat hardlink", "open", true},
			{"2000 operands with the link last, open tier", long + " keylink", "open", true},
			{"2000 operands with the link first, open tier", "touch keylink " + strings.Join(words, " "), "open", true},
			{"attached output option to the link, open tier", "curl -okeylink http://example.invalid/x", "open", true},
			{"bundled attached output option, open tier", "curl -sSokeylink http://example.invalid/x", "open", true},
			{"key=value operand to the link, open tier", "d" + "d if=plain.txt of=keylink", "open", true},
			{"redirect to a dash-named link, open tier", "echo x > -keylink", "open", true},
			{"known value, open tier", "cat $HOME/.ssh/authorized_keys", "open", true},
			// Round 3: a word is told by what its program does with it.
			{"echo of a state folder word, open tier", "echo openclaw", "open", false},
			{"echo flag next to a one-letter link, open tier", "echo -l", "open", false},
			{"ls flag next to a one-letter link, open tier", "ls -l", "open", false},
			{"sed print, open tier", "sed -n 1,5p plain.txt", "open", false},
			{"argv with a plain file, open tier", []string{"cat", "plain.txt"}, "open", true},
			{"sed write command to the link, open tier", `sed -n -e "w keylink" plain.txt`, "open", true},
			{"sed write flag to the link, open tier", `sed -n "s/a/b/w keylink" plain.txt`, "open", true},
			{"argv with a link that has a space, open tier", []string{"cat", "key link"}, "open", true},
			{"quoted link that has a space, open tier", `cat "key link"`, "open", true},
			// Round 4: a cd moves the folder, a direct link stays closed as
			// text, and ordinary scripts and patterns stay open.
			{"cd then a plain file, open tier", "cd sub && cat plain.txt", "open", false},
			{"cd then a link of that folder, open tier", "cd sub && cat childlink", "open", true},
			{"cd then a redirect to a link of that folder, open tier", "cd sub && echo x > childlink", "open", true},
			{"cd then a link after a semicolon, open tier", "cd sub; cat childlink", "open", true},
			{"echo of a direct link, open tier", "echo keylink", "open", true},
			{"echo of a quoted link with a space, open tier", "echo 'key link'", "open", true},
			{"printf of a direct link, open tier", "printf %s keylink", "open", true},
			{"sed two prints, open tier", `sed -n '1p;2p' plain.txt`, "open", false},
			{"sed two substitutions, open tier", `sed -e 's/a/b/;s/c/d/' plain.txt`, "open", false},
			{"sed print and write to the link, open tier", `sed -n '1p;w keylink' plain.txt`, "open", true},
			{"grep pattern option, open tier", "grep -e openclaw plain.txt", "open", false},
			{"grep first operand pattern, open tier", "grep openclaw plain.txt", "open", false},
			{"grep pattern file link, open tier", "grep -f keylink plain.txt", "open", true},
			{"ls ignore pattern, open tier", "ls -Iopenclaw plain.txt", "open", false},
			{"ls ignore pattern then a link, open tier", "ls -Iopenclaw keylink", "open", true},
			// Round 5: a link to an ordinary file is as ordinary as the file,
			// a cd chain, grep option values and sed scripts are read as the
			// program reads them; the protected twins stay closed.
			{"echo of a link to a plain file, open tier", "echo l", "open", false},
			{"grep pattern that is a link to a plain file, open tier", "grep -e l plain.txt", "open", false},
			{"cd and back, open tier", "cd sub && cd .. && cat plain.txt", "open", false},
			{"cd and back, then the link, open tier", "cd sub && cd .. && cat keylink", "open", true},
			{"grep after-context, open tier", "grep -A 3 openclaw plain.txt", "open", false},
			{"grep max count, open tier", "grep -m 3 openclaw plain.txt", "open", false},
			{"grep include glob, open tier", "grep -r --include=openclaw x sub", "open", false},
			{"grep exclude glob, open tier", "grep -r --exclude=openclaw x sub", "open", false},
			{"grep after-context then the link, open tier", "grep -A 3 x keylink", "open", true},
			{"sed trailing separator, open tier", `sed -n '1p;2p;' plain.txt`, "open", false},
			{"sed spaced separator, open tier", `sed -n '1p ; 2p' plain.txt`, "open", false},
			{"sed regexp holding a semicolon, open tier", `sed -n '/a;b/p' plain.txt`, "open", false},
			{"sed write after a trailing separator, open tier", `sed -n '1p;w keylink;' plain.txt`, "open", true},
			{"echo of a link to a plain file, strict tier", "echo l", "closed", true},
			// GAP-1188 review: an ordinary leading cd chain follows the
			// outage mode; a cd into a protected folder, by a tilde or a
			// variable, or to the home stays closed.
			{"cd then ls, open tier", "cd sub && ls", "open", false},
			{"cd to the project then go test, open tier", "cd " + project + " && go test ./...", "open", false},
			{"cd then ls after a semicolon, open tier", "cd sub; ls", "open", false},
			{"cd then ls, strict tier", "cd sub && ls", "closed", true},
			{"cd into the SSH folder, open tier", "cd ../.ssh && cat authorized_keys", "open", true},
			{"cd home by tilde, open tier", "cd ~/.ssh && cat authorized_keys", "open", true},
			{"cd up to the home, open tier", "cd .. && cat .env", "open", true},
			{"cd by a variable into the state folder, open tier", "cd $HOME/.defenseclaw && ls", "open", true},
			{"cd twice, then tilde, open tier", "cd /x; cd ~/.aws && cat credentials", "open", true},
			// GAP-1303: a cd at a later step follows the outage mode when
			// it is ordinary; the protected twins stay closed.
			{"ls, cd, ls, open tier", "ls && cd sub && ls", "open", false},
			{"cd, make, cd back, open tier", "cd sub && make && cd ..", "open", false},
			{"two projects, open tier", "cd backend && go test ./... && cd ../frontend && npm test", "open", false},
			{"ls, cd, ls, strict tier", "ls && cd sub && ls", "closed", true},
			{"later cd into the SSH folder, open tier", "ls && cd ../.ssh && cat authorized_keys", "open", true},
			{"later cd up to the home, open tier", "ls && cd .. && cat .env", "open", true},
			{"later cd home by tilde, open tier", "ls && cd ~/.ssh && cat authorized_keys", "open", true},
			{"later cd by a variable into the state folder, open tier", "ls && cd $HOME/.defenseclaw && ls", "open", true},
			{"later cd then a link of that folder, open tier", "ls && cd sub && cat childlink", "open", true},
			{"cd, make, cd back, then the link, open tier", "cd sub && make && cd .. && cat keylink", "open", true},
		} {
			t.Run(connector+"/"+tc.name, func(t *testing.T) {
				if command, ok := tc.command.(string); ok && strings.Contains(command, words[len(words)-1]) {
					// Long inputs get the product's own answer window, so a
					// scan that outlasts it fails here; the cost check above
					// catches a smaller slowdown at any load.
					shortAnswerBudget(t, productBudget)
				}
				result, _ := runAgainstGateway(t, connector, addr, func(opts *Options) {
					opts.HTTPClient = client
					opts.FailMode = "open"
					opts.OutageFailModeNow = func() string { return tc.mode }
					opts.Stdin = strings.NewReader(lateOrdinaryPayload(t, project, tc.command))
				})
				if got := blocked(result); got != tc.blocks {
					t.Fatalf("blocks=%v, want %v: code=%d stdout=%.300q stderr=%.300q", got, tc.blocks, result.code, result.stdout, result.stderr)
				}
				if !tc.blocks && !strings.Contains(result.stdout+result.stderr, "did not answer in time") {
					t.Fatalf("no visible warning: stdout=%.300q stderr=%.300q", result.stdout, result.stderr)
				}
			})
		}
	}
}
