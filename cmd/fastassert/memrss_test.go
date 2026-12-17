//go:build unix && !race

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// The race detector's shadow memory roughly triples the peak, so this file is not built under
// -race; `make memtest` runs it in a plain build.

const (
	envRSSArgs = "FASTASSERT_RSS_ARGS" // the JSON argument list TestPeakRSSChild passes to run
	envRSSOut  = "FASTASSERT_RSS_OUT"  // where TestPeakRSSChild writes "<exit code> <peak bytes>"
	maxRSS     = 1 << 30               // TECH-SPEC reliability row: under 1 GB
	maxBaseRSS = 256 << 20             // the child's peak before it runs anything

	// lockValueCap is the lockfile value cap (cli#46 Part B); the fixtures are sized from it.
	lockValueCap = lock.MaxValues
)

// depth5 is one array element holding five values; at this depth the byte caps bind at about
// 98.8% of the value caps, so fixtures are sized from both.
var depth5 = map[string]any{"a": map[string]any{"b": map[string]any{"c": map[string]any{"d": map[string]any{}}}}}

func items(n int) []any {
	x := make([]any, n)
	for i := range x {
		x[i] = depth5
	}
	return x
}

// fit returns the largest n for which size(n) stays within both caps, from the cost of one and
// two units (each unit adds the same bytes and values), less a small margin.
func fit(t *testing.T, size func(n int) (bytes, values int), maxBytes, maxValues int) int {
	t.Helper()
	b1, v1 := size(1)
	b2, v2 := size(2)
	db, dv := b2-b1, v2-v1
	if db <= 0 || dv <= 0 {
		t.Fatalf("a unit adds %d bytes and %d values", db, dv)
	}
	return 1 + min((maxBytes-b1)/db, (maxValues-v1)/dv) - 16
}

// lockBytes is the canonical lockfile of doc, as lock.Encode would write it; the caller checks
// it with lock.Read.
func lockBytes(t *testing.T, roles []string, tools []any) []byte {
	t.Helper()
	r := make([]any, len(roles))
	for i, s := range roles {
		r[i] = s
	}
	doc := map[string]any{
		"schemaVersion": float64(surface.SchemaVersion), "method": string(surface.MethodTest),
		"roles": r, "tools": tools, "prompts": []any{}, "resources": []any{}, "evidence": []any{}, "views": []any{},
	}
	if err := canon.Canonicalize(doc); err != nil {
		t.Fatal(err)
	}
	b, err := canon.PrettyLimit(doc, canon.LockOrder, 0)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func values(t *testing.T, b []byte) int {
	t.Helper()
	v, err := canon.ParseLimit(b, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	return canon.CountValues(v)
}

// headLock is one tool of depth-5 elements at the lockfile value cap, padded with one string to
// within 1 KiB of the byte cap: at 1<<20 values the elements alone fill about half of
// MaxLockBytes, and both caps together cost more than either.
func headLock(t *testing.T) []byte {
	t.Helper()
	gen := func(n, pad int) []byte {
		return lockBytes(t, []string{"r1"}, []any{map[string]any{"role": "r1", "view": surface.DefaultView, "name": "t",
			"inputSchema": map[string]any{"type": "object", "pad": strings.Repeat("p", pad), "x": items(n)}}})
	}
	n := fit(t, func(n int) (int, int) { b := gen(n, 0); return len(b), values(t, b) }, lock.MaxLockBytes, lockValueCap)
	b := gen(n, 0)
	b = gen(n, lock.MaxLockBytes-len(b)-1) // the pad is plain ASCII: one byte each
	if len(b) > lock.MaxLockBytes || len(b) < lock.MaxLockBytes-1<<10 {
		t.Fatalf("head lockfile is %d bytes, want within 1 KiB of %d", len(b), lock.MaxLockBytes)
	}
	return b
}

// nameOnlyLock is a base lockfile of tools that carry only a role, a view and a name (4 values
// each), spread over roles of surface.MaxTools tools each, at the lockfile caps.
func nameOnlyLock(t *testing.T) []byte {
	t.Helper()
	gen := func(n int) []byte {
		var roles []string
		tools := make([]any, n)
		for i := range n {
			role := "r" + strconv.Itoa(1+i/surface.MaxTools)
			if i%surface.MaxTools == 0 {
				roles = append(roles, role)
			}
			tools[i] = map[string]any{"role": role, "view": surface.DefaultView, "name": "t" + strconv.Itoa(i)}
		}
		return lockBytes(t, roles, tools)
	}
	// Names grow by a digit now and then, so size from a 10,000-tool sample, then trim.
	b1, b2 := gen(10_000), gen(20_000)
	db, dv := (len(b2)-len(b1))/10_000+1, 4
	n := 10_000 + min((lock.MaxLockBytes-len(b1))/db, (lockValueCap-values(t, b1))/dv) - 16
	b := gen(n)
	for len(b) > lock.MaxLockBytes || values(t, b) > lockValueCap {
		n -= 1000
		b = gen(n)
	}
	return b
}

// bigSurface is one depth-5 tool at the surface file caps.
func bigSurface(t *testing.T) sf {
	t.Helper()
	gen := func(n int) *surface.File {
		return &surface.File{Method: surface.MethodTest, Role: "r1", View: surface.DefaultView, RunID: "rss",
			Producer: surface.Producer{Name: "t", Version: "1"}, Prompts: []any{}, Resources: []any{}, Evidence: []surface.Evidence{},
			Tools: []any{map[string]any{"name": "t", "inputSchema": map[string]any{"type": "object", "x": items(n)}}}}
	}
	n := fit(t, func(n int) (int, int) {
		b, err := surface.Encode(gen(n))
		if err != nil {
			t.Fatal(err)
		}
		return len(b), values(t, b)
	}, surface.MaxRunBytes, surface.MaxValues)
	return sf{role: "r1", tools: gen(n).Tools}
}

// gitInit makes workdir a repository whose HEAD^1 holds base and HEAD holds head (each a map
// of file name to content), and leaves head's files in the work tree.
func gitInit(t *testing.T, workdir string, base, head map[string][]byte) {
	t.Helper()
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", workdir}, args...)...) //nolint:gosec // test fixture: system git in a temp dir
		cmd.Env = fixtureEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	commit := func(files map[string][]byte) {
		for name, b := range files {
			if err := os.WriteFile(filepath.Join(workdir, name), b, 0o600); err != nil {
				t.Fatal(err)
			}
			git("add", name)
		}
		git("commit", "-q", "--allow-empty", "-m", "c")
	}
	git("init", "-q", ".")
	commit(base)
	commit(head)
}

func checkLock(t *testing.T, name string, b []byte, wantErr error) {
	t.Helper()
	_, err := lock.Read(b)
	if wantErr == nil && err != nil {
		t.Fatalf("%s: lock.Read: %v", name, err)
	}
	if wantErr != nil && !errors.Is(err, wantErr) {
		t.Fatalf("%s: lock.Read = %v, want %v", name, err, wantErr)
	}
	if wantErr != nil { // parsing all of a hostile file only to count it would cost the parent GBs
		t.Logf("%s: %d bytes, refused", name, len(b))
		return
	}
	t.Logf("%s: %d bytes, %d values", name, len(b), values(t, b))
}

// hostileLock is a lockfile of at most MaxLockBytes whose value count passes the cap, built of
// compact depth-5 objects: the costliest shape per value to parse, not the cheapest (0,).
func hostileLock() []byte {
	head := `{"schemaVersion":1,"method":"test","roles":["r1"],"tools":[{"role":"r1","view":"default","name":"t","inputSchema":{"x":[`
	tail := `]}}],"prompts":[],"resources":[],"evidence":[],"views":[]}`
	const unit = `{"a":{"b":{"c":{"d":{}}}}}`
	n := (lock.MaxLockBytes - len(head) - len(tail) + 1) / (len(unit) + 1)
	return []byte(head + strings.Repeat(unit+",", n-1) + unit + tail)
}

// TestPeakRSS (cli#46) runs each command at the value caps in a fresh child process (this test
// binary, running only TestPeakRSSChild) and reads the child's own peak RSS. The child calls
// applyMemLimit as main does, with GOMEMLIMIT and GOGC removed from its environment.
//
//   - audit-ci-base: audit --ci --base HEAD^1 with a near-cap surface, a name-only base
//     lockfile and a depth-5 HEAD lockfile, both at the lockfile caps;
//   - audit-hostile-head: the same with a HEAD lockfile refused at the value cap (exit 4);
//   - lock-update-hostile: lock --update over a near-cap surface and a hostile 64 MiB lockfile
//     (noted as unreadable and rewritten: exit 0);
//   - lock-update-at-cap: lock --update over a near-cap surface and the HEAD lockfile (read,
//     then rewritten: exit 0);
//   - audit-local: audit (no CI) of a near-cap surface against the HEAD lockfile (exit 1);
//   - dump-hostile-pages: dump against a server paging past the value cap (exit 4);
//   - dump-hostile-roles: dump of six roles, each one page just under the cap, refused once the
//     surface files pass MaxRunBytes in total (exit 4).
func TestPeakRSS(t *testing.T) {
	if testing.Short() {
		t.Skip("builds 64 MiB fixtures; make memtest runs it")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	cfg := []byte("schemaVersion: 1\nroles: [r1]\n")
	big := bigSurface(t)
	head, base, hostile := headLock(t), nameOnlyLock(t), hostileLock()
	checkLock(t, "head", head, nil)
	checkLock(t, "base", base, nil)
	checkLock(t, "hostile", hostile, lock.ErrTooLarge)

	type rssCase struct {
		name    string
		setup   func(dir string)
		args    []string
		ci      bool
		codes   []int
		output  string // what the run must print (stdout and stderr): the reason under test
		minPeak int64  // a floor, so a run that stopped early cannot pass on a small peak
	}
	ciRepo := func(headLock []byte) func(string) {
		return func(dir string) {
			newRun(t, dir, big)
			// The base config declares the base's roles, so the base reads as a valid lockfile.
			var l struct{ Roles []string }
			if err := json.Unmarshal(base, &l); err != nil {
				t.Fatal(err)
			}
			baseCfg := []byte("schemaVersion: 1\nroles: [" + strings.Join(l.Roles, ", ") + "]\n")
			gitInit(t, dir,
				map[string][]byte{"fastassert.yaml": baseCfg, "fastassert.lock": base},
				map[string][]byte{"fastassert.yaml": cfg, "fastassert.lock": headLock})
		}
	}
	cases := []rssCase{
		{name: "audit-ci-base", setup: ciRepo(head), args: []string{"audit", "--ci", "--base", "HEAD^1"}, ci: true, codes: []int{1},
			output: "fastassert.lock: changed", minPeak: 256 << 20},
		{name: "audit-hostile-head", setup: ciRepo(hostile), args: []string{"audit", "--ci", "--base", "HEAD^1"}, ci: true, codes: []int{4},
			output: "too many JSON values"},
		{name: "lock-update-hostile", setup: func(dir string) {
			writeConfig(t, dir, string(cfg))
			if err := os.WriteFile(lockPath(dir), hostile, 0o600); err != nil {
				t.Fatal(err)
			}
			writeRun(t, dir, "rss", big)
			writeMarker(t, dir, "rss")
		}, args: []string{"lock", "--update"}, codes: []int{0}, // the unreadable lockfile is noted and rewritten
			output: "too many JSON values"},
		{name: "lock-update-at-cap", setup: func(dir string) {
			writeConfig(t, dir, string(cfg))
			if err := os.WriteFile(lockPath(dir), head, 0o600); err != nil {
				t.Fatal(err)
			}
			writeRun(t, dir, "rss", big)
			writeMarker(t, dir, "rss")
		}, args: []string{"lock", "--update"}, codes: []int{0}, minPeak: 256 << 20}, // prints nothing; the floor shows it ran
		{name: "audit-local", setup: func(dir string) {
			writeConfig(t, dir, string(cfg))
			if err := os.WriteFile(lockPath(dir), head, 0o600); err != nil {
				t.Fatal(err)
			}
			writeRun(t, dir, "rss", big)
			writeMarker(t, dir, "rss")
		}, args: []string{"audit"}, codes: []int{1}, output: "fastassert.lock: changed", minPeak: 256 << 20},
		{name: "dump-hostile-pages", setup: func(string) {}, args: []string{"dump", "--cmd", fakeCmd("hostilepages")}, codes: []int{4},
			output: "the surface holds more than"},
		{name: "dump-hostile-roles", setup: func(dir string) {
			var b strings.Builder
			b.WriteString("schemaVersion: 1\nroles: [r1, r2, r3, r4, r5, r6]\nci:\n  roleEnv:\n")
			for i := 1; i <= 6; i++ {
				fmt.Fprintf(&b, "    r%d: {FASTASSERT_ROLE: r%d}\n", i, i)
			}
			writeConfig(t, dir, b.String())
		}, args: []string{"dump", "--cmd", fakeCmd("bigpage")}, codes: []int{4}, output: "bytes in total"},
	}
	for _, c := range cases { // one at a time, to keep the runner's memory low
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			c.setup(dir)
			args, err := json.Marshal(c.args)
			if err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(t.TempDir(), "peak")
			cmd := exec.Command(os.Args[0], "-test.run=^TestPeakRSSChild$", "-test.count=1") //nolint:gosec // G204: re-exec of this test binary
			cmd.Dir = dir
			cmd.Env = append(childEnv(c.ci), envRSSArgs+"="+string(args), envRSSOut+"="+out)
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("child: %v\n%s", err, tail(b))
			}
			b, err := os.ReadFile(out) //nolint:gosec // G304: a file in this test's own temp dir
			if err != nil {
				t.Fatal(err)
			}
			var code int
			var peak int64
			var output string
			if _, err := fmt.Sscanf(string(b), "%d %d", &code, &peak); err != nil {
				t.Fatalf("child output %q: %v", tail(b), err)
			}
			if _, rest, ok := strings.Cut(string(b), "\n"); ok {
				output = rest
			}
			t.Logf("%s: exit %d, peak RSS %d MiB", c.name, code, peak>>20)
			if !contains(c.codes, code) || !strings.Contains(output, c.output) {
				t.Errorf("%s: exit %d, want one of %v and output holding %q; output:\n%s", c.name, code, c.codes, c.output, tail([]byte(output)))
			}
			if peak < c.minPeak {
				t.Errorf("%s: peak RSS %d MiB is under the %d MiB floor: did the run stop early?", c.name, peak>>20, c.minPeak>>20)
			}
			if peak <= 0 || peak >= maxRSS {
				t.Errorf("%s: peak RSS %d MiB, want under %d MiB", c.name, peak>>20, maxRSS>>20)
			}
		})
	}
}

func contains(s []int, v int) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func tail(b []byte) []byte {
	if len(b) > 4000 {
		return b[len(b)-4000:]
	}
	return b
}

// childEnv is this process's environment without the Go memory settings and the CI variables,
// with git's configuration isolated; ci adds CI=true.
func childEnv(ci bool) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "GOMEMLIMIT", "GOGC", "GODEBUG", "CI", "GITHUB_ACTIONS", "GITLAB_CI", "CIRCLECI":
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if ci {
		env = append(env, "CI=true")
	}
	return env
}

// TestPeakRSSChild is the child side of TestPeakRSS; it does nothing in a normal run.
func TestPeakRSSChild(t *testing.T) {
	raw := os.Getenv(envRSSArgs)
	if raw == "" {
		t.Skip("runs only as the child of TestPeakRSS")
	}
	var args []string
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		t.Fatal(err)
	}
	// A reading that starts high is not this process's own: fail rather than pass on it.
	if base := rssPeak(t); base >= maxBaseRSS {
		t.Fatalf("peak RSS is already %d MiB before the command", base>>20)
	}
	applyMemLimit(os.Getenv)
	var output bytes.Buffer // stdout and stderr both: small next to what is measured
	code := run(args, strings.NewReader(""), &output, &output, os.Getwd, os.Getenv)
	peak := rssPeak(t)
	report := fmt.Sprintf("%d %d\n%s", code, peak, output.Bytes())
	if err := os.WriteFile(os.Getenv(envRSSOut), []byte(report), 0o600); err != nil { //nolint:gosec // G703: a path the parent test chose in its temp dir
		t.Fatal(err)
	}
}

// rssPeak is this process's peak resident set size in bytes, as internal/mcpclient's peakRSS:
// VmHWM on Linux (ru_maxrss there survives exec), ru_maxrss elsewhere (bytes on Darwin, KiB on
// the BSDs).
func rssPeak(t *testing.T) int64 {
	t.Helper()
	if runtime.GOOS == "linux" {
		status, err := os.ReadFile("/proc/self/status")
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(status), "\n") {
			if rest, ok := strings.CutPrefix(line, "VmHWM:"); ok {
				f := strings.Fields(rest)
				n, err := strconv.ParseInt(f[0], 10, 64)
				if err != nil || len(f) != 2 || f[1] != "kB" {
					t.Fatalf("VmHWM line %q", line)
				}
				return n * 1024
			}
		}
		t.Fatal("no VmHWM line in /proc/self/status")
	}
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	peak := int64(ru.Maxrss) //nolint:unconvert // int32 on some platforms
	if runtime.GOOS != "darwin" && runtime.GOOS != "ios" {
		peak *= 1024
	}
	return peak
}
