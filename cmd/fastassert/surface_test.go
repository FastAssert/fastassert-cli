package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

const goldenDir = "../../internal/surface/testdata/golden"

func env(runID, pages string) string {
	return fmt.Sprintf(`{"stdinVersion":1,"producer":{"name":"t","version":"1"},"runId":%q,"pages":%s}`, runID, pages)
}

func wd(dir string) func() (string, error) { return func() (string, error) { return dir, nil } }

const onePage = `{"tools":[{"tools":[{"name":"echo","inputSchema":{"type":"object"}}]}]}`

func runIn(t *testing.T, dir string, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(append([]string{"surface"}, args...), strings.NewReader(stdin), &out, &errb, wd(dir), noEnv)
	noRawStderr(t, errb.String())
	return code, out.String(), errb.String()
}

func TestSurfaceCmd(t *testing.T) {
	tests := []struct {
		name      string
		stdin     string
		args      []string
		want      int
		stderrHas []string
	}{
		{"write", env("r1", onePage), []string{"--stdin", "--write"}, 0, nil},
		{"empty surface", env("r1", `{}`), []string{"--stdin", "--write"}, 0,
			[]string{`note: surface for role "default" view "default" is empty`}},
		{"write and print", env("r1", onePage), []string{"--stdin", "--write", "--print"}, 2, nil},
		{"neither", env("r1", onePage), []string{"--stdin"}, 2, nil},
		{"no stdin flag", env("r1", onePage), []string{"--write"}, 2, nil},
		{"unknown flag", env("r1", onePage), []string{"--stdin", "--write", "--nope"}, 2, []string{"error: unknown flag --nope\nhint: run fastassert surface --help\n"}},
		{"extra arg", env("r1", onePage), []string{"--stdin", "--write", "x"}, 2, nil},
		{"slash role", env("r1", onePage), []string{"--stdin", "--write", "--role", "a/b"}, 2, nil},
		{"device role", env("r1", onePage), []string{"--stdin", "--write", "--role", "con"}, 2, nil},
		{"unknown key", `{"stdinVersion":1,"producer":{"name":"t","version":"1"},"runId":"r","pages":{},"x":1}`, []string{"--stdin", "--write"}, 2, []string{`unknown key "x"`}},
		{"unknown pages key", env("r", `{"x":[]}`), []string{"--stdin", "--write"}, 2, nil},
		{"missing runId", `{"stdinVersion":1,"producer":{"name":"t","version":"1"},"pages":{}}`, []string{"--stdin", "--write"}, 2, nil},
		{"duplicate key", `{"stdinVersion":1,"stdinVersion":1}`, []string{"--stdin", "--write"}, 2, nil},
		{"not json", `nope`, []string{"--stdin", "--write"}, 2, nil},
		{"newer version", `{"stdinVersion":2,"future":true}`, []string{"--stdin", "--write"}, 2,
			nil},
		{"tools is a string", env("r", `{"tools":[{"tools":"x"}]}`), []string{"--stdin", "--write"}, 3, nil},
		{"duplicate tool", env("r", `{"tools":[{"tools":[{"name":"a"},{"name":"a"}]}]}`), []string{"--stdin", "--write"}, 3, nil},
		{"escaped name", env("r", `{"tools":[{"tools":[{"name":"\u001b[31mx"}]}]}`), []string{"--stdin", "--print"}, 0,
			[]string{`MCP03.poison.tool-name-invalid tools "\x1b[31mx"`}},
		{"workflow command name", env("r", `{"tools":[{"tools":[{"name":"::warning::x"},{"name":"##[error]y"}]}]}`), []string{"--stdin", "--print"}, 0,
			[]string{`tools "::warning::x"`, `tools "##\u005berror]y"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			code, _, stderr := runIn(t, dir, tt.stdin, tt.args...)
			if code != tt.want {
				t.Errorf("exit = %d, want %d; stderr %q", code, tt.want, stderr)
			}
			for _, s := range tt.stderrHas {
				if !strings.Contains(stderr, s) {
					t.Errorf("stderr = %q, want it to contain %q", stderr, s)
				}
			}
		})
	}
}

func TestSurfaceCmdWrite(t *testing.T) {
	dir := t.TempDir()
	code, stdout, stderr := runIn(t, dir, env("r1", onePage), "--stdin", "--write", "--role", "admin")
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, ".fastassert", "surface", "admin.json")); err != nil {
		t.Error(err)
	}
}

func TestSurfaceCmdPrintGolden(t *testing.T) {
	for _, name := range []string{"full", "empty", "templates"} {
		t.Run(name, func(t *testing.T) {
			in, err := os.ReadFile(filepath.Join(goldenDir, name+".stdin.json")) //nolint:gosec // golden files under testdata
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join(goldenDir, name+".surface.json")) //nolint:gosec // golden files under testdata
			if err != nil {
				t.Fatal(err)
			}
			code, stdout, stderr := runIn(t, t.TempDir(), string(in), "--stdin", "--role", "viewer", "--print")
			if code != 0 {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			if stdout != string(want) {
				t.Errorf("stdout differs from %s.surface.json:\n%s", name, stdout)
			}
		})
	}
}

func TestSurfaceCmdMarker(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".fastassert"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".fastassert", "run.json"), []byte(`{"runId":"other"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runIn(t, dir, env("r1", onePage), "--stdin", "--write")
	want := `error: run ID "r1" does not match the run marker "other"` + "\nhint: rerun the test suite\n"
	if code != 2 || stderr != want {
		t.Errorf("exit %d stderr %q, want 2 and %q", code, stderr, want)
	}
	code, _, stderr = runIn(t, dir, env("other", onePage), "--stdin", "--write")
	if code != 0 {
		t.Errorf("matching marker: exit %d: %s", code, stderr)
	}
	if err := os.WriteFile(filepath.Join(dir, ".fastassert", "run.json"), []byte(`not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runIn(t, dir, env("r1", onePage), "--stdin", "--write"); code != 2 {
		t.Errorf("corrupt marker: exit %d, want 2", code)
	}
}

func TestSurfaceCmdNewerVersionExact(t *testing.T) {
	code, _, stderr := runIn(t, t.TempDir(), `{"stdinVersion":2,"future":true}`, "--stdin", "--write")
	want := "error: stdin format version 2 is newer than this binary supports (1); upgrade fastassert\n"
	if code != 2 || stderr != want {
		t.Errorf("exit %d stderr %q, want 2 and %q", code, stderr, want)
	}
}

// E: an invalid run ID is refused as such, before it is compared with the marker, and it is
// escaped on the way out.
func TestSurfaceCmdMarkerEscapedID(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".fastassert"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".fastassert", "run.json"), []byte(`{"runId":"other"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"aXb", strings.Repeat("r", 65), "con", ""} {
		in := strings.Replace(env(id, onePage), "X", `\u001b`, 1)
		code, _, stderr := runIn(t, dir, in, "--stdin", "--write")
		if code != 2 || !strings.Contains(stderr, "error: stdin: run ID ") || strings.Contains(stderr, "marker") {
			t.Errorf("id %q: exit %d stderr %q, want 2 and an invalid-run-ID line", id, code, stderr)
		}
	}
	code, _, stderr := runIn(t, dir, strings.Replace(env("aXb", onePage), "X", `\u001b`, 1), "--stdin", "--write")
	want := `error: stdin: run ID "a\x1bb" must be 1 to 64 characters of [A-Za-z0-9_-] and not a Windows device name` + "\n"
	if code != 2 || stderr != want {
		t.Errorf("exit %d stderr %q, want 2 and %q", code, stderr, want)
	}
}

func TestSurfaceCmdUnknownKeyCut(t *testing.T) {
	long := strings.Repeat("\u00e9", 1000)
	for _, in := range []string{
		`{"stdinVersion":1,"producer":{"name":"t","version":"1"},"runId":"r","pages":{},"` + long + `":1}`,
		env("r", `{"`+long+`":[]}`),
	} {
		code, _, stderr := runIn(t, t.TempDir(), in, "--stdin", "--write")
		cut := fmt.Sprintf("%q", strings.Repeat("\u00e9", 64))
		if code != 2 || !strings.Contains(stderr, "unknown key "+cut) || strings.Contains(stderr, strings.Repeat("\u00e9", 65)) {
			t.Errorf("exit %d stderr %q, want 2 and the key cut to 64 runes", code, stderr)
		}
	}
}

func TestSurfaceCmdFlags(t *testing.T) {
	t.Run("unknown flag is escaped", func(t *testing.T) {
		code, stdout, stderr := runIn(t, t.TempDir(), env("r1", onePage), "--stdin", "--\x1b[31mx")
		if code != 2 || stdout != "" || stderr != "error: unknown flag \"--\\x1b[31mx\"\nhint: run fastassert surface --help\n" {
			t.Errorf("exit %d stdout %q stderr %q", code, stdout, stderr)
		}
	})
	for _, h := range []string{"--help", "-h"} {
		t.Run(h, func(t *testing.T) {
			code, stdout, stderr := runIn(t, t.TempDir(), "", h)
			if code != 0 || stderr != "" || stdout != readFile(t, helpGolden("surface")) {
				t.Errorf("exit %d stdout %q stderr %q", code, stdout, stderr)
			}
		})
	}
}

func TestSurfaceCmdEvidenceLines(t *testing.T) {
	// Duplicated and unsorted evidence is printed once each, in the file's order, with its digest.
	in := env("r", `{"tools":[{"tools":[{"name":"z.z"},{"name":"a.a"},{"name":"ok"},{"name":"z.z"}]}]}`)
	code, stdout, stderr := runIn(t, t.TempDir(), in, "--stdin", "--print")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	f, err := surface.Decode([]byte(stdout))
	if err != nil {
		t.Fatal(err)
	}
	var want strings.Builder
	for _, e := range f.Evidence {
		fmt.Fprintf(&want, "note: %s %s %q %s\n", e.RuleID, e.Kind, e.Key, e.Digest)
	}
	if len(f.Evidence) != 2 || stderr != want.String() {
		t.Errorf("stderr %q, want %q", stderr, want.String())
	}
}

// nearCapMaxRatio bounds TestStdinNearCapMemory's pipeline TotalAlloc as a multiple of one
// canon.ParseLimit of the same input (P). Measured 2.82x (2.92x under -race). One extra retained parse adds about 1x
// (about 3.8x in total), so 3.3x catches it. The figure bounds cumulative allocation, not
// peak memory; the heap check in the test covers retention.
const nearCapMaxRatio = 3.3

// stdinAllocSince returns the TotalAlloc growth since before was read.
func stdinAllocSince(before *runtime.MemStats) uint64 {
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// schemaWith returns an envelope with one tool whose inputSchema holds n copies of item.
func schemaWith(item string, n int) string {
	return env("r", `{"tools":[{"tools":[{"name":"t","inputSchema":{"type":"object","x":[`+
		strings.TrimSuffix(strings.Repeat(item+",", n), ",")+`]}}]}]}`)
}

func TestStdinNearCapMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates hundreds of MB")
	}
	// Each {"a":{}} is two values; 64 values of headroom cover the envelope and tool fields.
	in := schemaWith(`{"a":{}}`, (surface.MaxValues-64)/2)
	var m0, m1, m2 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	v, err := canon.ParseLimit([]byte(in), surface.MaxValues)
	runtime.ReadMemStats(&m1)
	if err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(v)
	parse := m1.TotalAlloc - m0.TotalAlloc

	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	code, stdout, stderr := runIn(t, t.TempDir(), in, "--stdin", "--role", "r", "--print")
	grown := stdinAllocSince(&before)
	runtime.GC()
	runtime.ReadMemStats(&m2)
	ratio := float64(grown) / float64(parse)
	t.Logf("%d bytes in, exit %d, one parse %d bytes, pipeline TotalAlloc %d bytes (%.2fx), heap after %d bytes (before %d)",
		len(in), code, parse, grown, ratio, m2.HeapAlloc, before.HeapAlloc)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if _, err := surface.Decode([]byte(stdout)); err != nil {
		t.Fatalf("stdout does not decode: %v", err)
	}
	if ratio > nearCapMaxRatio {
		t.Errorf("pipeline allocated %.2fx one parse, want at most %.1fx", ratio, nearCapMaxRatio)
	}
	const slack = 64 << 20
	if m2.HeapAlloc > before.HeapAlloc+slack {
		t.Errorf("heap holds %d bytes after the run, baseline %d plus %d: a tree is retained", m2.HeapAlloc, before.HeapAlloc, slack)
	}
	runtime.KeepAlive(stdout)
}

// capParseAlloc returns the TotalAlloc of one canon.ParseLimit of in, which must hit the cap.
func capParseAlloc(t *testing.T, in string) uint64 {
	t.Helper()
	data := []byte(in)
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	_, err := canon.ParseLimit(data, surface.MaxValues)
	runtime.ReadMemStats(&m1)
	if !errors.Is(err, canon.ErrTooManyValues) {
		t.Fatalf("parse: %v", err)
	}
	return m1.TotalAlloc - m0.TotalAlloc
}

func TestStdinOverCap(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates hundreds of MB")
	}
	for _, item := range []string{`{"a":1}`, `[]`} {
		t.Run(item, func(t *testing.T) {
			// Just under the 32 MiB stdin cap, so the value cap is what refuses it.
			in := schemaWith(item, (surface.MaxRunBytes-1024)/(len(item)+1))
			if len(in) > surface.MaxRunBytes {
				t.Fatalf("fixture is %d bytes", len(in))
			}
			var before runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			code, stdout, stderr := runIn(t, t.TempDir(), in, "--stdin", "--print")
			grown := stdinAllocSince(&before)
			t.Logf("%d bytes in, exit %d, TotalAlloc %d bytes (%d MiB)", len(in), code, grown, grown>>20)
			if code != 4 || stdout != "" || !strings.Contains(stderr, "too many JSON values") {
				t.Fatalf("exit %d, stdout %q, stderr %q; want exit 4 and too many JSON values", code, stdout, stderr)
			}
			// Relative to one capped parse (P) of the same input, which scales across platforms and
			// -race: the pipeline is ReadAll plus that parse. Measured pipeline/P: 1.34x and 1.68x (1.65x and 2.37x under -race); limit is 2P + 3 x input.
			parse := capParseAlloc(t, in)
			t.Logf("one capped parse: %d bytes (pipeline %.2fx)", parse, float64(grown)/float64(parse))
			if limit := parse*2 + 3*uint64(len(in)); grown > limit {
				t.Errorf("allocated %d bytes, want at most %d", grown, limit)
			}
		})
	}
}

func TestStdinWriteCap(t *testing.T) {
	// The envelope itself is under the cap, but the surface file adds its fields and its own
	// role, view and tool keys, so it encodes past surface.MaxValues.
	dir := t.TempDir()
	code, _, stderr := runIn(t, dir, schemaWith("0", surface.MaxValues-15), "--stdin", "--role", "r", "--write")
	if code != 4 || !strings.Contains(stderr, "too many JSON values") {
		t.Fatalf("exit %d, stderr %q; want exit 4 naming the cap", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, ".fastassert", "surface", "r.json")); err == nil {
		t.Fatal("a surface file was written")
	}
	entries, _ := os.ReadDir(filepath.Join(dir, ".fastassert", "surface"))
	if len(entries) != 0 {
		t.Fatalf("files under .fastassert/surface: %v", entries)
	}
}

func TestMaxValuesHoldsLegit(t *testing.T) {
	if surface.MaxValues < surface.MaxTools*150 {
		t.Fatalf("MaxValues %d leaves under 150 values for each of %d tools", surface.MaxValues, surface.MaxTools)
	}
}

func TestStdinRunIDEchoCut(t *testing.T) {
	long := strings.Repeat("\u00e9", 10<<10)
	in := fmt.Sprintf(`{"stdinVersion":1,"producer":{"name":"t","version":"1"},"runId":%q,"pages":{}}`, long)
	code, _, stderr := runIn(t, t.TempDir(), in, "--stdin", "--print")
	if code != 2 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if n := strings.Count(stderr, "\u00e9"); n == 0 || n > maxEchoRunes {
		t.Fatalf("stderr echoes %d runes of the run ID, want 1 to %d", n, maxEchoRunes)
	}
}

func TestSurfaceCmdSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, ".fastassert")); err != nil {
		t.Skip(err)
	}
	if code, _, stderr := runIn(t, dir, env("r1", onePage), "--stdin", "--write"); code != 4 {
		t.Errorf("exit %d, want 4; stderr %q", code, stderr)
	}
}

func TestSurfaceCmdCollision(t *testing.T) {
	dir := t.TempDir()
	if code, _, e := runIn(t, dir, env("r1", onePage), "--stdin", "--write", "--role", "Admin"); code != 0 {
		t.Fatal(e)
	}
	if code, _, _ := runIn(t, dir, env("r1", onePage), "--stdin", "--write", "--role", "admin"); code != 2 {
		t.Errorf("case collision: exit %d, want 2", code)
	}
}

// countingReader yields n bytes of filler after a prefix and counts what was read.
type countingReader struct {
	prefix string
	n      int
	read   int
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.n <= 0 {
		return 0, io.EOF
	}
	if len(p) > c.n {
		p = p[:c.n]
	}
	for i := range p {
		p[i] = ' '
	}
	if c.read == 0 {
		copy(p, c.prefix)
	}
	c.n -= len(p)
	c.read += len(p)
	return len(p), nil
}

func TestSurfaceCmdCaps(t *testing.T) {
	t.Run("stdin over the cap", func(t *testing.T) {
		r := &countingReader{prefix: `{"stdinVersion":1`, n: surface.MaxRunBytes + 1 + 1<<20}
		var out, errb bytes.Buffer
		code := run([]string{"surface", "--stdin", "--write"}, r, &out, &errb, wd(t.TempDir()), noEnv)
		if code != 4 {
			t.Errorf("exit %d, want 4; %q", code, errb.String())
		}
		if r.read > surface.MaxRunBytes+1 {
			t.Errorf("read %d bytes, want at most %d", r.read, surface.MaxRunBytes+1)
		}
	})
	t.Run("single oversized page", func(t *testing.T) {
		big := strings.Repeat("a", surface.MaxRunBytes)
		in := env("r", `{"tools":[{"tools":[{"name":"a","description":"`+big+`"}]}]}`)
		if code, _, _ := runIn(t, t.TempDir(), in, "--stdin", "--write"); code != 4 {
			t.Errorf("exit %d, want 4", code)
		}
	})
	t.Run("501 pages", func(t *testing.T) {
		pages := strings.TrimSuffix(strings.Repeat(`{"tools":[]},`, surface.MaxPages+1), ",")
		in := env("r", `{"tools":[`+pages+`]}`)
		if code, _, _ := runIn(t, t.TempDir(), in, "--stdin", "--write"); code != 4 {
			t.Errorf("exit %d, want 4", code)
		}
	})
	t.Run("5001 tools", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i <= surface.MaxTools; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"name":"t%d"}`, i)
		}
		in := env("r", `{"tools":[{"tools":[`+b.String()+`]}]}`)
		if code, _, _ := runIn(t, t.TempDir(), in, "--stdin", "--write"); code != 4 {
			t.Errorf("exit %d, want 4", code)
		}
	})
}

// cli#45: surface --print writes the surface-file bytes to stdout; a server string holding
// "##[" or "::" must not reach a CI log as a workflow command.
func TestSurfacePrintNoWorkflowCommand(t *testing.T) {
	pages := `{"tools":[{"tools":[{"name":"##[error]y"},{"name":"ok","description":"x ##[warning]z\n::error::w","inputSchema":{"type":"object","properties":{"##[k":{"type":"string"}}}}]}]}`
	code, out, stderr := runIn(t, t.TempDir(), env("r", pages), "--stdin", "--print")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if strings.Contains(out, "##[") {
		t.Errorf("stdout holds a raw ##[:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "::") {
			t.Errorf("stdout line starts with :: %q", line)
		}
	}
	if !strings.Contains(out, `"##\u005berror]y"`) {
		t.Errorf("stdout lacks the escaped name:\n%s", out)
	}
}
