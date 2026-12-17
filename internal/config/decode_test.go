package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"testing"
)

func mustRead(t testing.TB, name string) []byte {
	t.Helper()
	b, err := fs.ReadFile(os.DirFS("testdata"), name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wantErr(t *testing.T, in string, substrs ...string) {
	t.Helper()
	_ = errOf(t, in, substrs...)
}

func errOf(t *testing.T, in string, substrs ...string) error {
	t.Helper()
	got, err := decode([]byte(in))
	if err == nil {
		t.Fatalf("decode accepted %q: %+v", in, got)
	}
	for _, s := range substrs {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("error %q lacks %q", err, s)
		}
	}
	return err
}

func TestDecodeValid(t *testing.T) {
	c, err := decode(mustRead(t, "spec-example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.SchemaVersion != "1" || c.Server != "packages/files-server" || c.Start != "node dist/server.js" {
		t.Errorf("scalars: %+v", c)
	}
	if got := strings.Join(c.Env, ","); got != "DATABASE_URL,LOG_LEVEL" {
		t.Errorf("env = %q", got)
	}
	if got := strings.Join(c.Roles, ","); got != "viewer,admin" {
		t.Errorf("roles = %q", got)
	}
	if got := c.Views["viewer"]; len(got) != 1 || got[0] != "repos" {
		t.Errorf("views = %v", c.Views)
	}
	if c.Discovery != "views" || len(c.IgnoreTools) != 1 || len(c.VolatileTools) != 1 || len(c.Approvers) != 2 {
		t.Errorf("lists: %+v", c)
	}
	if c.CI.FailOn != "high" || len(c.CI.Paths) != 1 || c.CI.Paths[0] != "." || c.CI.RequireVerified ||
		c.CI.Build != "npm run build" || c.CI.SARIF != "auto" {
		t.Errorf("ci: %+v", c.CI)
	}
	if c.CI.RoleEnv["viewer"]["FASTASSERT_ROLE"] != "viewer" {
		t.Errorf("roleEnv = %v", c.CI.RoleEnv)
	}
	if len(c.Suppressions) != 1 {
		t.Fatalf("suppressions = %v", c.Suppressions)
	}
	s := c.Suppressions[0]
	if s.Rule != "MCP02.schema.unconstrained-string" || s.Reason != "Validated in middleware; see src/auth.ts" ||
		s.Location != "viewer/read_file#/inputSchema/properties/path" || s.Expires != "2027-01-31" {
		t.Errorf("suppression = %+v", s)
	}
}

func TestDecodeEmpty(t *testing.T) {
	for _, in := range []string{"", "# only a comment\n", "---\n", "~\n", "\xEF\xBB\xBF"} {
		c, err := decode([]byte(in))
		if err != nil {
			t.Errorf("%q: %v", in, err)
		} else if c == nil || c.SchemaVersion != "" {
			t.Errorf("%q: %+v", in, c)
		}
	}
}

func TestDecodeInvalidFixtures(t *testing.T) {
	files, err := fs.Glob(os.DirFS("testdata"), "invalid/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	for _, f := range files {
		b := mustRead(t, f)
		first, _, _ := strings.Cut(string(b), "\n")
		want, ok := strings.CutPrefix(first, "# want: ")
		if !ok {
			t.Errorf("%s: first line must be '# want: <substring>'", f)
			continue
		}
		_, derr := decode(b)
		if derr == nil {
			t.Errorf("%s: accepted", f)
		} else if !strings.Contains(derr.Error(), want) {
			t.Errorf("%s: error %q lacks %q", f, derr, want)
		}
	}
}

// Review focus 1: the classic billion-laughs file is refused before any expansion.
func TestDecodeAliasBomb(t *testing.T) {
	var b strings.Builder
	b.WriteString("schemaVersion: 1\nlol0: &a0 [\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\"]\n")
	for i := 1; i < 10; i++ {
		fmt.Fprintf(&b, "lol%d: &a%d [", i, i)
		for j := 0; j < 9; j++ {
			if j > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, "*a%d", i-1)
		}
		b.WriteString("]\n")
	}
	in := []byte(b.String())
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := decode(in)
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "anchors and aliases are not allowed") {
		t.Fatalf("err = %v", err)
	}
	// No t.Parallel() anywhere in this package, so the delta is this decode's alone.
	if d := after.TotalAlloc - before.TotalAlloc; d > 16<<20 {
		t.Errorf("allocated %d bytes", d)
	}
}

// Review focus 2: depth is an error, not a stack overflow.
func TestDecodeDeepNesting(t *testing.T) {
	n := 20000
	cases := map[string]string{
		"flow sequences": "env: " + strings.Repeat("[", n) + strings.Repeat("]", n) + "\n",
		"flow mappings":  "ci: " + strings.Repeat("{roleEnv: ", n) + "x" + strings.Repeat("}", n) + "\n",
		"block sequence": "env:\n" + strings.Repeat("- ", n) + "x\n",
	}
	for name, in := range cases {
		if len(in) > MaxBytes {
			t.Fatalf("%s: fixture is %d bytes, so the size cap would fire first", name, len(in))
		}
		_, err := decode([]byte(in))
		if err == nil || !strings.Contains(err.Error(), "exceeded max depth") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// Block sequence: the line is named.
	_, err := decode([]byte(cases["block sequence"]))
	if err == nil || !strings.Contains(err.Error(), "fastassert.yaml:2: exceeded max depth of 10000") {
		t.Errorf("block sequence line: %v", err)
	}
	// Deep but within the limit, closed, and under a known key: accepted by pass 1, then refused
	// by pass 2 as a type mismatch. Never a panic or a depth error.
	ok := "env: " + strings.Repeat("[", 5000) + strings.Repeat("]", 5000) + "\n"
	if _, err := decode([]byte(ok)); err == nil || strings.Contains(err.Error(), "max depth") {
		t.Errorf("5000-deep valid nesting: %v", err)
	}
}

// Review focus 3: the key and the line are named, and no private type name leaks (Q1).
func TestDecodeStrictKeys(t *testing.T) {
	cases := []struct{ in, want string }{
		{"schemaVersion: 1\nRoles: [a]\n", "fastassert.yaml:2: field Roles not found"},
		{"schemaVersion: 1\nci:\n  fail_on: high\n", "fastassert.yaml:3: field fail_on not found"},
		{"schemaVersion: 1\nfailOn: high\n", "fastassert.yaml:2: field failOn not found"},
		{"server: a\nserver: b\n", "fastassert.yaml:2: mapping key \"server\" already defined at line 1"},
		{"ci:\n  failOn: high\n  failOn: low\n", "fastassert.yaml:3: mapping key \"failOn\" already defined at line 2"},
		{"suppressions:\n  - rule: a\n    rule: b\n", "fastassert.yaml:3: mapping key \"rule\" already defined at line 2"},
		{"suppressions:\n  - rule: a\n    why: b\n", "fastassert.yaml:3: field why not found"},
	}
	for _, c := range cases {
		err := errOf(t, c.in, c.want)
		if strings.Contains(err.Error(), "raw") || strings.Contains(err.Error(), "yaml: ") {
			t.Errorf("%q: library detail leaked: %v", c.in, err)
		}
		var ce *Error
		if !errors.As(err, &ce) || ce.Line == 0 {
			t.Errorf("%q: not a *Error with a line: %#v", c.in, err)
		}
	}
}

func TestDecodeSize(t *testing.T) {
	pad := func(n int) []byte {
		head := "schemaVersion: 1\n#"
		return []byte(head + strings.Repeat("x", n-len(head)))
	}
	if _, err := decode(pad(MaxBytes)); err != nil {
		t.Errorf("exactly MaxBytes: %v", err)
	}
	_, err := decode(pad(MaxBytes + 1))
	if !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), "exceeds 262144 bytes") {
		t.Errorf("MaxBytes+1: %v", err)
	}
}

func TestDecodeMultiDoc(t *testing.T) {
	wantErr(t, "---\nschemaVersion: 1\n---\nschemaVersion: 1\n", "more than one document")
	wantErr(t, "schemaVersion: 1\n...\n---\nserver: a\n", "more than one document")
}

func TestDecodeTags(t *testing.T) {
	for _, in := range []string{"server: !!binary eA==\n", "server: !custom x\n", "server: !!str x\n", "env: !!seq [a]\n", "!!map\nserver: a\n"} {
		wantErr(t, in, "explicit tags are not allowed")
	}
}

func TestDecodeMergeKey(t *testing.T) {
	wantErr(t, "ci: {<<: {failOn: high}}\n", "merge keys are not allowed")
	wantErr(t, "<<: {server: a}\n", "merge keys are not allowed")
}

func TestDecodeAnchorsAndAliases(t *testing.T) {
	wantErr(t, "env: &a [x]\n", "anchors and aliases are not allowed")
	wantErr(t, "a: &a x\nserver: *a\n", "anchors and aliases are not allowed")
}

func TestDecodeBOM(t *testing.T) {
	c, err := decode([]byte("\xEF\xBB\xBFschemaVersion: 1\n"))
	if err != nil || c.SchemaVersion != "1" {
		t.Errorf("UTF-8 BOM: %v %+v", err, c)
	}
	// UTF-16 of "schemaVersion: 1\n" with both BOMs.
	le := []byte{0xFF, 0xFE}
	be := []byte{0xFE, 0xFF}
	const text = "schemaVersion: 1\n"
	for i := 0; i < len(text); i++ {
		le = append(le, text[i], 0)
		be = append(be, 0, text[i])
	}
	for name, in := range map[string][]byte{"LE": le, "BE": be} {
		_, err := decode(in)
		if err == nil || !strings.Contains(err.Error(), "UTF-16") {
			t.Errorf("UTF-16 %s: %v", name, err)
		}
	}
}

func TestDecodeWideMapping(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 25000; i++ {
		fmt.Fprintf(&b, "k%d: 0\n", i)
	}
	if b.Len() > MaxBytes {
		t.Fatalf("fixture is %d bytes", b.Len())
	}
	wantErr(t, b.String(), "more than 1000 entries")

	var s strings.Builder
	s.WriteString("env:\n")
	for i := 0; i < 1001; i++ {
		fmt.Fprintf(&s, "  - a%d\n", i)
	}
	wantErr(t, s.String(), "more than 1000 entries")

	// Exactly 1000 is fine.
	var ok strings.Builder
	ok.WriteString("env:\n")
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&ok, "  - a%d\n", i)
	}
	if c, err := decode([]byte(ok.String())); err != nil || len(c.Env) != 1000 {
		t.Errorf("1000 items: %v", err)
	}
}

func TestDecodeScalarsAsStrings(t *testing.T) {
	c, err := decode([]byte("roles: [1, yes]\nsuppressions:\n  - expires: 2027-01-31\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Roles) != 2 || c.Roles[0] != "1" || c.Roles[1] != "yes" {
		t.Errorf("roles = %q", c.Roles)
	}
	if c.Suppressions[0].Expires != "2027-01-31" {
		t.Errorf("expires = %q", c.Suppressions[0].Expires)
	}
}

func TestErrorString(t *testing.T) {
	if got := (&Error{Line: 3, Path: "a", Msg: "m"}).Error(); got != "fastassert.yaml:3: m" {
		t.Errorf("with line: %q", got)
	}
	if got := (&Error{Path: "suppressions[2].expires", Msg: "m"}).Error(); got != "suppressions[2].expires: m" {
		t.Errorf("without line: %q", got)
	}
}

func TestDecodeErrorsAreBounded(t *testing.T) {
	err := errOf(t, "suppressions:\n  - "+strings.Repeat("k", 5000)+": 1\n", "fastassert.yaml:2:")
	if len(err.Error()) > 400 {
		t.Errorf("error is %d bytes", len(err.Error()))
	}
	// Control characters in a key never reach the terminal.
	err = errOf(t, "\"a\\x1b[31mb\": 1\n", "fastassert.yaml:1:")
	if strings.ContainsRune(err.Error(), 0x1b) {
		t.Errorf("escape in %q", err)
	}
}
