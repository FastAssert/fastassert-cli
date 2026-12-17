package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/FastAssert/fastassert-cli/internal/encode"
)

// cli#105 D7 (controller ruling, fix round 1): did-you-mean picks the closest of our own names
// by optimal-string-alignment distance (a transposition costs 1), at most 1 for inputs of up to
// 4 bytes and 2 from 5; a unique prefix of at least 2 bytes counts as distance 0; ties go to the
// first in sorted order; never the input itself, never for empty, long or non-plain input.
func TestSuggest(t *testing.T) {
	auditFlags := []string{"all", "base", "ci", "color", "format", "init", "role", "surface-only"}
	tests := []struct {
		in      string
		choices []string
		want    string
	}{
		{"nope", auditFlags, ""},
		{"fo", auditFlags, "format"},
		{"form", auditFlags, "format"},
		{"roel", auditFlags, "role"},
		{"adit", commandNames, "audit"},
		{"updat", []string{"update"}, "update"},
		{"lok", commandNames, "lock"},
		{"x", commandNames, ""},
		{"zzzzzz", commandNames, ""},
		{strings.Repeat("a", 65), []string{strings.Repeat("a", 66)}, ""},
		{"", commandNames, ""},
		{"colr", auditFlags, "color"},
		// A prefix of two choices is no prefix match; one byte is never a prefix match.
		{"co", []string{"color", "config"}, ""},
		{"c", []string{"color"}, ""},
		// Never the input itself.
		{"lock", []string{"lock"}, ""},
		// A tie goes to the first choice in sorted order, whatever order the choices come in.
		{"ock", []string{"lock", "dock"}, "dock"},
		{"ock", []string{"dock", "lock"}, "dock"},
		// Only plain names ([a-z0-9-]) get a suggestion: control, bidi and workflow text never do.
		{"\x1b", []string{"a"}, ""},
		{"\u202e", []string{"a"}, ""},
		{"audi\u202e", commandNames, ""},
		{"Audit", commandNames, ""},
		// A flag is never suggested as a command (cli#105 Task 2 review, M1).
		{"--help", commandNames, ""},
		{"-lock", commandNames, ""},
		{"-h", []string{"h"}, ""},
	}
	for _, tt := range tests {
		if got := suggest(tt.in, tt.choices); got != tt.want {
			t.Errorf("suggest(%q, %v) = %q, want %q", tt.in, tt.choices, got, tt.want)
		}
	}
}

// boolFail is a bool flag whose Set always fails, to reach Go's "invalid boolean flag" error.
type boolFail struct{}

func (boolFail) String() string     { return "false" }
func (boolFail) Set(string) error   { return errors.New("nope") }
func (boolFail) IsBoolFlag() bool   { return true }
func (boolFail) Get() any           { return false }
func (b boolFail) Copy() flag.Value { return b }

// testFlags is a ContinueOnError flag set with each kind of flag the commands use.
func testFlags() *flag.FlagSet {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Bool("update", false, "u")
	fs.Bool("ci", false, "c")
	var role *string
	fs.Func("role", "r", func(s string) error {
		if role != nil {
			return errors.New("--role is given once")
		}
		role = &s
		return nil
	})
	fs.Duration("startup-timeout", 15*time.Second, "s")
	var format string
	fs.StringVar(&format, "format", "text", "f")
	fs.StringVar(&format, "f", "text", "short for --format")
	fs.Var(boolFail{}, "broken", "b")
	return fs
}

// D8 + G-M4: Go's own flag error strings are pinned (a toolchain change fails here first), and
// each is translated into our message and hint.
func TestFlagErrorGoText(t *testing.T) {
	tests := []struct {
		args           []string
		raw, msg, hint string
	}{
		{[]string{"--updat"}, "flag provided but not defined: -updat", "unknown flag --updat", "did you mean --update?"},
		{[]string{"--zzzzzz"}, "flag provided but not defined: -zzzzzz", "unknown flag --zzzzzz", "run fastassert lock --help"},
		{[]string{"--role"}, "flag needs an argument: -role", "--role needs a value", ""},
		{[]string{"--startup-timeout=x"}, `invalid value "x" for flag -startup-timeout: parse error`,
			`--startup-timeout: invalid value "x": parse error`, ""},
		{[]string{"--ci=maybe"}, `invalid boolean value "maybe" for -ci: parse error`, `--ci: invalid value "maybe": parse error`, ""},
		{[]string{"-f"}, "flag needs an argument: -f", "-f, --format needs a value", ""},
		{[]string{"--role", "a", "--role", "b"}, `invalid value "b" for flag -role: --role is given once`,
			`--role: invalid value "b": --role is given once`, ""},
		{[]string{"---x"}, "bad flag syntax: ---x", `bad flag syntax: "---x"`, "run fastassert lock --help"},
		{[]string{`--startup-timeout=1" for flag -q: b`}, `invalid value "1\" for flag -q: b" for flag -startup-timeout: parse error`,
			`--startup-timeout: invalid value "1\" for flag -q: b": parse error`, ""},
		{[]string{"--broken"}, "invalid boolean flag broken: nope", "--broken: nope", ""},
		{[]string{"--\x1b[31m"}, "flag provided but not defined: -\x1b[31m", `unknown flag "--\x1b[31m"`, "run fastassert lock --help"},
		// Finding 9: a one-letter name keeps the dashes typed; the value is never echoed.
		{[]string{"--x=1"}, "flag provided but not defined: -x", "unknown flag --x", "run fastassert lock --help"},
		{[]string{"-x"}, "flag provided but not defined: -x", "unknown flag -x", "run fastassert lock --help"},
		{[]string{"--update", "--q"}, "flag provided but not defined: -q", "unknown flag --q", "run fastassert lock --help"},
	}
	for _, tt := range tests {
		fs := testFlags()
		err := fs.Parse(tt.args)
		if err == nil || err.Error() != tt.raw {
			t.Errorf("%q: Go's error = %v, want %q", tt.args, err, tt.raw)
			continue
		}
		msg, hint := flagError("lock", fs, tt.args, err)
		if msg != tt.msg || hint != tt.hint {
			t.Errorf("%q: flagError = %q, %q; want %q, %q", tt.args, msg, hint, tt.msg, tt.hint)
		}
	}
}

// Review Focus 1: hostile argv gives one escaped error line (and only the fallback hint where
// one is due), echoes at most 64 runes, never suggests, and exits 2.
func TestUnknownHostile(t *testing.T) {
	big := strings.Repeat("a", 1<<20)
	for _, x := range []string{"\x1b[31m", "\u202e", "##[error]", "::warning::x", big} {
		cases := []struct {
			name     string
			args     []string
			wantHint string // "" means no hint line
		}{
			{"command", []string{x}, "hint: run fastassert --help"},
			{"flag", []string{"audit", "--" + x}, "hint: run fastassert audit --help"},
			{"help", []string{"help", x}, "hint: run fastassert --help"},
			{"duration", []string{"dump", "--startup-timeout=" + x}, "hint: run fastassert dump --help"},
		}
		for _, c := range cases {
			var out, errb bytes.Buffer
			code := run(c.args, strings.NewReader(""), &out, &errb, wd(t.TempDir()), noEnv)
			stderr := errb.String()
			noRawStderr(t, stderr)
			lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
			wantLines := 1
			if c.wantHint != "" {
				wantLines = 2
			}
			if code != 2 || out.Len() != 0 || len(lines) != wantLines || !strings.HasPrefix(lines[0], "error: ") ||
				(c.wantHint != "" && lines[1] != c.wantHint) {
				t.Errorf("%s %q: exit %d stdout %q stderr %q", c.name, cutEcho(x), code, out.String(), stderr)
				continue
			}
			if strings.Contains(stderr, "did you mean") {
				t.Errorf("%s %q: a suggestion for hostile input: %q", c.name, cutEcho(x), stderr)
			}
			if strings.Contains(stderr, strings.Repeat("a", maxEchoRunes+1)) || utf8.RuneCountInString(stderr) > 512 {
				t.Errorf("%s: more than %d runes of the input echoed: %d bytes", c.name, maxEchoRunes, len(stderr))
			}
		}
	}
}

// Outside review, finding 5: a one-byte flag name that is not plain is quoted with the dashes
// typed, whether it was given as -x or --x.
func TestUnknownHostileOneByte(t *testing.T) {
	for _, x := range []string{"\x1b", `"`, "\xff", " "} {
		for _, dashes := range []string{"-", "--"} {
			var out, errb bytes.Buffer
			code := run([]string{"audit", dashes + x}, strings.NewReader(""), &out, &errb, wd(t.TempDir()), noEnv)
			want := "error: unknown flag " + strconv.Quote(dashes+x) + "\nhint: run fastassert audit --help\n"
			if code != 2 || out.Len() != 0 || errb.String() != want {
				t.Errorf("%q: exit %d stdout %q stderr %q; want 2 and %q", dashes+x, code, out.String(), errb.String(), want)
			}
			noRawStderr(t, errb.String())
		}
	}
}

// Outside review, finding 5: a name with a leading or trailing '-', "-" and "--" included, is
// not plain, so it is quoted when echoed.
func TestPlainNameDashes(t *testing.T) {
	for _, s := range []string{"-", "--", "-a", "a-", "---x"} {
		if plainName(s) {
			t.Errorf("plainName(%q) = true", s)
		}
	}
	for _, s := range []string{"a", "a-b", "surface-only", "x1"} {
		if !plainName(s) {
			t.Errorf("plainName(%q) = false", s)
		}
	}
}

// testsHint is the D9 hint after "no surface files".
const testsHint = `hint: run your tests with @fastassert/mcp-test, or without tests: fastassert dump --cmd "<server command>"` + "\n"

// markerHint is the D9 hint after "no run marker": the helper wrote surfaces, so its global
// setup is what is missing (final review, finding 1).
const markerHint = "hint: add the @fastassert/mcp-test global setup to your test config (it writes the run marker), then rerun the tests\n"

// D9: each first-run situation prints the exact error and hint, with the exit code unchanged
// and nothing on stdout (also under -f json).
func TestFirstRunHints(t *testing.T) {
	viewer := sf{role: "viewer", tools: []any{tool("a", "")}}
	marker := func(run, mark string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			writeRun(t, dir, run, viewer)
			writeMarker(t, dir, mark)
		}
	}
	none := func(*testing.T, string) {}
	ci := envOf(map[string]string{"CI": "true"})
	tests := []struct {
		name   string
		setup  func(t *testing.T, dir string)
		args   []string
		getenv func(string) string
		want   int
		stderr string
	}{
		{"audit no surface files", none, []string{"audit"}, noEnv, 2,
			"error: no surface files in .fastassert/surface: run the test suite first\n" + testsHint},
		{"audit json no surface files", none, []string{"audit", "-f", "json"}, noEnv, 2,
			"error: no surface files in .fastassert/surface: run the test suite first\n" + testsHint},
		{"lock no surface files", none, []string{"lock", "--update"}, noEnv, 2,
			"error: no surface files in .fastassert/surface: run the test suite before lock --update\n" + testsHint},
		{"audit no marker", func(t *testing.T, dir string) { writeRun(t, dir, "r1", viewer) }, []string{"audit"}, noEnv, 2,
			"error: " + msgNoMarker + "\n" + markerHint},
		{"audit json no marker", func(t *testing.T, dir string) { writeRun(t, dir, "r1", viewer) }, []string{"audit", "-f", "json"}, noEnv, 2,
			"error: " + msgNoMarker + "\n" + markerHint},
		{"lock no marker", func(t *testing.T, dir string) { writeRun(t, dir, "r1", viewer) }, []string{"lock", "--update"}, noEnv, 2,
			"error: " + msgNoMarker + "\n" + markerHint},
		{"lock without --update", none, []string{"lock"}, noEnv, 2,
			"error: lock needs --update\nhint: fastassert lock --update\n"},
		{"dump without --cmd", none, []string{"dump"}, noEnv, 2,
			"error: dump needs --cmd <command>\nhint: fastassert dump --cmd \"node dist/server.js\"\n"},
		{"audit --base outside CI", marker("r1", "r1"), []string{"audit", "--base", "x"}, noEnv, 2,
			"error: --base is read only in CI\nhint: add --ci\n"},
		{"audit --init outside CI", marker("r1", "r1"), []string{"audit", "--init"}, noEnv, 2,
			"error: --init is read only in CI\nhint: add --ci\n"},
		{"dump --base outside CI", none, []string{"dump", "--cmd", "true", "--base", "x"}, noEnv, 2,
			"error: --base is read only in CI\nhint: --base is for CI runs (CI=true); drop it locally\n"},
		{"CI gate without --base", marker("r1", "r1"), []string{"audit"}, ci, 2,
			"error: the CI gate needs --base <rev>, the commit the change is judged against\nhint: fastassert audit --ci --base HEAD^1\n"},
		{"--ci gate without --base", marker("r1", "r1"), []string{"audit", "--ci"}, noEnv, 2,
			"error: the CI gate needs --base <rev>, the commit the change is judged against\nhint: fastassert audit --ci --base HEAD^1\n"},
		{"lock run ID mismatch", marker("r1", "r9"), []string{"lock", "--update"}, noEnv, 2,
			"error: run ID \"r1\" does not match the run marker \"r9\"\nhint: rerun the test suite\n"},
		{"unknown command, close", none, []string{"adit"}, noEnv, 2,
			"error: unknown command \"adit\"\nhint: did you mean audit?\n"},
		{"unknown command, far", none, []string{"zzzzzz"}, noEnv, 2,
			"error: unknown command \"zzzzzz\"\nhint: run fastassert --help\n"},
		{"help unknown command, close", none, []string{"help", "lok"}, noEnv, 2,
			"error: unknown command \"lok\"\nhint: did you mean lock?\n"},
		{"unknown flag, close", none, []string{"lock", "--updat"}, noEnv, 2,
			"error: unknown flag --updat\nhint: did you mean --update?\n"},
		{"version extra argument", none, []string{"version", "x"}, noEnv, 2,
			"error: unexpected argument \"x\"\nhint: run fastassert version --help\n"},
		// Final review, finding 3a: every usage error has a hint, by default the command's help.
		{"flag needs a value", none, []string{"audit", "--role"}, noEnv, 2,
			"error: --role needs a value\nhint: run fastassert audit --help\n"},
		{"flag invalid value", none, []string{"audit", "--ci=maybe"}, noEnv, 2,
			"error: --ci: invalid value \"maybe\": parse error\nhint: run fastassert audit --help\n"},
		{"-f needs a value", none, []string{"audit", "-f"}, noEnv, 2,
			"error: -f, --format needs a value\nhint: run fastassert audit --help\n"},
		{"audit --role not a role name", none, []string{"audit", "--role", "a b"}, noEnv, 2,
			"error: --role \"a b\" is not a role name: 1 to 64 characters from A-Z, a-z, 0-9, _ and -\nhint: run fastassert audit --help\n"},
		{"audit --base not a revision", none, []string{"audit", "--ci", "--base", "-x"}, noEnv, 2,
			"error: --base \"-x\" is not a revision\nhint: run fastassert audit --help\n"},
		{"audit --init without --base", none, []string{"audit", "--ci", "--init", "--role", "viewer"}, noEnv, 2,
			"error: --init needs --base <rev>: init is accepted only when the base has no lockfile\nhint: run fastassert audit --help\n"},
		{"dump --base not a revision", none, []string{"dump", "--cmd", "true", "--base", "-x"}, ci, 2,
			"error: --base \"-x\" is not a revision\nhint: run fastassert dump --help\n"},
		{"dump role cannot be dumped", none, []string{"dump", "--cmd", "true", "--role", "x"}, noEnv, 2,
			"error: role \"x\" cannot be dumped: dump runs \"default\" only when roles: is absent or lists it, and each ci.roleEnv role\nhint: run fastassert dump --help\n"},
		// Finding 9: a one-letter unknown flag is echoed with the dashes typed.
		{"unknown one-letter flag, two dashes", none, []string{"lock", "--x=1"}, noEnv, 2,
			"error: unknown flag --x\nhint: run fastassert lock --help\n"},
		{"unknown one-letter flag, one dash", none, []string{"lock", "-x"}, noEnv, 2,
			"error: unknown flag -x\nhint: run fastassert lock --help\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.setup(t, dir)
			var out, errb bytes.Buffer
			code := run(tt.args, strings.NewReader(""), &out, &errb, wd(dir), tt.getenv)
			if code != tt.want || out.Len() != 0 || errb.String() != tt.stderr {
				t.Errorf("exit %d stdout %q stderr %q; want %d, empty and %q", code, out.String(), errb.String(), tt.want, tt.stderr)
			}
		})
	}

	t.Run("surface run ID mismatch", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, ".fastassert"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".fastassert", "run.json"), []byte(`{"runId":"other"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := runIn(t, dir, env("r1", onePage), "--stdin", "--write")
		want := "error: run ID \"r1\" does not match the run marker \"other\"\nhint: rerun the test suite\n"
		if code != 2 || stdout != "" || stderr != want {
			t.Errorf("exit %d stdout %q stderr %q, want 2 and %q", code, stdout, stderr, want)
		}
	})
}

// D5: each label prints one line, the whole line redacted and escaped.
func TestLabels(t *testing.T) {
	for label, f := range map[string]func(io.Writer, string, ...any){"error: ": say, "hint: ": hintf, "note: ": notef} {
		var b bytes.Buffer
		f(&b, "x %s\ny", ghToken)
		if want := label + `x <redacted:github-token>\u000ay` + "\n"; b.String() != want {
			t.Errorf("%s= %q, want %q", label, b.String(), want)
		}
	}
	var b bytes.Buffer
	if code := usageError(&b, "audit", "", "bad %q", "\x1b"); code != 2 || b.String() != "error: bad \"\\x1b\"\nhint: run fastassert audit --help\n" {
		t.Errorf("usageError: %d %q", code, b.String())
	}
	b.Reset()
	if code := usageError(&b, "", "add --ci", "bad"); code != 2 || b.String() != "error: bad\nhint: add --ci\n" {
		t.Errorf("usageError with a hint: %d %q", code, b.String())
	}
}

// boolErr is a bool flag whose Set fails with a chosen message.
type boolErr struct{ msg string }

func (boolErr) String() string     { return "false" }
func (b boolErr) Set(string) error { return errors.New(b.msg) }
func (boolErr) IsBoolFlag() bool   { return true }

// Final review, finding 11: the fallback and bool-flag messages redact before they cut, so a
// token across the cut leaves no raw part.
func TestFlagErrorRedactsBeforeCut(t *testing.T) {
	long := strings.Repeat("x", 4*maxEchoRunes-20) + " " + ghToken
	fs := testFlags()
	if msg, _ := flagError("lock", fs, nil, errors.New(long)); strings.Contains(msg, "a1B2a1B2") {
		t.Errorf("fallback printed part of the token: %q", msg)
	}
	fs = testFlags()
	fs.Var(boolErr{long}, "leaky", "l")
	err := fs.Parse([]string{"--leaky"})
	if err == nil {
		t.Fatal("no error")
	}
	if msg, _ := flagError("lock", fs, []string{"--leaky"}, err); !strings.HasPrefix(msg, "--leaky: ") || strings.Contains(msg, "a1B2a1B2") {
		t.Errorf("bool flag printed part of the token: %q", msg)
	}
	// Outside review, finding 1: an invalid value's reason is redacted before it is cut, so a
	// token across rune 256 of the reason prints in no part.
	fs = testFlags()
	fs.Func("leakf", "l", func(string) error { return errors.New(long) })
	args := []string{"--leakf=v"}
	err = fs.Parse(args)
	if err == nil {
		t.Fatal("no error")
	}
	if msg, _ := flagError("lock", fs, args, err); !strings.HasPrefix(msg, `--leakf: invalid value "v": `) || strings.Contains(msg, "a1B2a1B2") {
		t.Errorf("invalid value printed part of the token: %q", msg)
	}
}

// cli#109 Task 2: on a colorStderr, label paints only its own three prefixes (error: bold red,
// hint: bold cyan, note: bold), with the trailing space outside the pair; the body is encoded
// as before and never painted, and the stripped coloured line equals the plain one (D4).
func TestLabelColour(t *testing.T) {
	esc := "\x1b[31mred"
	for _, tc := range []struct {
		name    string
		print   func(w io.Writer)
		painted string
		plain   string
	}{
		{"error", func(w io.Writer) { say(w, "boom") }, "\x1b[1;31merror:\x1b[0m boom\n", "error: boom\n"},
		{"hint", func(w io.Writer) { hintf(w, "run %s", "x") }, "\x1b[1;36mhint:\x1b[0m run x\n", "hint: run x\n"},
		{"note", func(w io.Writer) { notef(w, "n") }, "\x1b[1mnote:\x1b[0m n\n", "note: n\n"},
		{"fail", func(w io.Writer) { fail(w, 3, errors.New("bad")) }, "\x1b[1;31merror:\x1b[0m bad\n", "error: bad\n"},
		{"usage error", func(w io.Writer) { usageError(w, "lock", "", "u") },
			"\x1b[1;31merror:\x1b[0m u\n\x1b[1;36mhint:\x1b[0m run fastassert lock --help\n", "error: u\nhint: run fastassert lock --help\n"},
		// The body holds an escape and a label: both stay plain text, the escape encoded.
		{"hostile body", func(w io.Writer) { say(w, "%s error: hint:", esc) },
			"\x1b[1;31merror:\x1b[0m " + encode.Text(esc) + " error: hint:\n", "error: " + encode.Text(esc) + " error: hint:\n"},
		// A prefix outside the three is never painted.
		{"other prefix", func(w io.Writer) { label(w, "warn: ", "x") }, "warn: x\n", "warn: x\n"},
		{"label without its space", func(w io.Writer) { label(w, "error:", "x") }, "error:x\n", "error:x\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var col, pl bytes.Buffer
			tc.print(colorStderr{&col})
			tc.print(&pl)
			if col.String() != tc.painted || pl.String() != tc.plain {
				t.Errorf("coloured %q plain %q; want %q and %q", col.String(), pl.String(), tc.painted, tc.plain)
			}
			if got := ourSGR.ReplaceAllString(col.String(), ""); got != pl.String() {
				t.Errorf("coloured with SGR stripped %q != plain %q", got, pl.String())
			}
			if strings.Contains(pl.String(), "\x1b") {
				t.Errorf("plain carries ESC: %q", pl.String())
			}
		})
	}
}

// cli#109 Task 2: paintStderr wraps once, plainStderr unwraps, and both leave the bytes alone.
func TestPaintPlainStderr(t *testing.T) {
	var b bytes.Buffer
	p := paintStderr(&b)
	if c, ok := p.(colorStderr); !ok || c.Writer != &b {
		t.Fatalf("paintStderr = %#v, want colorStderr{&b}", p)
	}
	if pp := paintStderr(p); pp != p {
		t.Errorf("paintStderr is not idempotent: %#v", pp)
	}
	if w := plainStderr(p); w != &b {
		t.Errorf("plainStderr(colorStderr) = %#v, want &b", w)
	}
	if w := plainStderr(&b); w != &b {
		t.Errorf("plainStderr(plain) = %#v, want &b", w)
	}
	_, _ = io.WriteString(p, "raw\n")
	if b.String() != "raw\n" {
		t.Errorf("a write through colorStderr changed the bytes: %q", b.String())
	}
}
