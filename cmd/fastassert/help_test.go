package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// helpNames are the commands with a help page, plus "fastassert", the top-level help.
var helpNames = []string{"fastassert", "audit", "dump", "lock", "surface", "version"}

// helpFlags is the flag set a command parses with, the same one its help lists.
func helpFlags(t *testing.T, name string) *flag.FlagSet {
	t.Helper()
	var fs *flag.FlagSet
	switch name {
	case "audit":
		fs, _ = newAuditFlags()
	case "dump":
		fs, _ = newDumpFlags()
	case "lock":
		fs, _ = newLockFlags()
	case "surface":
		fs, _ = newSurfaceFlags()
	case "version":
		fs, _ = newVersionFlags()
	default:
		t.Fatalf("no flag set for %q", name)
	}
	fs.SetOutput(io.Discard)
	return fs
}

// renderHelp is the plain help of name, as its golden holds it.
func renderHelp(t *testing.T, name string) string {
	t.Helper()
	var b bytes.Buffer
	if name == "fastassert" {
		writeTopHelp(&b, false)
	} else {
		writeHelp(&b, name, helpFlags(t, name), false)
	}
	return b.String()
}

func helpGolden(name string) string { return filepath.Join("testdata", "help", name+".txt") }

// section returns the lines under heading (a line equal to it), up to the next blank line.
func section(text, heading string) []string {
	var out []string
	in := false
	for _, line := range strings.Split(text, "\n") {
		switch {
		case line == heading:
			in = true
		case in && line == "":
			return out
		case in:
			out = append(out, line)
		}
	}
	return out
}

// splitArgs splits a command line on spaces, keeping a double-quoted run as one argument
// without its quotes (G-M4); it is enough for the help's own examples.
func splitArgs(t *testing.T, line string) []string {
	t.Helper()
	var args []string
	var cur strings.Builder
	quoted, has := false, false
	for _, r := range line {
		switch {
		case r == '"':
			quoted = !quoted
			has = true
		case r == ' ' && !quoted:
			if has {
				args = append(args, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
			has = true
		}
	}
	if quoted {
		t.Fatalf("unbalanced quote in %q", line)
	}
	if has {
		args = append(args, cur.String())
	}
	return args
}

// cli#109 D6: audit's exit 1 says "neither HEAD nor the base has a lockfile" for a CI run with
// no lockfile, as exit 0 and --init word it.
func TestAuditHelpExit1Wording(t *testing.T) {
	got := strings.Join(strings.Fields(renderHelp(t, "audit")), " ")
	if !strings.Contains(got, "1 the surface changed, a finding is at or above ci.failOn (high by default), or, in CI, neither HEAD nor the base has a lockfile (commit it, or pass --init), a role or view") ||
		strings.Contains(got, "no lockfile in HEAD or the base") {
		t.Errorf("audit help exit 1:\n%s", got)
	}
}

// Review Focus 5 / D2: every help page equals its golden and is ASCII, at most 80 columns, with
// no trailing space and a final newline. -update rewrites the goldens.
func TestHelpGoldens(t *testing.T) {
	for _, name := range helpNames {
		t.Run(name, func(t *testing.T) {
			got := renderHelp(t, name)
			path := helpGolden(name)
			if *updateGolden {
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if want := readFile(t, path); got != want {
				t.Errorf("help differs from %s\ngot:\n%s", path, got)
			}
			if !strings.HasSuffix(got, "\n") || strings.HasSuffix(got, "\n\n") {
				t.Errorf("help does not end with exactly one newline: %q", got[max(0, len(got)-20):])
			}
			for i, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
				if len(line) > 80 {
					t.Errorf("line %d is %d columns: %q", i+1, len(line), line)
				}
				if strings.TrimRight(line, " \t") != line {
					t.Errorf("line %d has trailing space: %q", i+1, line)
				}
				for _, c := range []byte(line) {
					if c < 0x20 || c > 0x7e {
						t.Errorf("line %d has a non-ASCII or control byte %#x: %q", i+1, c, line)
						break
					}
				}
			}
		})
	}
	// Fix round 1: string defaults are quoted as Go's PrintDefaults quotes them; a duration is not.
	for name, want := range map[string][]string{
		"audit":   {`(default "text")`, `(default "auto")`},
		"surface": {`--role <role> the role the surface belongs to (default "default")`, `(default "default")`},
		"dump":    {"(default 15s)"},
	} {
		got := strings.Join(strings.Fields(renderHelp(t, name)), " ") // a default may wrap
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s help lacks %s", name, w)
			}
		}
		if strings.Contains(got, "(default text)") || strings.Contains(got, "(default auto)") || strings.Contains(got, "(default default)") {
			t.Errorf("%s help has an unquoted string default", name)
		}
	}
	// Moved from lock_test.go: the removed --roles flag is named nowhere in lock's help.
	if strings.Contains(renderHelp(t, "lock"), "--roles") {
		t.Errorf("lock help names --roles")
	}
}

// Review Focus 5: every flag of a command has a usage string and is listed in its help's Flags
// section, so the help cannot drift from the parser.
func TestHelpFlagsComplete(t *testing.T) {
	for _, name := range helpNames[1:] {
		t.Run(name, func(t *testing.T) {
			got := renderHelp(t, name)
			flags := section(got, "Flags:")
			listed := func(prefix string) bool {
				for _, l := range flags {
					if strings.HasPrefix(l, "  "+prefix+" ") || strings.HasPrefix(l, "  "+prefix+" <") || l == "  "+prefix {
						return true
					}
				}
				return false
			}
			helpFlags(t, name).VisitAll(func(f *flag.Flag) {
				if f.Usage == "" {
					t.Errorf("--%s has no usage string", f.Name)
				}
				want := "--" + f.Name
				if f.Name == "f" || f.Name == "format" {
					want = "-f, --format" // one line for both
				}
				if !listed(want) {
					t.Errorf("Flags does not list %q:\n%s", want, strings.Join(flags, "\n"))
				}
			})
			// Outside review, finding 8: -h, --help is the last flag line, not only present.
			var last string
			for _, l := range flags {
				if strings.HasPrefix(l, "  -") {
					last = l
				}
			}
			if strings.TrimSpace(last) != "-h, --help" && !strings.HasPrefix(strings.TrimSpace(last), "-h, --help ") {
				t.Errorf("Flags does not end with -h, --help:\n%s", strings.Join(flags, "\n"))
			}
		})
	}
	if !strings.Contains(renderHelp(t, "audit"), "\n  -f, --format <format>") {
		t.Errorf("audit help lacks -f, --format <format>")
	}
}

// Every Examples line of a command's help, and every fastassert line of the top-level Get
// started, parses with that command's flag set and leaves no argument over.
func TestHelpExamplesParse(t *testing.T) {
	parse := func(t *testing.T, line, want string) {
		t.Helper()
		args := splitArgs(t, strings.TrimSpace(line))
		if len(args) < 2 || args[0] != "fastassert" || (want != "" && args[1] != want) {
			t.Errorf("example %q is not fastassert %s", line, want)
			return
		}
		fs := helpFlags(t, args[1])
		if err := fs.Parse(args[2:]); err != nil || fs.NArg() != 0 {
			t.Errorf("example %q: err %v, %d arguments over", line, err, fs.NArg())
		}
	}
	for _, name := range helpNames[1:] {
		ex := section(renderHelp(t, name), "Examples:")
		if len(ex) == 0 {
			t.Errorf("%s: no examples", name)
		}
		for _, line := range ex {
			parse(t, line, name)
		}
	}
	n := 0
	for _, line := range section(renderHelp(t, "fastassert"), "Get started:") {
		if strings.HasPrefix(strings.TrimSpace(line), "fastassert ") {
			parse(t, line, "")
			n++
		}
	}
	if n < 3 {
		t.Errorf("Get started has %d fastassert lines, want at least 3", n)
	}
}

// Review Focus 3: headings are bold only on a terminal, checked through run(); cli#109 D2: no CI
// variable makes help bold or keeps a terminal plain. The stderr labels of bare fastassert in CI
// follow cli#109 D1 instead (painted on a terminal or in a CI log that renders colour).
func TestHelpBoldRun(t *testing.T) {
	const boldUsage = "\x1b[1mUsage:\x1b[0m"
	for _, args := range [][]string{nil, {"--help"}, {"audit", "--help"}, {"help", "dump"}} {
		for _, tc := range []struct {
			name string
			tty  bool
			os   string
			env  map[string]string
			bold bool
			// labels: bare fastassert in CI paints its error: and hint: labels (cli#109 D1).
			labels bool
		}{
			{name: "terminal", tty: true, os: "linux", bold: true},
			{name: "NO_COLOR", tty: true, os: "linux", env: map[string]string{"NO_COLOR": "1"}},
			{name: "TERM=dumb", tty: true, os: "linux", env: map[string]string{"TERM": "dumb"}},
			{name: "CI", tty: true, os: "linux", env: map[string]string{"CI": "true"}, bold: true, labels: true},
			{name: "CI, NO_COLOR", tty: true, os: "linux", env: map[string]string{"CI": "true", "NO_COLOR": "1"}},
			{name: "pipe, CI", tty: false, os: "linux", env: map[string]string{"CI": "true"}},
			{name: "pipe, GITHUB_ACTIONS", tty: false, os: "linux", env: map[string]string{"CI": "true", "GITHUB_ACTIONS": "true"}, labels: true},
			{name: "pipe, GITLAB_CI", tty: false, os: "linux", env: map[string]string{"GITLAB_CI": "true"}},
			{name: "windows, pipe, GITHUB_ACTIONS", tty: false, os: "windows", env: map[string]string{"GITHUB_ACTIONS": "true"}},
			{name: "pipe", tty: false, os: "linux"},
			{name: "windows without WT_SESSION", tty: true, os: "windows"},
			{name: "windows with WT_SESSION", tty: true, os: "windows", env: map[string]string{"WT_SESSION": "x"}, bold: true},
		} {
			t.Run(strings.Join(args, " ")+"/"+tc.name, func(t *testing.T) {
				stubTTY(t, tc.tty)
				stubGOOS(t, tc.os)
				var out, errb bytes.Buffer
				noWd := func() (string, error) { t.Fatal("help read the working directory"); return "", nil }
				code := run(args, strings.NewReader(""), &out, &errb, noWd, envOf(tc.env))
				if args == nil && tc.env["CI"] != "" {
					if code != 2 {
						t.Errorf("bare fastassert in CI: exit %d, want 2", code)
					}
				} else if code != 0 || errb.Len() != 0 {
					t.Errorf("exit %d stderr %q", code, errb.String())
				}
				// Outside review, finding 8, amended by cli#109 D1: stderr holds no SGR but the
				// labels' own, and those only where the auto rule colours stderr.
				if errb.Len() != 0 {
					wantErr := "error: no command given\nhint: the gate is fastassert audit --ci --base HEAD^1\n"
					if tc.labels {
						wantErr = paintedLabels(wantErr)
					}
					if errb.String() != wantErr {
						t.Errorf("stderr %q, want %q", errb.String(), wantErr)
					}
				}
				got := out.String()
				if tc.bold != strings.Contains(got, boldUsage) {
					t.Errorf("bold = %v, want %v:\n%q", !tc.bold, tc.bold, got)
				}
				if !tc.bold && strings.Contains(got, "\x1b") {
					t.Errorf("plain help carries ESC: %q", got)
				}
				if tc.bold {
					plain := strings.NewReplacer("\x1b[1m", "", "\x1b[0m", "").Replace(got)
					if strings.Contains(plain, "\x1b") {
						t.Errorf("help carries ESC beyond bold headings: %q", got)
					}
				}
			})
		}
	}
}

// TestHelpBold: cli#109 D2, help is bold on a terminal only; the CI variables that colour audit
// text (D1) never make help bold, so help through a pipe stays plain for scripts and agents.
func TestHelpBold(t *testing.T) {
	for _, c := range []struct {
		name string
		tty  bool
		os   string
		env  map[string]string
		want bool
	}{
		{name: "terminal", tty: true, want: true},
		{name: "buffer"},
		{name: "buffer, GITHUB_ACTIONS=true", env: map[string]string{"GITHUB_ACTIONS": "true"}},
		{name: "buffer, GITLAB_CI=true", env: map[string]string{"GITLAB_CI": "true"}},
		{name: "buffer, CIRCLECI=true", env: map[string]string{"CIRCLECI": "true"}},
		{name: "buffer, CI and GITHUB_ACTIONS", env: map[string]string{"CI": "true", "GITHUB_ACTIONS": "true"}},
		{name: "terminal, CI=true", tty: true, env: map[string]string{"CI": "true"}, want: true},
		{name: "terminal, GITHUB_ACTIONS=true", tty: true, env: map[string]string{"GITHUB_ACTIONS": "true"}, want: true},
		{name: "terminal, NO_COLOR=1", tty: true, env: map[string]string{"NO_COLOR": "1"}},
		{name: "terminal, TERM=dumb", tty: true, env: map[string]string{"TERM": "dumb"}},
		{name: "windows, terminal", tty: true, os: "windows"},
		{name: "windows, terminal, WT_SESSION", tty: true, os: "windows", env: map[string]string{"WT_SESSION": "x"}, want: true},
		{name: "windows, buffer, GITHUB_ACTIONS=true", os: "windows", env: map[string]string{"GITHUB_ACTIONS": "true"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubTTY(t, c.tty)
			stubGOOS(t, cmpOr(c.os, "linux"))
			if got := helpBold(io.Discard, envOf(c.env)); got != c.want {
				t.Errorf("helpBold = %v, want %v", got, c.want)
			}
		})
	}
}

// Review Focus 3: flags parse in order, so --help before a bad flag prints help, and a bad flag
// before --help is an error.
func TestHelpOrder(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		code   int
		stdout string // a golden name, or "" for none
		stderr string
	}{
		{[]string{"audit", "--help", "--nope"}, 0, "audit", ""},
		{[]string{"audit", "--nope", "--help"}, 2, "", "error: unknown flag --nope\nhint: run fastassert audit --help\n"},
		{[]string{"lock", "-h", "--update"}, 0, "lock", ""},
		{[]string{"dump", "--crosscheck", "-help"}, 0, "dump", ""},
		{[]string{"surface", "--stdin", "--help"}, 0, "surface", ""},
		{[]string{"version", "--json", "--help"}, 0, "version", ""},
		// Outside review, finding 7: a token other than --json is refused before help is read.
		{[]string{"version", "-json", "--help"}, 2, "", "error: unexpected argument \"-json\"\nhint: run fastassert version --help\n"},
		{[]string{"version", "x", "-h"}, 2, "", "error: unexpected argument \"x\"\nhint: run fastassert version --help\n"},
		{[]string{"version", "--json=true", "--help"}, 2, "", "error: unexpected argument \"--json=true\"\nhint: run fastassert version --help\n"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var out, errb bytes.Buffer
			noWd := func() (string, error) { t.Fatal("help read the working directory"); return "", nil }
			code := run(tc.args, strings.NewReader(""), &out, &errb, noWd, noEnv)
			want := ""
			if tc.stdout != "" {
				want = readFile(t, helpGolden(tc.stdout))
			}
			if code != tc.code || out.String() != want || errb.String() != tc.stderr {
				t.Errorf("exit %d stdout %q stderr %q; want %d, %s and %q", code, out.String(), errb.String(), tc.code, tc.stdout, tc.stderr)
			}
		})
	}
}

// Review Focus 4 (B5): a flag before any command exits 2 and never runs audit; the hint names
// the canonical audit flag, `fastassert version`, or the help.
func TestFlagBeforeCommand(t *testing.T) {
	ci := map[string]string{"CI": "true"}
	for _, tc := range []struct {
		args   []string
		env    map[string]string
		stderr string
	}{
		{[]string{"--ci"}, nil, "error: flags go after the command: --ci\nhint: fastassert audit --ci --base <rev>\n"},
		{[]string{"--ci"}, ci, "error: flags go after the command: --ci\nhint: fastassert audit --ci --base <rev>\n"},
		{[]string{"-f", "json"}, nil, "error: flags go after the command: -f\nhint: fastassert audit --format <format>\n"},
		{[]string{"--format=sarif"}, nil, "error: flags go after the command: \"--format=sarif\"\nhint: fastassert audit --format <format>\n"},
		{[]string{"--base", "x"}, ci, "error: flags go after the command: --base\nhint: fastassert audit --ci --base <rev>\n"},
		{[]string{"--base=x"}, nil, "error: flags go after the command: \"--base=x\"\nhint: fastassert audit --ci --base <rev>\n"},
		// Outside review, finding 6: the --ci, --base and --init hints run as written.
		{[]string{"--init"}, nil, "error: flags go after the command: --init\nhint: fastassert audit --ci --init --base <rev>\n"},
		{[]string{"--ci=true"}, nil, "error: flags go after the command: \"--ci=true\"\nhint: fastassert audit --ci --base <rev>\n"},
		{[]string{"--version=1"}, nil, "error: flags go after the command: \"--version=1\"\nhint: fastassert version\n"},
		{[]string{"-v=x"}, nil, "error: flags go after the command: \"-v=x\"\nhint: fastassert version\n"},
		{[]string{"--role", "x"}, nil, "error: flags go after the command: --role\nhint: fastassert audit --role <role>\n"},
		{[]string{"--color=never"}, nil, "error: flags go after the command: \"--color=never\"\nhint: fastassert audit --color <mode>\n"},
		{[]string{"-ci"}, nil, "error: flags go after the command: -ci\nhint: fastassert audit --ci --base <rev>\n"},
		{[]string{"--version"}, nil, "error: flags go after the command: --version\nhint: fastassert version\n"},
		{[]string{"-v"}, nil, "error: flags go after the command: -v\nhint: fastassert version\n"},
		{[]string{"-version"}, nil, "error: flags go after the command: -version\nhint: fastassert version\n"},
		{[]string{"--nope"}, nil, "error: flags go after the command: --nope\nhint: run fastassert --help\n"},
		{[]string{"---ci"}, nil, "error: flags go after the command: \"---ci\"\nhint: run fastassert --help\n"},
		{[]string{"--json"}, nil, "error: flags go after the command: --json\nhint: run fastassert --help\n"},
		{[]string{"--\x1b[31m=x"}, nil, "error: flags go after the command: \"--\\x1b[31m=x\"\nhint: run fastassert --help\n"},
		{[]string{"--ci", "audit"}, nil, "error: flags go after the command: --ci\nhint: fastassert audit --ci --base <rev>\n"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var out, errb bytes.Buffer
			noWd := func() (string, error) { t.Fatal("audit ran"); return "", errors.New("no") }
			code := run(tc.args, strings.NewReader(""), &out, &errb, noWd, envOf(tc.env))
			if code != 2 || out.Len() != 0 || errb.String() != tc.stderr {
				t.Errorf("exit %d stdout %q stderr %q; want 2, empty and %q", code, out.String(), errb.String(), tc.stderr)
			}
			noRawStderr(t, errb.String())
		})
	}
}

// Outside review, findings 2 to 4: the exit codes and the dump roles paragraph say what the
// code does. lock: a case-only name is exit 2 (internal/lock caseCheck, surface checkCase).
// audit: Gate and judgeAgainstBase. dump: mcpclient.Client.connect starts a second server for
// the first role when server/discover fails and initialize is tried.
func TestHelpMatchesCode(t *testing.T) {
	exit := func(cmd string, code int) string {
		for _, e := range helps[cmd].Exits {
			if e.Code == code {
				return e.Text
			}
		}
		t.Fatalf("%s has no exit %d", cmd, code)
		return ""
	}
	for _, tc := range []struct {
		cmd    string
		code   int
		has    []string
		hasNot []string
	}{
		{"lock", 2, []string{"a case-only name"}, nil},
		{"lock", 4, nil, []string{"case-only"}},
		{"audit", 0, []string{"--init"}, nil},
		{"audit", 1, []string{"loosening", "approvers"}, nil},
		{"audit", 2, []string{"outside CI, an unreadable lockfile"}, nil},
		// Fix round 3: audit reads the working-tree lockfile with lock.ReadFile (caseCheck, 2),
		// the config with config.Load or gitread wrongName (2), and writes with WriteFiles (2).
		{"audit", 2, []string{"case-only name", "fastassert.lock", "fastassert.yaml in a commit"}, nil},
		{"audit", 4, nil, []string{"case-only"}},
		// Fix round 2: surface (WriteEncoded, checkCase) and dump (config.Load, gitread
		// wrongName, ReplaceDir) return 2 for a case-only name, never 4.
		{"surface", 2, []string{"case-only name"}, nil},
		{"surface", 4, nil, []string{"case-only"}},
		{"dump", 2, []string{"case-only name", "fastassert.yaml", ".fastassert/surface/"}, nil},
		{"dump", 4, nil, []string{"case-only"}},
	} {
		got := exit(tc.cmd, tc.code)
		for _, h := range tc.has {
			if !strings.Contains(got, h) {
				t.Errorf("%s exit %d %q lacks %q", tc.cmd, tc.code, got, h)
			}
		}
		for _, h := range tc.hasNot {
			if strings.Contains(got, h) {
				t.Errorf("%s exit %d %q has %q", tc.cmd, tc.code, got, h)
			}
		}
	}
	fs, _ := newAuditFlags()
	if u := fs.Lookup("init").Usage; !strings.Contains(u, "accept a missing lockfile") || !strings.Contains(u, "neither HEAD nor the base") {
		t.Errorf("--init usage %q does not say it accepts a run with no lockfile in HEAD or the base", u)
	}
	about := helps["dump"].About
	if strings.Contains(about, "started once each") || !strings.Contains(about, "started twice") {
		t.Errorf("dump help does not say the first role's server may start twice:\n%s", about)
	}
}

// `dump --help` prints the help on an OS where dump itself is unsupported.
func TestDumpHelpUnsupportedOS(t *testing.T) {
	stubGOOS(t, "windows")
	for _, args := range [][]string{{"dump", "--help"}, {"help", "dump"}} {
		var out, errb bytes.Buffer
		code := run(args, strings.NewReader(""), &out, &errb, wd(t.TempDir()), noEnv)
		if code != 0 || errb.Len() != 0 || out.String() != readFile(t, helpGolden("dump")) {
			t.Errorf("%v: exit %d stdout %q stderr %q", args, code, out.String(), errb.String())
		}
	}
}
