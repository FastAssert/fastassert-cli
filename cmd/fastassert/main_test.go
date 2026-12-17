package main

import (
	"bytes"
	"errors"
	"runtime/debug"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestRun pins the exit-code and stream contract from the spec ("CLI design standards"):
// the report goes to stdout, everything else to stderr, a usage error is exit 2, and a
// user-supplied string is escaped before it reaches any output.
func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantGolden string // the help golden stdout must equal, instead of wantStdout
		wantStderr string // the exact stderr, when set
		getenv     func(string) string
		stderrHas  []string
	}{
		{name: "version", args: []string{"version"}, wantCode: 0, wantStdout: "fastassert dev\n"},
		// cli#105 D1 (was "no args runs audit"): bare fastassert prints the top-level help and
		// exits 0; in CI it exits 2 with an error and the gate's command (G-M1).
		{name: "no args prints help", args: nil, wantCode: 0, wantGolden: "fastassert"},
		{name: "no args in CI", args: nil, getenv: envOf(map[string]string{"CI": "true"}), wantCode: 2, wantGolden: "fastassert",
			wantStderr: "error: no command given\nhint: the gate is fastassert audit --ci --base HEAD^1\n"},
		{name: "--help", args: []string{"--help"}, wantCode: 0, wantGolden: "fastassert"},
		{name: "--help in CI", args: []string{"--help"}, getenv: envOf(map[string]string{"CI": "true"}), wantCode: 0, wantGolden: "fastassert"},
		{name: "-h", args: []string{"-h"}, wantCode: 0, wantGolden: "fastassert"},
		{name: "-help", args: []string{"-help"}, wantCode: 0, wantGolden: "fastassert"},
		{name: "help", args: []string{"help"}, wantCode: 0, wantGolden: "fastassert"},
		{name: "help in CI", args: []string{"help"}, getenv: envOf(map[string]string{"CI": "true"}), wantCode: 0, wantGolden: "fastassert"},
		// cli#109 D2: a CI log that renders colour does not make help bold; on a buffer it is plain.
		{name: "--help in GitHub Actions", args: []string{"--help"}, getenv: envOf(map[string]string{"CI": "true", "GITHUB_ACTIONS": "true"}), wantCode: 0, wantGolden: "fastassert"},
		{name: "audit --help in GitHub Actions", args: []string{"audit", "--help"}, getenv: envOf(map[string]string{"CI": "true", "GITHUB_ACTIONS": "true"}), wantCode: 0, wantGolden: "audit"},
		{name: "help help", args: []string{"help", "help"}, wantCode: 0, wantGolden: "fastassert"},
		{name: "help --help", args: []string{"help", "--help"}, wantCode: 0, wantGolden: "fastassert"},
		{name: "help -h", args: []string{"help", "-h"}, wantCode: 0, wantGolden: "fastassert"},
		{name: "help -help", args: []string{"help", "-help"}, wantCode: 0, wantGolden: "fastassert"},
		{name: "help audit", args: []string{"help", "audit"}, wantCode: 0, wantGolden: "audit"},
		{name: "audit --help", args: []string{"audit", "--help"}, wantCode: 0, wantGolden: "audit"},
		{name: "help dump", args: []string{"help", "dump"}, wantCode: 0, wantGolden: "dump"},
		{name: "help lock", args: []string{"help", "lock"}, wantCode: 0, wantGolden: "lock"},
		{name: "help surface", args: []string{"help", "surface"}, wantCode: 0, wantGolden: "surface"},
		{name: "help version", args: []string{"help", "version"}, wantCode: 0, wantGolden: "version"},
		{name: "version --help", args: []string{"version", "--help"}, wantCode: 0, wantGolden: "version"},
		{name: "version -h", args: []string{"version", "-h"}, wantCode: 0, wantGolden: "version"},
		// Fix round 1: version's exit codes do not move; only [] and [--json] run.
		{name: "version --json --json", args: []string{"version", "--json", "--json"}, wantCode: 2,
			wantStderr: "error: unexpected argument \"--json\"\nhint: run fastassert version --help\n"},
		{name: "version -json", args: []string{"version", "-json"}, wantCode: 2,
			wantStderr: "error: unexpected argument \"-json\"\nhint: run fastassert version --help\n"},
		{name: "version --json=true", args: []string{"version", "--json=true"}, wantCode: 2,
			wantStderr: "error: unexpected argument \"--json=true\"\nhint: run fastassert version --help\n"},
		{name: "version --json=false", args: []string{"version", "--json=false"}, wantCode: 2,
			wantStderr: "error: unexpected argument \"--json=false\"\nhint: run fastassert version --help\n"},
		{name: "version x --json", args: []string{"version", "x", "--json"}, wantCode: 2,
			wantStderr: "error: unexpected argument \"x\"\nhint: run fastassert version --help\n"},
		{name: "version -help", args: []string{"version", "-help"}, wantCode: 0, wantGolden: "version"},
		{name: "version did you mean", args: []string{"version", "--jsno"}, wantCode: 2,
			wantStderr: "error: unknown flag --jsno\nhint: did you mean --json?\n"},
		// Outside review, finding 6: "-" and "--" are no flags, so they are unknown commands.
		{name: "dash", args: []string{"-"}, wantCode: 2,
			wantStderr: "error: unknown command \"-\"\nhint: run fastassert --help\n"},
		{name: "double dash", args: []string{"--"}, wantCode: 2,
			wantStderr: "error: unknown command \"--\"\nhint: run fastassert --help\n"},
		{name: "help nope", args: []string{"help", "nope"}, wantCode: 2,
			wantStderr: "error: unknown command \"nope\"\nhint: run fastassert --help\n"},
		{name: "help adit", args: []string{"help", "adit"}, wantCode: 2,
			wantStderr: "error: unknown command \"adit\"\nhint: did you mean audit?\n"},
		{name: "help -x", args: []string{"help", "-x"}, wantCode: 2,
			wantStderr: "error: unknown command \"-x\"\nhint: run fastassert --help\n"},
		{name: "help audit extra", args: []string{"help", "audit", "extra"}, wantCode: 2,
			wantStderr: "error: help takes one command name\nhint: run fastassert --help\n"},
		{name: "--help extra", args: []string{"--help", "extra"}, wantCode: 2,
			wantStderr: "error: unexpected argument \"extra\"\nhint: run fastassert --help\n"},
		{name: "version json", args: []string{"version", "--json"}, wantCode: 0,
			wantStdout: `{"product":"fastassert-mcp","version":"dev"}` + "\n"},
		{name: "version json extra argument is escaped", args: []string{"version", "--json", "\x1b[31mx"}, wantCode: 2,
			stderrHas: []string{`unexpected argument "\x1b[31mx"`, "\nhint: run fastassert version --help\n"}},
		{name: "unknown command", args: []string{"nope"}, wantCode: 2,
			stderrHas: []string{"error: unknown command \"nope\"\nhint: run fastassert --help\n"}},
		{name: "extra argument is escaped", args: []string{"version", "\x1b[31mx"}, wantCode: 2,
			stderrHas: []string{`unexpected argument "\x1b[31mx"`, "\nhint: run fastassert version --help\n"}},
		{name: "bidi override is escaped", args: []string{"\u202egnp.exe"}, wantCode: 2,
			stderrHas: []string{`unknown command "\u202egnp.exe"`}},
		{name: "workflow command is defused", args: []string{"##[error]x"}, wantCode: 2,
			stderrHas: []string{`unknown command "##\u005berror]x"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			getenv := tt.getenv
			if getenv == nil {
				getenv = noEnv
			}
			noWd := func() (string, error) { return "", errors.New("getwd: help and version need no directory") }
			code := run(tt.args, strings.NewReader(""), &stdout, &stderr, noWd, getenv)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if tt.wantGolden != "" {
				tt.wantStdout = readFile(t, helpGolden(tt.wantGolden))
				if tt.wantGolden == "fastassert" && !strings.HasPrefix(stdout.String(), "fastassert - the contract lockfile") {
					t.Errorf("top-level help starts %q", stdout.String()[:min(40, stdout.Len())])
				}
			}
			if tt.wantStderr != "" && stderr.String() != tt.wantStderr {
				t.Errorf("stderr = %q, want %q", stderr.String(), tt.wantStderr)
			}
			if stdout.String() != tt.wantStdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), tt.wantStdout)
			}
			if tt.wantCode == 0 && stderr.Len() != 0 {
				t.Errorf("stderr = %q, want empty", stderr.String())
			}
			for _, s := range tt.stderrHas {
				if !strings.Contains(stderr.String(), s) {
					t.Errorf("stderr = %q, want it to contain %q", stderr.String(), s)
				}
			}
			noRawStderr(t, stderr.String())
		})
	}
}

// J: the working directory is looked up only by commands that use it, so version works in a
// deleted directory.
func TestRunWithoutWorkdir(t *testing.T) {
	noWd := func() (string, error) { return "", errors.New("getwd: no such file or directory") }
	var stdout, stderr bytes.Buffer
	if code := run([]string{"version"}, strings.NewReader(""), &stdout, &stderr, noWd, noEnv); code != 0 || stderr.Len() != 0 {
		t.Errorf("version: exit %d stderr %q", code, stderr.String())
	}
	stdout.Reset()
	in := `{"stdinVersion":1,"producer":{"name":"t","version":"1"},"runId":"r","pages":{}}`
	code := run([]string{"surface", "--stdin", "--print"}, strings.NewReader(in), &stdout, &stderr, noWd, noEnv)
	if code != 3 || !strings.Contains(stderr.String(), "error: getwd") {
		t.Errorf("surface: exit %d stderr %q, want 3 and the getwd error", code, stderr.String())
	}
}

// noRawStderr fails if s carries a raw escape or bidi control, a workflow-command opener
// (##[), or a line that starts with :: after leading spaces.
func noRawStderr(t *testing.T, s string) {
	t.Helper()
	if strings.ContainsAny(s, "\x1b\u202e\u200f") {
		t.Errorf("stderr carries a raw escape or bidi control: %q", s)
	}
	if strings.Contains(s, "##[") {
		t.Errorf("stderr carries a workflow-command opener: %q", s)
	}
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimLeft(line, " "), "::") {
			t.Errorf("stderr line starts with ::: %q", line)
		}
	}
}

// cli#84: `version` stamps a dev build with its commit; that text is build data, so it is
// escaped like any output, while --json and audit's audited line keep the plain version.
func TestVersionStampIsEscaped(t *testing.T) {
	orig := buildSettings
	t.Cleanup(func() { buildSettings = orig })
	buildSettings = func() []debug.BuildSetting {
		return []debug.BuildSetting{{Key: "vcs.revision", Value: "ab\x1b[31m##[x\u202e\u0141\u0141"}, {Key: "vcs.modified", Value: "true"}}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, strings.NewReader(""), &out, &errb, nil, noEnv); code != 0 {
		t.Fatalf("exit %d", code)
	}
	noRawStderr(t, out.String())
	got := out.String()
	if !utf8.ValidString(got) || !strings.HasPrefix(got, "fastassert dev (ab") || !strings.HasSuffix(got, ", modified)\n") {
		t.Errorf("version = %q, want the stamped, escaped string", got)
	}
	out.Reset()
	if code := run([]string{"version", "--json"}, strings.NewReader(""), &out, &errb, nil, noEnv); code != 0 || out.String() != `{"product":"fastassert-mcp","version":"dev"}`+"\n" {
		t.Errorf("version --json = %q", out.String())
	}
	dir := t.TempDir()
	seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
	if _, stdout, _ := auditIn(t, dir, noEnv); !strings.Contains(stdout, "1 tool, fastassert dev\n") {
		t.Errorf("audited line = %q, want the plain version", stdout)
	}
}
