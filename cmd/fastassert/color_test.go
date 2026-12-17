package main

import (
	"bytes"
	"io"
	"maps"
	"strings"
	"testing"
	"time"
)

// cli#109 D1: one auto-colour rule for audit text (and, from Task 2, the stderr labels).

// TestCIRendersColour: only the three variables, only the exact value "true".
func TestCIRendersColour(t *testing.T) {
	for _, c := range []struct {
		env  map[string]string
		want bool
	}{
		{env: nil},
		{env: map[string]string{"CI": "true"}},
		{env: map[string]string{"GITHUB_ACTIONS": "true"}, want: true},
		{env: map[string]string{"GITLAB_CI": "true"}, want: true},
		{env: map[string]string{"CIRCLECI": "true"}, want: true},
		{env: map[string]string{"GITHUB_ACTIONS": "false"}},
		{env: map[string]string{"GITHUB_ACTIONS": "TRUE"}},
		{env: map[string]string{"GITHUB_ACTIONS": "1"}},
		{env: map[string]string{"GITHUB_ACTIONS": " true"}},
		{env: map[string]string{"GITLAB_CI": "yes"}},
		{env: map[string]string{"BUILDKITE": "true"}},
	} {
		if got := ciRendersColour(envOf(c.env)); got != c.want {
			t.Errorf("%v: ciRendersColour = %v, want %v", c.env, got, c.want)
		}
	}
}

// TestColorAuto: a terminal, or a CI log that renders colour; NO_COLOR, TERM=dumb and the
// Windows rule veto it. Every row is run again with NO_COLOR=1, which always turns colour off.
func TestColorAuto(t *testing.T) {
	for _, c := range []struct {
		name string
		tty  bool
		os   string
		env  map[string]string
		want bool
	}{
		{name: "terminal", tty: true, want: true},
		{name: "buffer, no env"},
		{name: "buffer, CI=true"},
		{name: "terminal, CI=true", tty: true, env: map[string]string{"CI": "true"}, want: true},
		{name: "buffer, GITHUB_ACTIONS=true", env: map[string]string{"GITHUB_ACTIONS": "true"}, want: true},
		{name: "buffer, GITLAB_CI=true", env: map[string]string{"GITLAB_CI": "true"}, want: true},
		{name: "buffer, CIRCLECI=true", env: map[string]string{"CIRCLECI": "true"}, want: true},
		{name: "buffer, GITHUB_ACTIONS=false", env: map[string]string{"GITHUB_ACTIONS": "false"}},
		{name: "buffer, CI=true GITHUB_ACTIONS=false", env: map[string]string{"CI": "true", "GITHUB_ACTIONS": "false"}},
		{name: "buffer, NO_COLOR empty, GITHUB_ACTIONS=true", env: map[string]string{"NO_COLOR": "", "GITHUB_ACTIONS": "true"}, want: true},
		{name: "terminal, NO_COLOR empty", tty: true, env: map[string]string{"NO_COLOR": ""}, want: true},
		{name: "terminal, TERM=dumb", tty: true, env: map[string]string{"TERM": "dumb"}},
		{name: "buffer, TERM=dumb, GITHUB_ACTIONS=true", env: map[string]string{"TERM": "dumb", "GITHUB_ACTIONS": "true"}},
		{name: "windows, terminal, no WT_SESSION", tty: true, os: "windows"},
		{name: "windows, terminal, WT_SESSION", tty: true, os: "windows", env: map[string]string{"WT_SESSION": "x"}, want: true},
		{name: "windows, buffer, GITHUB_ACTIONS=true", os: "windows", env: map[string]string{"GITHUB_ACTIONS": "true"}, want: true},
		{name: "windows, buffer, WT_SESSION", os: "windows", env: map[string]string{"WT_SESSION": "x"}},
	} {
		for _, noColor := range []bool{false, true} {
			name := c.name
			env := maps.Clone(c.env)
			want := c.want
			if noColor {
				name += ", NO_COLOR=1"
				if env == nil {
					env = map[string]string{}
				}
				env["NO_COLOR"] = "1"
				want = false
			}
			t.Run(name, func(t *testing.T) {
				stubTTY(t, c.tty)
				stubGOOS(t, cmpOr(c.os, "linux"))
				if got := colorAuto(io.Discard, envOf(env)); got != want {
					t.Errorf("colorAuto = %v, want %v", got, want)
				}
			})
		}
	}
}

// paintedLabels is s with each line-leading error:, hint: and note: label painted as label
// paints it on a colorStderr.
func paintedLabels(s string) string {
	lines := strings.SplitAfter(s, "\n")
	for i, l := range lines {
		for p, sgr := range map[string]string{"error:": "\x1b[1;31m", "hint:": "\x1b[1;36m", "note:": "\x1b[1m"} {
			if strings.HasPrefix(l, p+" ") {
				lines[i] = sgr + p + "\x1b[0m" + l[len(p):]
			}
		}
	}
	return strings.Join(lines, "")
}

// cli#109 Task 2, D1: run colours the stderr labels of every command by the auto rule judged on
// stderr; a bare CI=true or NO_COLOR keeps them plain. A bad flag before audit's --color is
// read also follows the auto rule (D3).
func TestRunStderrColour(t *testing.T) {
	stubGOOS(t, "linux")
	gha := map[string]string{"GITHUB_ACTIONS": "true"}
	if got, want := runErr(t, envOf(gha), "adit"), "\x1b[1;31merror:\x1b[0m unknown command \"adit\"\n\x1b[1;36mhint:\x1b[0m did you mean audit?\n"; got != want {
		t.Errorf("GITHUB_ACTIONS: stderr %q, want %q", got, want)
	}
	for _, env := range []map[string]string{nil, {"CI": "true"}, {"GITHUB_ACTIONS": "true", "NO_COLOR": "1"}, {"GITLAB_CI": "true", "TERM": "dumb"}} {
		if got := runErr(t, envOf(env), "adit"); got != "error: unknown command \"adit\"\nhint: did you mean audit?\n" {
			t.Errorf("%v: stderr %q, want plain", env, got)
		}
	}
	// One default-path case per command, and help re-entering run: painted in GitHub Actions,
	// equal to the plain run with its labels painted.
	for _, args := range [][]string{
		{"audit", "--color", "never", "--nope"}, // a bad flag before --color is applied: D1
		{"lock"},
		{"dump"},
		{"surface", "x"},
		{"version", "x"},
		{"help", "nope"},
		{"help", "lock", "x"},
		{"--ci"},
		{"error:"},
	} {
		plain := runErr(t, noEnv, args...)
		if !strings.HasPrefix(plain, "error: ") || strings.Contains(plain, "\x1b") {
			t.Fatalf("%v: plain stderr %q", args, plain)
		}
		if got, want := runErr(t, envOf(gha), args...), paintedLabels(plain); got != want {
			t.Errorf("%v: GITHUB_ACTIONS stderr %q, want %q", args, got, want)
		}
	}
	// A terminal stderr colours on its own.
	stubTTY(t, true)
	if got := runErr(t, noEnv, "adit"); !strings.HasPrefix(got, "\x1b[1;31merror:\x1b[0m ") {
		t.Errorf("terminal: stderr %q, want painted", got)
	}
}

// runErr runs args in an empty directory and returns stderr.
func runErr(t *testing.T, getenv func(string) string, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	run(args, strings.NewReader(""), &out, &errb, wd(t.TempDir()), getenv)
	return errb.String()
}

// cli#109 D3: audit --color never|always governs the stderr labels from the moment its flags
// parse, usage errors after the parse included; json and sarif keep stderr plain (B17, B19).
func TestAuditColorNeverStderr(t *testing.T) {
	stubGOOS(t, "linux")
	gha := envOf(map[string]string{"GITHUB_ACTIONS": "true"})
	const noBase = "error: the CI gate needs --base <rev>, the commit the change is judged against\nhint: fastassert audit --ci --base HEAD^1\n"
	const badFormat = "error: --format \"x\" is not one of text, json, sarif\nhint: run fastassert audit --help\n"
	const badColor = "error: --color \"x\" is not one of auto, always, never\nhint: run fastassert audit --help\n"
	for _, tc := range []struct {
		name   string
		getenv func(string) string
		args   []string
		want   string
	}{
		{"GITHUB_ACTIONS, --color never, no --base", gha, []string{"--ci", "--color", "never"}, noBase},
		{"GITHUB_ACTIONS, --color=never, no --base", gha, []string{"--ci", "--color=never"}, noBase},
		{"GITHUB_ACTIONS, --color never, bad --format", gha, []string{"--color", "never", "--format", "x"}, badFormat},
		{"GITHUB_ACTIONS, bad --format, then --color never", gha, []string{"--format", "x", "--color", "never"}, badFormat},
		{"GITHUB_ACTIONS, --color never, bad --role", gha, []string{"--color", "never", "--role", "a b"},
			"error: --role \"a b\" is not a role name: 1 to 64 characters from A-Z, a-z, 0-9, _ and -\nhint: run fastassert audit --help\n"},
		{"GITHUB_ACTIONS, default, no --base", gha, []string{"--ci"}, paintedLabels(noBase)},
		{"GITHUB_ACTIONS, -f json, no --base", gha, []string{"--ci", "-f", "json"}, noBase},
		{"GITHUB_ACTIONS, -f sarif --color always, no --base", gha, []string{"--ci", "-f", "sarif", "--color", "always"}, noBase},
		// json and sarif keep the labels plain from the parse on, a bad --color included (B21).
		{"GITHUB_ACTIONS, -f json, bad --color", gha, []string{"-f", "json", "--color", "x"}, badColor},
		{"GITHUB_ACTIONS, bad --color, then -f sarif", gha, []string{"--color", "x", "-f", "sarif"}, badColor},
		{"GITHUB_ACTIONS, text, bad --color", gha, []string{"--color", "x"}, paintedLabels(badColor)},
		{"buffer, --color always, no --base", noEnv, []string{"--ci", "--color", "always"}, paintedLabels(noBase)},
		{"buffer, --color always, bad --format", noEnv, []string{"--color", "always", "--format", "x"}, paintedLabels(badFormat)},
		{"NO_COLOR, --color always, no --base", envOf(map[string]string{"NO_COLOR": "1"}), []string{"--ci", "--color", "always"}, paintedLabels(noBase)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			code := run(append([]string{"audit"}, tc.args...), strings.NewReader(""), &out, &errb, wd(t.TempDir()), tc.getenv)
			if code != 2 || out.String() != "" || errb.String() != tc.want {
				t.Errorf("exit %d stdout %q stderr %q; want 2, empty and %q", code, out.String(), errb.String(), tc.want)
			}
		})
	}
}

// cli#109 Review focus 3: in GitHub Actions, a json or sarif run has no SGR on either stream,
// and stdout and stderr equal a plain run's.
func TestAuditDocNoColourInCI(t *testing.T) {
	stubGOOS(t, "linux")
	orig := now
	t.Cleanup(func() { now = orig })
	now = func() time.Time { return time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC) }
	for _, f := range docFormats {
		dir := t.TempDir()
		changedFixture(t, dir)
		_, plainDoc, plainErr := auditIn(t, dir, noEnv, "-f", f)
		code, stdout, stderr := auditIn(t, dir, envOf(map[string]string{"GITHUB_ACTIONS": "true"}), "-f", f)
		if code != 1 || stdout != plainDoc || stderr != plainErr || strings.Contains(stdout+stderr, "\x1b") {
			t.Errorf("%s: exit %d stdout %q stderr %q, want the plain %q %q", f, code, stdout, stderr, plainDoc, plainErr)
		}
		if !strings.Contains(plainErr, ": ") {
			t.Errorf("%s: plain stderr is empty: %q", f, plainErr)
		}
	}
}
