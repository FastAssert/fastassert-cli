package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// auditIn runs `fastassert audit args...` in dir through run, and checks that neither stream
// carries a raw escape, a bidi control, a workflow-command opener or the test secret.
func auditIn(t *testing.T, dir string, getenv func(string) string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(append([]string{"audit"}, args...), strings.NewReader(""), &out, &errb, wd(dir), getenv)
	noRawStderr(t, errb.String())
	noRawStderr(t, out.String()) // the same rules hold for stdout (A8)
	for name, s := range map[string]string{"stdout": out.String(), "stderr": errb.String()} {
		if strings.Contains(s, ghToken) {
			t.Errorf("%s carries the secret: %q", name, s)
		}
	}
	return code, out.String(), errb.String()
}

// seedLock writes fastassert.lock from a run of files with lock --update, then clears the run.
func seedLock(t *testing.T, dir string, files ...sf) {
	t.Helper()
	writeRun(t, dir, "seed", files...)
	writeMarker(t, dir, "seed")
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("seed lock --update: exit %d stderr %q", code, stderr)
	}
	clearRun(t, dir)
}

// newRun writes a fresh test run of files with its marker.
func newRun(t *testing.T, dir string, files ...sf) {
	t.Helper()
	clearRun(t, dir)
	writeRun(t, dir, "r2", files...)
	writeMarker(t, dir, "r2")
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

func lockPath(dir string) string { return filepath.Join(dir, "fastassert.lock") }

func noLock(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Lstat(lockPath(dir)); !os.IsNotExist(err) {
		t.Errorf("fastassert.lock exists (err %v), want none", err)
	}
}

func TestAuditLocal(t *testing.T) {
	viewer := func(tools ...any) sf { return sf{role: "viewer", tools: tools} }
	cosmeticTool := map[string]any{"name": "a", "inputSchema": map[string]any{"type": []any{"object"}}}
	tests := []struct {
		name      string
		setup     func(t *testing.T, dir string)
		args      []string
		want      int
		status    string // the status line, when non-empty
		stdoutHas []string
		stderrHas []string
		check     func(t *testing.T, dir string)
	}{
		{name: "match", setup: func(t *testing.T, dir string) {
			seedLock(t, dir, viewer(tool("a", "")))
			newRun(t, dir, viewer(tool("a", "")))
		}, want: 0, status: "fastassert.lock: match"},
		{name: "description change", setup: func(t *testing.T, dir string) {
			seedLock(t, dir, viewer(tool("a", "")))
			newRun(t, dir, viewer(tool("a", "now described")))
		}, want: 1, status: "fastassert.lock: changed", stdoutHas: []string{"\n    changed a: description\n"}},
		{name: "cosmetic change", setup: func(t *testing.T, dir string) {
			seedLock(t, dir, viewer(tool("a", "")))
			newRun(t, dir, viewer(cosmeticTool))
		}, want: 0, status: "fastassert.lock: refresh-needed", stdoutHas: []string{"\n    changed a: inputSchema (cosmetic)\n"}},
		{name: "no lockfile writes it", setup: func(t *testing.T, dir string) {
			newRun(t, dir, viewer(tool("a", ""), tool("b", "")))
		}, want: 0, status: "fastassert.lock: write-first", stdoutHas: []string{"\ntool-added 2\n"},
			check: func(t *testing.T, dir string) {
				l, err := lock.Read([]byte(readFile(t, lockPath(dir))))
				if err != nil || len(l.Files) != 1 || len(l.Files[0].Tools) != 2 {
					t.Errorf("written lockfile: %v, err %v", l, err)
				}
			}},
		{name: "no surface files", setup: func(*testing.T, string) {}, want: 2,
			stderrHas: []string{"error: no surface files in .fastassert/surface: run the test suite first\n"},
			check:     noLock},
		{name: "unreadable lockfile", setup: func(t *testing.T, dir string) {
			newRun(t, dir, viewer(tool("a", "")))
			if err := os.WriteFile(lockPath(dir), []byte("<<<<<<< ours\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: 2, status: "fastassert.lock: unreadable", check: func(t *testing.T, dir string) {
			if got := readFile(t, lockPath(dir)); got != "<<<<<<< ours\n" {
				t.Errorf("lockfile rewritten: %q", got)
			}
		}},
		{name: "base without CI", setup: func(t *testing.T, dir string) { newRun(t, dir, viewer(tool("a", ""))) },
			args: []string{"--base", "x"}, want: 2,
			stderrHas: []string{"error: --base is read only in CI\nhint: add --ci\n"}, check: noLock},
		{name: "init without CI", setup: func(t *testing.T, dir string) { newRun(t, dir, viewer(tool("a", ""))) },
			args: []string{"--init"}, want: 2,
			stderrHas: []string{"error: --init is read only in CI\nhint: add --ci\n"}, check: noLock},
		{name: "positional argument", setup: func(t *testing.T, dir string) { newRun(t, dir, viewer(tool("a", ""))) },
			args: []string{"."}, want: 2, stderrHas: []string{"error: unexpected argument \".\"\n", "\nhint: run fastassert audit --help\n"}, check: noLock},
		{name: "role not an ID", setup: func(t *testing.T, dir string) { newRun(t, dir, viewer(tool("a", ""))) },
			args: []string{"--role", "../x"}, want: 2, stderrHas: []string{`--role "../x"`}, check: noLock},
		{name: "unknown flag", setup: func(*testing.T, string) {}, args: []string{"--nope"}, want: 2,
			stderrHas: []string{"error: unknown flag --nope\nhint: run fastassert audit --help\n"}},
		{name: "role absent from the run", setup: func(t *testing.T, dir string) { newRun(t, dir, viewer(tool("a", ""))) },
			args: []string{"--role", "admin"}, want: 2, stderrHas: []string{`role "admin" has no surface file`}, check: noLock},
		{name: "surface-only changes nothing", setup: func(t *testing.T, dir string) {
			seedLock(t, dir, viewer(tool("a", "")))
			newRun(t, dir, viewer(tool("a", "")))
		}, args: []string{"--surface-only"}, want: 0, status: "fastassert.lock: match"},
		{name: "bad config", setup: func(t *testing.T, dir string) {
			newRun(t, dir, viewer(tool("a", "")))
			writeConfig(t, dir, "schemaVersion: 2\n")
		}, want: 2, check: noLock},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.setup(t, dir)
			code, stdout, stderr := auditIn(t, dir, noEnv, tt.args...)
			if code != tt.want {
				t.Errorf("exit %d, want %d; stdout %q stderr %q", code, tt.want, stdout, stderr)
			}
			if tt.status != "" && statusLine(stdout) != tt.status {
				t.Errorf("status line %q, want %q", statusLine(stdout), tt.status)
			}
			for _, s := range tt.stdoutHas {
				if !strings.Contains(stdout, s) {
					t.Errorf("stdout %q lacks %q", stdout, s)
				}
			}
			for _, s := range tt.stderrHas {
				if !strings.Contains(stderr, s) {
					t.Errorf("stderr %q lacks %q", stderr, s)
				}
			}
			if code == 0 && stderr != "" {
				t.Errorf("exit 0 with stderr %q", stderr)
			}
			if tt.check != nil {
				tt.check(t, dir)
			}
		})
	}
}

func TestAuditHelp(t *testing.T) {
	code, stdout, stderr := auditIn(t, t.TempDir(), noEnv, "--help")
	if code != 0 || stdout != readFile(t, helpGolden("audit")) || stderr != "" {
		t.Errorf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// lockRoles reads the lockfile in dir (so lock.Read must accept it) and returns its roles and
// each role's file bytes (so the entries of one role can be compared across runs).
func lockRoles(t *testing.T, dir string) (roles []string, perRole map[string]string) {
	t.Helper()
	l, err := lock.Read([]byte(readFile(t, lockPath(dir))))
	if err != nil {
		t.Fatal(err)
	}
	perRole = map[string]string{}
	roles = l.Roles
	for _, f := range l.Files {
		b, err := surface.Encode(f)
		if err != nil {
			t.Fatal(err)
		}
		perRole[f.Role] = string(b)
	}
	return roles, perRole
}

func TestAuditHelperTwoRoles(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer, admin]\n")
	viewer := sf{role: "viewer", tools: []any{tool("a", "")}}
	admin := sf{role: "admin", tools: []any{tool("b", "")}}

	newRun(t, dir, viewer)
	code, stdout, stderr := auditIn(t, dir, noEnv, "--surface-only", "--role", "viewer")
	if code != 0 || firstLine(stdout) != "fastassert.lock: write-first" {
		t.Fatalf("viewer: exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	roles, first := lockRoles(t, dir)
	if strings.Join(roles, ",") != "viewer" {
		t.Fatalf("roles after viewer = %v", roles)
	}

	newRun(t, dir, viewer, admin)
	code, stdout, stderr = auditIn(t, dir, noEnv, "--role", "admin")
	if code != 0 || statusLine(stdout) != "fastassert.lock: write-first" {
		t.Fatalf("admin: exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	roles, second := lockRoles(t, dir)
	if strings.Join(roles, ",") != "viewer,admin" {
		t.Fatalf("roles after admin = %v", roles)
	}
	if second["viewer"] != first["viewer"] {
		t.Errorf("viewer entries changed:\n%s\nwant\n%s", second["viewer"], first["viewer"])
	}

	before := readFile(t, lockPath(dir))
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "changed")}}, admin)
	code, stdout, stderr = auditIn(t, dir, noEnv, "--role", "admin")
	if code != 0 || statusLine(stdout) != "fastassert.lock: match" {
		t.Fatalf("admin again: exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	if got := readFile(t, lockPath(dir)); got != before {
		t.Errorf("lockfile changed by an admin-scoped audit:\n%s", got)
	}
}

// TestAuditHelperFullUpdate: a lockfile that holds a subset of the declared roles reads, and a
// later full lock --update with the same config writes every declared role.
func TestAuditHelperFullUpdate(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer, admin]\n")
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
	if code, stdout, stderr := auditIn(t, dir, noEnv, "--role", "viewer"); code != 0 {
		t.Fatalf("viewer: exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	if roles, _ := lockRoles(t, dir); strings.Join(roles, ",") != "viewer" {
		t.Fatalf("roles after the helper = %v", roles)
	}
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("lock --update: exit %d stderr %q", code, stderr)
	}
	if roles, _ := lockRoles(t, dir); strings.Join(roles, ",") != "viewer,admin" {
		t.Errorf("roles after a full lock --update = %v, want every declared role", roles)
	}
}

// TestAuditHelperEmptyRoleGainsTool: a role that is in the lockfile with zero entries is a role
// the lockfile has, so a tool in its surface is a change, never written by the helper flow.
func TestAuditHelperEmptyRoleGainsTool(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer, admin]\n")
	seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}}, sf{role: "admin"})
	before := readFile(t, lockPath(dir))
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}}, sf{role: "admin", tools: []any{tool("b", "")}})
	code, stdout, _ := auditIn(t, dir, noEnv, "--role", "admin")
	if code != 1 || statusLine(stdout) != "fastassert.lock: changed" {
		t.Errorf("exit %d stdout %q, want 1 changed", code, stdout)
	}
	if got := readFile(t, lockPath(dir)); got != before {
		t.Errorf("lockfile changed:\n%s", got)
	}
}

// TestAuditWriteOutput: when audit writes the lockfile itself, it prints the verdict, the status
// line and the summary, not Gate's advice to run lock --update.
func TestAuditWriteOutput(t *testing.T) {
	// The whole output, exactly; the INFO finding is cli#54's additional-properties finding for
	// the {type: object} fixture. A blank line comes before the write summary (cli#102, 16).
	const want = "PASS: fastassert.lock write-first (written); no finding at or above high\n" +
		"fastassert.lock: write-first\naudited: working tree, 1 role, 1 tool, fastassert dev\n\nrole-added 1\ntool-added 1\n"
	const info = "\nINFO: 1\n" +
		"  MCP02.schema.additional-properties: An object schema allows properties it does not declare\n" +
		"    a  fastassert.lock  viewer/a#/inputSchema\n" +
		"    fix: Set additionalProperties to false so the tool accepts only the declared parameters\n" +
		"\n" + // the summary is its own section (cli#109)
		"findings: 1 (critical 0, high 0, medium 0, low 0, info 1), 0 suppressed, 0 at or above high\n"
	const folded = "\ninfo: 1 hidden (MCP02.schema.additional-properties 1); --all shows them\n" +
		"findings: 1 (critical 0, high 0, medium 0, low 0, info 1), 0 suppressed, 0 at or above high\n"
	cases := []struct {
		name string
		args []string
		tail string
	}{
		{"default folds info", nil, folded},
		{"--all shows info", []string{"--all"}, info},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
			code, stdout, _ := auditIn(t, dir, noEnv, c.args...)
			if code != 0 || stdout != want+c.tail {
				t.Errorf("exit %d stdout %q", code, stdout)
			}
		})
	}
}

// helperWrite runs `audit --role role` over a fresh run of files and requires exit 0.
func helperWrite(t *testing.T, dir, role string, files ...sf) {
	t.Helper()
	newRun(t, dir, files...)
	if code, stdout, stderr := auditIn(t, dir, noEnv, "--role", role); code != 0 {
		t.Fatalf("--role %s: exit %d stdout %q stderr %q", role, code, stdout, stderr)
	}
}

// TestAuditWriteBeyondScope: the local write path refuses (2, nothing written) a write that
// would change the lockfile outside the roles being written, here through a config edit that
// drops or reorders roles the scoped Diff never looked at.
func TestAuditWriteBeyondScope(t *testing.T) {
	viewer := sf{role: "viewer", tools: []any{tool("a", "")}}
	admin := sf{role: "admin", tools: []any{tool("b", "")}}
	ops := sf{role: "ops", tools: []any{tool("c", "")}}
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string)
		role  string
		run   []sf
		has   string
	}{
		{"role dropped from the config", func(t *testing.T, dir string) {
			writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer, admin]\n")
			helperWrite(t, dir, "viewer", viewer)
			writeConfig(t, dir, "schemaVersion: 1\nroles: [admin]\n")
		}, "admin", []sf{admin}, `(role-removed role "viewer")`},
		{"roles reordered in the config", func(t *testing.T, dir string) {
			writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer, admin, ops]\n")
			helperWrite(t, dir, "viewer", viewer)
			helperWrite(t, dir, "admin", viewer, admin)
			writeConfig(t, dir, "schemaVersion: 1\nroles: [admin, viewer, ops]\n")
		}, "ops", []sf{viewer, admin, ops}, "(roles-reordered)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.setup(t, dir)
			before := readFile(t, lockPath(dir))
			newRun(t, dir, tt.run...)
			code, stdout, stderr := auditIn(t, dir, noEnv, "--role", tt.role)
			const msg = "error: fastassert.yaml roles or the lockfile changed beyond the roles being written "
			if code != 2 || stdout != "" || !strings.Contains(stderr, msg+tt.has+"; run fastassert lock --update\n") {
				t.Errorf("exit %d stdout %q stderr %q, want 2 naming %s", code, stdout, stderr, tt.has)
			}
			if got := readFile(t, lockPath(dir)); got != before {
				t.Errorf("lockfile changed:\n%s", got)
			}
		})
	}
}

// TestAuditFailedWriteNoStatus: when the write fails, stdout stays empty.
func TestAuditFailedWriteNoStatus(t *testing.T) {
	dir := t.TempDir()
	// A token as a tool name is identity: still refused (cli#39 redacts values only).
	newRun(t, dir, sf{role: "viewer", tools: []any{tool(ghToken, "")}})
	if code, stdout, _ := auditIn(t, dir, noEnv); code != 4 || stdout != "" {
		t.Errorf("exit %d stdout %q, want 4 and no stdout", code, stdout)
	}
}

func TestAuditIgnoreToolsDoesNotSilence(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nignoreTools: [run_shell]\n")
	seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", ""), tool("run_shell", "")}})
	code, stdout, _ := auditIn(t, dir, noEnv)
	if code != 1 || !strings.Contains(stdout, "\n    added run_shell\n") {
		t.Errorf("exit %d stdout %q, want 1 naming run_shell", code, stdout)
	}
}

func TestAuditVolatile(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nvolatileTools: [t]\n")
	seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", ""), tool("t", "")}})
	code, stdout, _ := auditIn(t, dir, noEnv)
	if code != 0 || statusLine(stdout) != "fastassert.lock: refresh-needed" || !strings.Contains(stdout, "\n    added t (volatile)\n") {
		t.Fatalf("t added: exit %d stdout %q", code, stdout)
	}

	clearRun(t, dir)
	seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", ""), tool("t", "")}})
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", ""), tool("t", "changed")}})
	if code, stdout, _ := auditIn(t, dir, noEnv); code != 1 || statusLine(stdout) != "fastassert.lock: changed" {
		t.Errorf("t changed: exit %d stdout %q", code, stdout)
	}
}

// TestAuditOutputEscaped (Review focus 5): names from the server reach stdout escaped.
func TestAuditOutputEscaped(t *testing.T) {
	dir := t.TempDir()
	seedLock(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
	hostile := sf{role: "viewer", tools: []any{tool("a", "")},
		prompts: []any{map[string]any{"name": "p" + string(rune(0x202e)) + "x" + string(rune(0xE0041)) + "::warning::y"}},
		evidence: []surface.Evidence{{
			RuleID: surface.RuleToolNameInvalid, Kind: "tools", Key: "\x1b[31m##[error]k",
			Digest: "sha256:" + strings.Repeat("0", 64),
		}}}
	newRun(t, dir, hostile)
	code, stdout, _ := auditIn(t, dir, noEnv) // auditIn checks for raw controls, ##[ and leading ::
	if code != 1 {
		t.Fatalf("exit %d stdout %q, want 1", code, stdout)
	}
	for _, want := range []string{`\u202e`, `\U000e0041`, `\x1b[31m##\u005berror]k`} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout %q lacks %q", stdout, want)
		}
	}
	if strings.ContainsRune(stdout, 0xE0041) || strings.ContainsRune(stdout, 0x202e) {
		t.Errorf("stdout carries a raw tag or bidi rune: %q", stdout)
	}
}

// TestAuditWriteRedactsSecret: audit's write-first path writes a redacted lockfile (cli#39) and
// reports the token (cli#19).
func TestAuditWriteRedactsSecret(t *testing.T) {
	dir := t.TempDir()
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "key "+ghToken)}})
	code, stdout, stderr := auditIn(t, dir, noEnv)
	if code != 1 || !strings.Contains(stdout, "\nHIGH: 1 failing (failOn high)\n  MCP01.secrets.known-token: ") {
		t.Fatalf("exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	if b := readFile(t, lockPath(dir)); strings.Contains(b, ghToken) || !strings.Contains(b, "key ghp_\u2026sha256:") {
		t.Errorf("lockfile = %s", b)
	}
}

func TestAuditNoMarker(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}})
	code, _, stderr := auditIn(t, dir, noEnv)
	if code != 2 || stderr != "error: "+msgNoMarker+"\n"+markerHint || !strings.Contains(msgNoMarker, "before audit or lock --update") {
		t.Errorf("exit %d stderr %q", code, stderr)
	}
	noLock(t, dir)
}

// TestAuditCIHelperNoBase: the CI helper flow without --base reads the working tree and never
// writes; with no lockfile it fails and names --init.
func TestAuditCIHelperNoBase(t *testing.T) {
	dir := t.TempDir()
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
	ci := envOf(map[string]string{"CI": "true"})
	code, stdout, _ := auditIn(t, dir, ci, "--role", "viewer")
	if code != 1 || statusLine(stdout) != "fastassert.lock: changed" || !strings.Contains(stdout, "--init") {
		t.Errorf("exit %d stdout %q, want 1 naming --init", code, stdout)
	}
	noLock(t, dir)
	// R19: --init is accepted only when the base has no lockfile, so it needs a base to read.
	code, stdout, stderr := auditIn(t, dir, noEnv, "--ci", "--role", "viewer", "--init")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "--init needs --base <rev>") {
		t.Errorf("--init without --base: exit %d stdout %q stderr %q, want 2", code, stdout, stderr)
	}
	noLock(t, dir)
}

// TestAuditCIBaseArg: the CI gate needs --base, and a --base that git could read as an option
// is refused before anything runs.
func TestAuditCIBaseArg(t *testing.T) {
	dir := t.TempDir()
	newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
	for _, tc := range []struct {
		args []string
		want int
		msg  string
	}{
		{[]string{"--ci"}, 2, "--base"},
		{[]string{"--ci", "--base", ""}, 2, "--base"},
		{[]string{"--ci", "--base=--upload-pack=x"}, 2, "--base"},
		{[]string{"--ci", "--base", "-x"}, 2, "--base"},
		{[]string{"--ci", "--base", "0000000000000000000000000000000000000000"}, 4, "all zeros"},
	} {
		code, _, stderr := auditIn(t, dir, noEnv, tc.args...)
		if code != tc.want || !strings.Contains(stderr, tc.msg) {
			t.Errorf("%q: exit %d stderr %q, want %d naming %q", tc.args, code, stderr, tc.want, tc.msg)
		}
	}
	noLock(t, dir)
}
