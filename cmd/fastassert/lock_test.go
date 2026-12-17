package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// ghToken is assembled at run time so the repository never holds a string that a secret
// scanner would take for a live key.
var ghToken = "gh" + "p_" + strings.Repeat("a1B2", 9)

func noEnv(string) string { return "" }

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestIsCI(t *testing.T) {
	for v, want := range map[string]bool{
		"": false, "false": false, "FALSE": false, "False": false, "0": false,
		"true": true, "1": true, "yes": true, "TRUE": true, " ": true,
	} {
		if got := IsCI(envOf(map[string]string{"CI": v})); got != want {
			t.Errorf("CI=%q: IsCI = %v, want %v", v, got, want)
		}
	}
	if IsCI(envOf(map[string]string{"GITHUB_ACTIONS": "true"})) {
		t.Error("only CI is read")
	}
}

func tool(name, desc string) map[string]any {
	m := map[string]any{"name": name, "inputSchema": map[string]any{"type": "object"}}
	if desc != "" {
		m["description"] = desc
	}
	return m
}

type sf struct {
	role, view string
	method     surface.Method
	server     *surface.Server
	tools      []any
	prompts    []any
	resources  []any
	evidence   []surface.Evidence
}

func writeRun(t *testing.T, dir, runID string, files ...sf) {
	t.Helper()
	for _, f := range files {
		if f.view == "" {
			f.view = surface.DefaultView
		}
		if f.method == "" {
			f.method = surface.MethodTest
		}
		sfile := &surface.File{
			Method: f.method, Role: f.role, View: f.view, RunID: runID,
			Producer: surface.Producer{Name: "t", Version: "1"}, Server: f.server,
			Tools: f.tools, Prompts: f.prompts, Resources: f.resources, Evidence: f.evidence,
		}
		if sfile.Resources == nil {
			sfile.Resources = []any{}
		}
		if sfile.Tools == nil {
			sfile.Tools = []any{}
		}
		if sfile.Prompts == nil {
			sfile.Prompts = []any{}
		}
		if sfile.Evidence == nil {
			sfile.Evidence = []surface.Evidence{}
		}
		if _, err := surface.WriteFile(dir, sfile); err != nil {
			t.Fatal(err)
		}
	}
}

func writeMarker(t *testing.T, dir, runID string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, ".fastassert"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".fastassert", "run.json"), []byte(`{"runId":"`+runID+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

// clearRun removes the surface files so the next run starts clean.
func clearRun(t *testing.T, dir string) {
	t.Helper()
	if err := os.RemoveAll(filepath.Join(dir, ".fastassert")); err != nil {
		t.Fatal(err)
	}
}

// lockIn runs `fastassert lock args...` in dir through run, and checks that no raw escape or
// bidi control and no secret reached either stream.
func lockIn(t *testing.T, dir string, getenv func(string) string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(append([]string{"lock"}, args...), strings.NewReader(""), &out, &errb, wd(dir), getenv)
	for name, s := range map[string]string{"stdout": out.String(), "stderr": errb.String()} {
		if name == "stderr" {
			noRawStderr(t, s)
		} else if strings.ContainsAny(s, "\x1b\u202e\u200f") {
			t.Errorf("%s carries a raw escape or bidi control: %q", name, s)
		}
		if strings.Contains(s, ghToken) {
			t.Errorf("%s carries the secret: %q", name, s)
		}
	}
	return code, out.String(), errb.String()
}

func writeConfig(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "fastassert.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLockUpdate(t *testing.T) {
	dir := t.TempDir()
	srv := &surface.Server{Name: "demo", Version: "1", ProtocolVersion: "2025-06-18"}
	writeRun(t, dir, "r1", sf{role: "viewer", server: srv, tools: []any{tool("a", ""), tool("b", "")}})
	writeMarker(t, dir, "r1")
	code, stdout, stderr := lockIn(t, dir, noEnv, "--update")
	if code != 0 || stderr != "" {
		t.Fatalf("first run: exit %d stderr %q", code, stderr)
	}
	if !strings.Contains(stdout, "tool-added 2\n") {
		t.Errorf("stdout = %q, want a tool-added 2 line", stdout)
	}
	first := readFile(t, filepath.Join(dir, "fastassert.lock"))
	if _, err := lock.Read([]byte(first)); err != nil {
		t.Fatalf("written lockfile does not Read: %v", err)
	}
	if got := readFile(t, filepath.Join(dir, ".gitattributes")); got != "fastassert.lock text eol=lf\n" {
		t.Errorf(".gitattributes = %q", got)
	}
	if got := readFile(t, filepath.Join(dir, ".gitignore")); got != ".fastassert/\n" {
		t.Errorf(".gitignore = %q", got)
	}

	// Second run of the same surface: identical bytes, no duplicate lines.
	code, stdout, stderr = lockIn(t, dir, noEnv, "--update")
	if code != 0 || stderr != "" || stdout != "fastassert.lock is up to date\n" {
		t.Fatalf("second run: exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	if got := readFile(t, filepath.Join(dir, "fastassert.lock")); got != first {
		t.Errorf("second run changed the lockfile:\n%s", got)
	}
	if got := readFile(t, filepath.Join(dir, ".gitignore")); got != ".fastassert/\n" {
		t.Errorf(".gitignore after a second run = %q", got)
	}

	// A .gitignore without a trailing newline.
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("dist"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if got := readFile(t, filepath.Join(dir, ".gitignore")); got != "dist\n.fastassert/\n" {
		t.Errorf(".gitignore = %q", got)
	}

	// A changed tool and a removed one.
	clearRun(t, dir)
	writeRun(t, dir, "r2", sf{role: "viewer", server: srv, tools: []any{tool("a", "now described")}})
	writeMarker(t, dir, "r2")
	code, stdout, _ = lockIn(t, dir, noEnv, "--update")
	if code != 0 || stdout != "tool-changed 1\ntool-removed 1\n" {
		t.Errorf("exit %d stdout %q", code, stdout)
	}
}

func TestLockUpdateRoles(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}}, sf{role: "admin", tools: []any{tool("b", "")}})
	writeMarker(t, dir, "r1")
	const msg = "error: roles \"admin\", \"viewer\" have no order: add roles: [lowest, \u2026, highest] to fastassert.yaml\n"
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 2 || stderr != msg {
		t.Fatalf("two roles, no config: exit %d stderr %q", code, stderr)
	}
	writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer, admin]\n")
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("config roles: exit %d stderr %q", code, stderr)
	}
	// Same role set: the lockfile's order is reused.
	if err := os.Remove(filepath.Join(dir, "fastassert.yaml")); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 || stdout != "fastassert.lock is up to date\n" {
		t.Fatalf("reuse: exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	// A run of one of the roles keeps the other and reuses the order.
	clearRun(t, dir)
	writeRun(t, dir, "r2", sf{role: "admin", tools: []any{tool("b", "")}})
	writeMarker(t, dir, "r2")
	if code, stdout, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 || stdout != "fastassert.lock is up to date\n" {
		t.Fatalf("subset: exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	// A new role: refused without a config, even though the run has one role.
	clearRun(t, dir)
	writeRun(t, dir, "r3", sf{role: "ops", tools: []any{tool("c", "")}})
	writeMarker(t, dir, "r3")
	const msg1 = "error: roles \"viewer\", \"admin\", \"ops\" have no order: add roles: [lowest, \u2026, highest] to fastassert.yaml\n"
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 2 || stderr != msg1 {
		t.Fatalf("new role: exit %d stderr %q", code, stderr)
	}
	writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer, admin, ops]\n")
	code, stdout, stderr := lockIn(t, dir, noEnv, "--update")
	if code != 0 || stdout != "role-added 1\ntool-added 1\n" {
		t.Fatalf("new role with config: exit %d stdout %q stderr %q", code, stdout, stderr)
	}
	// Reordered.
	writeConfig(t, dir, "schemaVersion: 1\nroles: [admin, viewer, ops]\n")
	code, stdout, _ = lockIn(t, dir, noEnv, "--update")
	if code != 0 || stdout != "roles-reordered 1\n" {
		t.Fatalf("reorder: exit %d stdout %q", code, stdout)
	}
}

func TestLockUpdateRolesFromConfig(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "admin", tools: []any{tool("b", "")}}, sf{role: "viewer", tools: []any{tool("a", "")}})
	writeMarker(t, dir, "r1")
	writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer, admin]\n")
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	raw, err := lock.ReadFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	l, err := lock.Read(raw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(l.Roles, ",") != "viewer,admin" {
		t.Fatalf("roles = %v", l.Roles)
	}
}

func TestLockUpdateNoOrder(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}}, sf{role: "admin", tools: []any{tool("b", "")}})
	writeMarker(t, dir, "r1")
	code, _, stderr := lockIn(t, dir, noEnv, "--update")
	if code != 2 || !strings.Contains(stderr, "have no order: add roles: [lowest, \u2026, highest] to fastassert.yaml") ||
		!strings.Contains(stderr, `"viewer"`) || !strings.Contains(stderr, `"admin"`) {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
}

func TestLockUpdateRoleNotDeclared(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}})
	writeMarker(t, dir, "r1")
	writeConfig(t, dir, "schemaVersion: 1\nroles: [admin]\n")
	code, _, stderr := lockIn(t, dir, noEnv, "--update")
	if code != 2 || !strings.Contains(stderr, `role "viewer" of the run is not in the declared roles`) {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
}

func TestLockUpdateBadConfig(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}})
	writeMarker(t, dir, "r1")
	writeConfig(t, dir, "schemaVersion: 2\n")
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 2 || !strings.Contains(stderr, "schemaVersion") {
		t.Fatalf("schemaVersion 2: exit %d stderr %q", code, stderr)
	}
	// The config is loaded before the surface: with no run at all it still fails first.
	empty := t.TempDir()
	writeConfig(t, empty, "schemaVersion: 2\n")
	if code, _, stderr := lockIn(t, empty, noEnv, "--update"); code != 2 || strings.Contains(stderr, "no surface files") {
		t.Fatalf("config before surface: exit %d stderr %q", code, stderr)
	}
	// A .yml beside it, and a case variant.
	if err := os.Remove(filepath.Join(dir, "fastassert.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fastassert.yml"), []byte("schemaVersion: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 2 || !strings.Contains(stderr, `rename "fastassert.yml" to fastassert.yaml`) {
		t.Fatalf(".yml: exit %d stderr %q", code, stderr)
	}
	// A case variant: exit 2.
	if err := os.Remove(filepath.Join(dir, "fastassert.yml")); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, dir, "schemaVersion: 1\n")
	if err := os.Rename(filepath.Join(dir, "fastassert.yaml"), filepath.Join(dir, "FastAssert.yaml")); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 2 || !strings.Contains(stderr, "FastAssert.yaml") {
		t.Fatalf("case variant: exit %d stderr %q", code, stderr)
	}
	// Over the cap: exit 4.
	big := t.TempDir()
	writeRun(t, big, "r1", sf{role: "viewer", tools: []any{tool("a", "")}})
	writeMarker(t, big, "r1")
	writeConfig(t, big, "schemaVersion: 1\n#"+strings.Repeat("x", 262144))
	if code, _, _ := lockIn(t, big, noEnv, "--update"); code != 4 {
		t.Fatalf("over the cap: exit %d", code)
	}
	// A symlinked config: exit 4.
	if err := os.Remove(filepath.Join(dir, "FastAssert.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "real.yaml"), []byte("schemaVersion: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.yaml", filepath.Join(dir, "fastassert.yaml")); err != nil {
		t.Skip(err)
	}
	if code, _, _ := lockIn(t, dir, noEnv, "--update"); code != 4 {
		t.Fatalf("symlink: exit %d", code)
	}
}

func TestLockUpdateRolesFlagGone(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}})
	writeMarker(t, dir, "r1")
	code, _, stderr := lockIn(t, dir, noEnv, "--update", "--roles", "viewer")
	if code != 2 || stderr != "error: unknown flag --roles\nhint: run fastassert lock --help\n" {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	// The check that the help names no --roles is in TestHelpGoldens.
}

func TestLockUpdateRefuses(t *testing.T) {
	type tc struct {
		name      string
		setup     func(t *testing.T, dir string)
		args      []string
		env       map[string]string
		want      int
		stderrHas []string
	}
	viewerRun := func(t *testing.T, dir string) {
		writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}})
		writeMarker(t, dir, "r1")
	}
	withConfig := func(line string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			viewerRun(t, dir)
			writeConfig(t, dir, "schemaVersion: 1\n"+line+"\n")
		}
	}
	put := func(name, data string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			viewerRun(t, dir)
			if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	link := func(name string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			viewerRun(t, dir)
			if err := os.WriteFile(filepath.Join(dir, "elsewhere"), []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("elsewhere", filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	tests := []tc{
		{name: "no --update", setup: viewerRun, args: []string{}, want: 2, stderrHas: []string{"error: lock needs --update\nhint: fastassert lock --update\n"}},
		{name: "extra argument", setup: viewerRun, args: []string{"--update", "x"}, want: 2},
		{name: "unknown flag", setup: viewerRun, args: []string{"--update", "--nope"}, want: 2},
		{name: "CI", setup: viewerRun, env: map[string]string{"CI": "true"}, want: 4,
			stderrHas: []string{"error: CI never writes the lockfile\n"}},
		{name: "missing marker", setup: func(t *testing.T, dir string) {
			writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}})
		}, want: 2, stderrHas: []string{"error: no .fastassert/run.json: run the test suite (its setup file writes the marker) before audit or lock --update\n"}},
		{name: "marker mismatch", setup: func(t *testing.T, dir string) {
			writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}})
			writeMarker(t, dir, "r9")
		}, want: 2, stderrHas: []string{`error: run ID "r1" does not match the run marker "r9"` + "\nhint: rerun the test suite\n"}},
		{name: "bad marker", setup: func(t *testing.T, dir string) {
			viewerRun(t, dir)
			if err := os.WriteFile(filepath.Join(dir, ".fastassert", "run.json"), []byte("nope"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: 2},
		{name: "no surface files", setup: func(t *testing.T, dir string) { writeMarker(t, dir, "r1") }, want: 2,
			stderrHas: []string{"no surface files"}},
		{name: "empty surface dir", setup: func(t *testing.T, dir string) {
			writeMarker(t, dir, "r1")
			if err := os.MkdirAll(filepath.Join(dir, ".fastassert", "surface"), 0o750); err != nil {
				t.Fatal(err)
			}
		}, want: 2, stderrHas: []string{"no surface files"}},
		{name: "bad surface file", setup: func(t *testing.T, dir string) {
			viewerRun(t, dir)
			if err := os.WriteFile(filepath.Join(dir, ".fastassert", "surface", "x.json"), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: 2},
		{name: "two runs", setup: func(t *testing.T, dir string) {
			viewerRun(t, dir)
			writeRun(t, dir, "r2", sf{role: "admin", tools: []any{tool("a", "")}})
		}, want: 2},
		{name: "roles a,A", setup: withConfig("roles: [viewer, Viewer]"), want: 2},
		{name: "roles duplicate", setup: withConfig("roles: [viewer, viewer]"), want: 2},
		{name: "roles invalid", setup: withConfig(`roles: ["viewer", "\x1b[31mx"]`), want: 2,
			stderrHas: []string{"roles[1]", "control or invisible character"}},
		{name: "roles empty item", setup: withConfig(`roles: ["viewer", ""]`), want: 2},
		{name: "roles miss the run's role", setup: withConfig("roles: [admin]"), want: 2},
		{name: "role set changed", setup: func(t *testing.T, dir string) {
			viewerRun(t, dir)
			var out, errb bytes.Buffer
			if code := run([]string{"lock", "--update"}, nil, &out, &errb, wd(dir), noEnv); code != 0 {
				t.Fatalf("seed: %s", errb.String())
			}
			writeRun(t, dir, "r1", sf{role: "admin", tools: []any{tool("b", "")}})
		}, want: 2, stderrHas: []string{"have no order"}},
		{name: "oversize .gitattributes", setup: put(".gitattributes", strings.Repeat("x", 1<<20+1)), want: 4},
		{name: "case-only lockfile", setup: put("FastAssert.lock", "{}"), want: 2, stderrHas: []string{`"FastAssert.lock"`}},
		{name: "lockfile is a directory", setup: func(t *testing.T, dir string) {
			viewerRun(t, dir)
			if err := os.Mkdir(filepath.Join(dir, "fastassert.lock"), 0o750); err != nil {
				t.Fatal(err)
			}
		}, want: 4},
		{name: "secret in server name", setup: func(t *testing.T, dir string) {
			writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")},
				server: &surface.Server{Name: "srv " + ghToken, Version: "1", ProtocolVersion: "1"}})
			writeMarker(t, dir, "r1")
		}, want: 4, stderrHas: []string{"server name", "github-token"}},
		{name: "secret in evidence key", setup: func(t *testing.T, dir string) {
			writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}, evidence: []surface.Evidence{{
				RuleID: surface.RuleToolNameInvalid, Kind: "tools", Key: "\x1b[31m:" + ghToken,
				Digest: "sha256:" + strings.Repeat("0", 64),
			}}})
			writeMarker(t, dir, "r1")
		}, want: 4, stderrHas: []string{"evidence", "github-token"}},
		{name: "secret in a prompt name", setup: func(t *testing.T, dir string) {
			writeRun(t, dir, "r1", sf{role: "viewer", prompts: []any{map[string]any{"name": "p\u202e" + ghToken}}})
			writeMarker(t, dir, "r1")
		}, want: 4, stderrHas: []string{"github-token"}},
		{name: "secret in a role name", setup: func(t *testing.T, dir string) {
			writeRun(t, dir, "r1", sf{role: ghToken, tools: []any{tool("a", "")}})
			writeMarker(t, dir, "r1")
		}, want: 4, stderrHas: []string{"a role name holds a known secret (github-token)", "(no override)"}},
		{name: "secret in a view name", setup: func(t *testing.T, dir string) {
			writeRun(t, dir, "r1", sf{role: "viewer", view: ghToken, tools: []any{tool("a", "")}})
			writeMarker(t, dir, "r1")
		}, want: 4, stderrHas: []string{`a view name of role "viewer" holds a known secret (github-token)`, "(no override)"}},
		{name: "secret in a protocolVersion", setup: func(t *testing.T, dir string) {
			writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")},
				server: &surface.Server{Name: "demo", Version: "1", ProtocolVersion: ghToken}})
			writeMarker(t, dir, "r1")
		}, want: 4, stderrHas: []string{"a server protocolVersion holds a known secret (github-token)", "(no override)"}},
		{name: "secret in a server name, in an error", setup: func(t *testing.T, dir string) {
			writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")},
				server: &surface.Server{Name: "srv " + ghToken, Version: "1", ProtocolVersion: "1"}})
			writeRun(t, dir, "r1", sf{role: "admin", tools: []any{tool("a", "")},
				server: &surface.Server{Name: "other", Version: "1", ProtocolVersion: "1"}})
			writeMarker(t, dir, "r1")
		}, want: 2, stderrHas: []string{"different servers", "<redacted:github-token>"}},
		{name: "secret in an invalid tool name, in an error", setup: func(t *testing.T, dir string) {
			writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("zz", "")}})
			writeMarker(t, dir, "r1")
			p := filepath.Join(dir, ".fastassert", "surface", "viewer.json")
			b := strings.Replace(readFile(t, p), `"name": "zz"`, `"name": "zz `+ghToken+`"`, 1)
			if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: 2, stderrHas: []string{"<redacted:github-token>"}},
		{name: "secret in a marker run ID", setup: func(t *testing.T, dir string) {
			writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}})
			writeMarker(t, dir, ghToken)
		}, want: 2, stderrHas: []string{`the run marker "<redacted:github-token>"`}},
		{name: "secret in a schema key", setup: func(t *testing.T, dir string) {
			writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{map[string]any{"name": "a", "inputSchema": map[string]any{
				"type": "object", "properties": map[string]any{ghToken: map[string]any{"type": "string"}}}}}})
			writeMarker(t, dir, "r1")
		}, want: 4, stderrHas: []string{`"/inputSchema/properties"`, "github-token"}},
	}
	if runtime.GOOS != "windows" {
		tests = append(tests,
			tc{name: "symlinked lockfile", setup: link("fastassert.lock"), want: 4},
			tc{name: "symlinked .gitignore", setup: link(".gitignore"), want: 4},
		)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.setup(t, dir)
			before, _ := os.ReadFile(filepath.Join(dir, "fastassert.lock")) //nolint:gosec // test temp dir
			args := tt.args
			if args == nil {
				args = []string{"--update"}
			}
			code, stdout, stderr := lockIn(t, dir, envOf(tt.env), args...)
			if code != tt.want {
				t.Errorf("exit = %d, want %d; stderr %q", code, tt.want, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty on a refusal", stdout)
			}
			for _, s := range tt.stderrHas {
				if !strings.Contains(stderr, s) {
					t.Errorf("stderr = %q, want it to contain %q", stderr, s)
				}
			}
			after, _ := os.ReadFile(filepath.Join(dir, "fastassert.lock")) //nolint:gosec // test temp dir
			if !bytes.Equal(before, after) {
				t.Error("a refused run changed fastassert.lock")
			}
			if b, err := os.ReadFile(filepath.Join(dir, "elsewhere")); err == nil && string(b) != "keep" { //nolint:gosec // test temp dir
				t.Error("a symlink target was written")
			}
		})
	}
}

func TestLockUpdateExampleKey(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("s3", "e.g. AKIA"+"IOSFODNN7EXAMPLE")}})
	writeMarker(t, dir, "r1")
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
}

func TestLockUpdateMethod(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", method: surface.MethodDump, tools: []any{tool("a", "")}})
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("dump without a marker: exit %d stderr %q", code, stderr)
	}
}

func TestLockUpdateRecoversConflict(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}})
	writeMarker(t, dir, "r1")
	conflicted := "{\n<<<<<<< ours\n  \"x\": 1\n=======\n  \"x\": 2\n>>>>>>> theirs\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "fastassert.lock"), []byte(conflicted), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := lockIn(t, dir, noEnv, "--update")
	if code != 0 {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	if !strings.HasPrefix(stderr, "note: existing fastassert.lock is unreadable (") ||
		!strings.HasSuffix(stderr, "); rewriting from this run\n") {
		t.Errorf("stderr = %q, want the unreadable warning", stderr)
	}
	if !strings.Contains(stdout, "tool-added 1\n") {
		t.Errorf("stdout = %q", stdout)
	}
	if _, err := lock.Read([]byte(readFile(t, filepath.Join(dir, "fastassert.lock")))); err != nil {
		t.Fatalf("rewritten lockfile does not Read: %v", err)
	}
}

func TestLockUpdateWriteFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permissions")
	}
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}})
	writeMarker(t, dir, "r1")
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // test temp dir
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // test temp dir
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 3 {
		t.Fatalf("exit %d stderr %q, want 3", code, stderr)
	}
}

func TestLockUpdateNoWorkdir(t *testing.T) {
	noWd := func() (string, error) { return "", os.ErrNotExist }
	var out, errb bytes.Buffer
	if code := run([]string{"lock", "--update"}, nil, &out, &errb, noWd, noEnv); code != 3 {
		t.Fatalf("exit %d stderr %q", code, errb.String())
	}
}

// An ESC or bidi control in an entry key does not stop the redaction of its description: the
// value is marked and the lockfile is written (cli#39 replaced the refusal and its override).
func TestLockUpdateEscapedKey(t *testing.T) {
	dir := t.TempDir()
	name := "p\x1b[31m\u202e"
	writeRun(t, dir, "r1", sf{role: "viewer", prompts: []any{map[string]any{"name": name, "description": ghToken}}})
	writeMarker(t, dir, "r1")
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	if b := readFile(t, lockPath(dir)); strings.Contains(b, ghToken) {
		t.Error("the lockfile holds the token")
	}
}

// TestLockEvidenceKeyCutInToken (security N1): an evidence key cut at surface.MaxEvidenceKey
// that ends in what is left of a token is refused, with no override, and never printed.
func TestLockEvidenceKeyCutInToken(t *testing.T) {
	full := strings.Repeat("k", 240) + ":" + ghToken
	key := full[:surface.MaxEvidenceKey] // the cut falls inside the token
	run1 := func(t *testing.T, key string) (string, int, string) {
		dir := t.TempDir()
		writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}, evidence: []surface.Evidence{{
			RuleID: surface.RuleToolNameInvalid, Kind: "tools", Key: key,
			Digest: "sha256:" + strings.Repeat("0", 64),
		}}})
		writeMarker(t, dir, "r1")
		code, _, stderr := lockIn(t, dir, noEnv, "--update")
		return dir, code, stderr
	}
	dir, code, stderr := run1(t, key)
	if code != 4 || !strings.Contains(stderr, "(no override)") || !strings.Contains(stderr, "evidence") {
		t.Fatalf("cut token: exit %d stderr %q", code, stderr)
	}
	if strings.Contains(stderr, key[241:]) {
		t.Fatalf("stderr prints the cut token: %q", stderr)
	}
	if _, err := os.Lstat(filepath.Join(dir, "fastassert.lock")); err == nil {
		t.Fatal("fastassert.lock written")
	}
	// A 256-byte key of the old form is refused for every rule, as before cli#128 (a hand-made
	// run file need not hold the entry the record names).
	for _, ev := range []surface.Evidence{
		{RuleID: surface.RuleDescriptionTruncated, Kind: "prompts", Key: key, Digest: "sha256:" + strings.Repeat("0", 64)},
		{RuleID: surface.RulePaginationUnbounded, Kind: "resources", Key: key},
	} {
		d := t.TempDir()
		writeRun(t, d, "r1", sf{role: "viewer", tools: []any{tool("a", "")}, evidence: []surface.Evidence{ev}})
		writeMarker(t, d, "r1")
		if code, _, stderr := lockIn(t, d, noEnv, "--update"); code != 4 {
			t.Errorf("%s with a cut key: exit %d stderr %q, want 4", ev.RuleID, code, stderr)
		}
	}
	// An OpenAI key's length varies, so in a 256-byte key of the old form one can start more than
	// 100 bytes before the cut (cli#128). Here it starts 112 bytes back and its
	// second run keeps 19 bytes, under its minimum, so no whole token is left.
	long, _ := openaiName(strings.Repeat("k", 143) + " ")
	if _, code, stderr := run1(t, long[:surface.MaxEvidenceKey]); code != 4 {
		t.Errorf("old-form key cut in an OpenAI key starting 112 bytes back: exit %d stderr %q, want 4", code, stderr)
	}
	// A mapped key (cli#128) whose kept part ends in a cut token is refused unless it names an
	// entry of the file, whose whole key the entry check sees: a hand-made run file can put one
	// on any rule (cli#128).
	cut, _ := openaiName(strings.Repeat("k", 76) + " ")
	mapped := surface.EvidenceKey(cut)
	for _, ev := range []surface.Evidence{
		{RuleID: surface.RuleDescriptionTruncated, Kind: "prompts", Key: mapped, Digest: "sha256:" + strings.Repeat("0", 64)},
		{RuleID: surface.RulePaginationUnbounded, Kind: "resources", Key: mapped},
	} {
		d := t.TempDir()
		writeRun(t, d, "r1", sf{role: "viewer", tools: []any{tool("a", "")}, evidence: []surface.Evidence{ev}})
		writeMarker(t, d, "r1")
		if code, _, stderr := lockIn(t, d, noEnv, "--update"); code != 4 {
			t.Errorf("%s with a mapped cut key and no entry: exit %d stderr %q, want 4", ev.RuleID, code, stderr)
		}
	}
	// The same length with no token prefix, and a shorter key with one, are written.
	if _, code, stderr := run1(t, strings.Repeat("k", surface.MaxEvidenceKey)); code != 0 {
		t.Fatalf("plain key at the limit: exit %d stderr %q", code, stderr)
	}
	if _, code, stderr := run1(t, key[:surface.MaxEvidenceKey-1]); code != 0 {
		t.Fatalf("key under the limit: exit %d stderr %q", code, stderr)
	}
}

// TestLockRolesConfigSecret: a role named only in fastassert.yaml reaches the lockfile, so it is checked
// like a role of the run.
func TestLockRolesConfigSecret(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}})
	writeMarker(t, dir, "r1")
	writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer, "+ghToken+"]\n")
	code, _, stderr := lockIn(t, dir, noEnv, "--update")
	if code != 4 || strings.Contains(stderr, ghToken) || !strings.Contains(stderr, "github-token") {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
}

// TestUpdateFailure: a lockfile over the size cap is exit 4; a role-list error is
// exit 2 and never mentions the removed flag.
func TestUpdateFailure(t *testing.T) {
	var b bytes.Buffer
	if code := updateFailure(&b, fmt.Errorf("%w: big", lock.ErrTooLarge)); code != 4 || strings.Contains(b.String(), "--roles") {
		t.Fatalf("too large: %d %q", code, b.String())
	}
	b.Reset()
	_, _, err := lock.Update(nil, &surface.Set{Method: surface.MethodTest}, []string{"a", "a"})
	if code := updateFailure(&b, err); code != 2 || strings.Contains(b.String(), "--roles") {
		t.Fatalf("role list: %d %q", code, b.String())
	}
}

// TestLockEvidenceKeyCutAfterEscape (cli#72 A1): a key cut at the limit right after a percent or
// pointer escape and a token prefix is refused like any other cut token.
func TestLockEvidenceKeyCutAfterEscape(t *testing.T) {
	for _, tail := range []string{"%2Fgh" + "p_", "~1gh" + "p_", `\ngh` + "p_", `\u200bgh` + "p_"} {
		key := strings.Repeat("k", surface.MaxEvidenceKey-len(tail)) + tail
		dir := t.TempDir()
		writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}, evidence: []surface.Evidence{{
			RuleID: surface.RuleToolNameInvalid, Kind: "tools", Key: key,
			Digest: "sha256:" + strings.Repeat("0", 64),
		}}})
		writeMarker(t, dir, "r1")
		if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 4 || !strings.Contains(stderr, "(no override)") {
			t.Errorf("key ending %q: exit %d stderr %q", tail, code, stderr)
		}
	}
}

// A whole token after a percent or pointer escape in an identity field (a property key, a prompt
// name) is refused like any other token there, never written raw (cli#72 review). So is one
// after a Go escape written out (a literal backslash-n), which Mark hides in values (cli#72
// security review: k\n<token> was written raw).
func TestLockIdentityTokenAfterEscape(t *testing.T) {
	tok := "gh" + "p_" + strings.Repeat("a1B2", 9)
	for _, pre := range []string{"%3D", "~1", "~01", `\n`, `\x00`, `\u200b`} {
		for name, f := range map[string]sf{
			"property key": {role: "viewer", tools: []any{map[string]any{"name": "a", "inputSchema": map[string]any{
				"type": "object", "properties": map[string]any{"k" + pre + tok: map[string]any{"type": "string"}}}}}},
			"prompt name": {role: "viewer", tools: []any{tool("a", "")}, prompts: []any{map[string]any{"name": "p" + pre + tok}}},
		} {
			dir := t.TempDir()
			writeRun(t, dir, "r1", f)
			writeMarker(t, dir, "r1")
			if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 4 {
				t.Errorf("%s after %q: exit %d stderr %q, want 4", name, pre, code, stderr)
			}
			noLock(t, dir)
		}
	}
}
