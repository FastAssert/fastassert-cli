package main

import (
	"os"
	"runtime/debug"
	"strings"
	"testing"
)

// cli#84: the audit says what it audited and what the config only declares. The status line
// stays as it is (the stderr contract of cli#72 pins it), after the verdict line (cli#102); the
// lines come right after it.
func TestAuditHeaderLines(t *testing.T) {
	three := sf{role: "viewer", tools: []any{tool("a", ""), tool("b", ""), tool("c", "")}}
	t.Run("local", func(t *testing.T) {
		dir := t.TempDir()
		seedLock(t, dir, three)
		newRun(t, dir, three)
		_, stdout, _ := auditIn(t, dir, noEnv)
		lines := strings.Split(stdout, "\n")
		if lines[0] != "PASS: fastassert.lock match; no finding at or above high" || lines[1] != "fastassert.lock: match" ||
			lines[2] != "audited: working tree, 1 role, 3 tools, fastassert dev" {
			t.Errorf("stdout %q, want the verdict, the status line, then the audited line", stdout)
		}
	})
	t.Run("plurals and distinct names", func(t *testing.T) {
		dir := t.TempDir()
		files := []sf{{role: "viewer", tools: []any{tool("a", "")}}, {role: "admin", tools: []any{tool("a", ""), tool("b", "")}}}
		writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer, admin]\n")
		seedLock(t, dir, files...)
		newRun(t, dir, files...)
		if _, stdout, _ := auditIn(t, dir, noEnv); !strings.Contains(stdout, "\naudited: working tree, 2 roles, 3 tools, fastassert dev\n") {
			t.Errorf("stdout %q", stdout)
		}
		one := sf{role: "viewer", tools: []any{tool("a", "")}}
		dir = t.TempDir()
		seedLock(t, dir, one)
		newRun(t, dir, one)
		if _, stdout, _ := auditIn(t, dir, noEnv); !strings.Contains(stdout, "audited: working tree, 1 role, 1 tool, fastassert dev\n") {
			t.Errorf("stdout %q", stdout)
		}
	})
	t.Run("scope counts only its role", func(t *testing.T) {
		dir := t.TempDir()
		files := []sf{{role: "viewer", tools: []any{tool("a", "")}}, {role: "admin", tools: []any{tool("a", ""), tool("b", "")}}}
		writeConfig(t, dir, "schemaVersion: 1\nroles: [viewer, admin]\n")
		seedLock(t, dir, files...)
		newRun(t, dir, files...)
		if _, stdout, _ := auditIn(t, dir, noEnv, "--role", "admin"); !strings.Contains(stdout, "audited: working tree, 1 role, 2 tools, fastassert dev\n") {
			t.Errorf("stdout %q", stdout)
		}
	})
	t.Run("discovery all-enabled is declared, not verified", func(t *testing.T) {
		dir := t.TempDir()
		writeConfig(t, dir, "schemaVersion: 1\ndiscovery: all-enabled\n")
		seedLock(t, dir, three)
		newRun(t, dir, three)
		_, stdout, _ := auditIn(t, dir, noEnv)
		lines := strings.Split(stdout, "\n")
		if lines[0] != "PASS: fastassert.lock match; no finding at or above high" || lines[1] != "fastassert.lock: match" ||
			lines[3] != "discovery: all-enabled (declared by config, not verified)" {
			t.Errorf("stdout %q", stdout)
		}
	})
	t.Run("no verdict, no audited line", func(t *testing.T) {
		code, stdout, stderr := auditIn(t, t.TempDir(), noEnv)
		if code < 2 || strings.Contains(stdout+stderr, "audited:") {
			t.Errorf("exit %d stdout %q stderr %q", code, stdout, stderr)
		}
	})
	for _, f := range docFormats {
		t.Run(f+" keeps stdout a document and puts the lines on stderr", func(t *testing.T) {
			dir := t.TempDir()
			writeConfig(t, dir, "schemaVersion: 1\ndiscovery: all-enabled\n")
			seedLock(t, dir, three)
			newRun(t, dir, three)
			_, stdout, stderr := auditIn(t, dir, noEnv, "-f", f)
			if strings.Contains(stdout, "audited:") || strings.Contains(stdout, "discovery: all-enabled (declared") ||
				!strings.HasPrefix(stderr, "PASS: fastassert.lock match; no finding at or above high\nfastassert.lock: match\naudited: working tree, 1 role, 3 tools, fastassert dev\ndiscovery: all-enabled (declared by config, not verified)\n") {
				t.Errorf("stdout %q stderr %q", stdout, stderr)
			}
		})
	}
	t.Run("CI without --base says working tree", func(t *testing.T) {
		dir := t.TempDir()
		seedLock(t, dir, three)
		newRun(t, dir, three)
		_, stdout, _ := auditIn(t, dir, envOf(map[string]string{"CI": "true"}), "--role", "viewer")
		if !strings.Contains(stdout, "\naudited: working tree, 1 role, 3 tools, fastassert dev\n") {
			t.Errorf("stdout %q", stdout)
		}
	})
	t.Run("a tool shared by two views counts once per view", func(t *testing.T) {
		dir := t.TempDir()
		files := []sf{{role: "viewer", tools: []any{tool("a", ""), tool("b", "")}}, {role: "viewer", view: "extra", tools: []any{tool("a", "")}}}
		seedLock(t, dir, files...)
		newRun(t, dir, files...)
		if _, stdout, _ := auditIn(t, dir, noEnv); !strings.Contains(stdout, "\naudited: working tree, 1 role, 3 tools, fastassert dev\n") {
			t.Errorf("stdout %q", stdout)
		}
	})
}

// A run the gate refused audited nothing: neither the audited line nor the config claim prints,
// in any format (cli#84, A3).
func TestAuditHeaderRefusedRun(t *testing.T) {
	cfg := "schemaVersion: 1\ndiscovery: all-enabled\n"
	for _, f := range []string{"text", "json", "sarif"} {
		check := func(t *testing.T, code, want int, status, stdout, stderr string) {
			t.Helper()
			if code != want || !strings.Contains(stdout+stderr, "fastassert.lock: "+status+"\n") {
				t.Errorf("exit %d (want %d) stdout %q stderr %q", code, want, stdout, stderr)
			}
			if strings.Contains(stdout+stderr, "audited:") || strings.Contains(stdout+stderr, "discovery:") {
				t.Errorf("a refused run printed a header: stdout %q stderr %q", stdout, stderr)
			}
		}
		t.Run(f+" unreadable local lockfile", func(t *testing.T) {
			dir := t.TempDir()
			writeConfig(t, dir, cfg)
			newRun(t, dir, sf{role: "viewer", tools: []any{tool("a", "")}})
			if err := os.WriteFile(lockPath(dir), []byte("<<<<<<< ours\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			code, stdout, stderr := auditIn(t, dir, noEnv, "-f", f)
			check(t, code, 2, "unreadable", stdout, stderr)
		})
		t.Run(f+" CI lockfile deleted in HEAD", func(t *testing.T) {
			lockA := lockOf(t, "", sf{role: "viewer", tools: []any{tool("a", "")}})
			code, stdout, stderr := runCICase(t, ciCase{
				base: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": yamlOf(cfg)},
				head: map[string]gitEntry{"README": yamlOf("x"), "fastassert.yaml": yamlOf(cfg)},
				run:  []sf{{role: "viewer", tools: []any{tool("a", "")}}}, args: []string{"--ci", "--base", "BASE", "-f", f},
			})
			check(t, code, 4, "lockfile-deleted", stdout, stderr)
		})
	}
}

func TestFormatVersion(t *testing.T) {
	rev := func(r, mod string) []debug.BuildSetting {
		return []debug.BuildSetting{{Key: "vcs.revision", Value: r}, {Key: "vcs.modified", Value: mod}}
	}
	long := "abcdef0123456789abcdef0123456789abcdef01"
	for _, c := range []struct {
		name, v string
		s       []debug.BuildSetting
		want    string
	}{
		{"release", "0.1.0", rev(long, "true"), "0.1.0"},
		{"dev modified", "dev", rev(long, "true"), "dev (abcdef012345, modified)"},
		{"dev clean", "dev", rev(long, "false"), "dev (abcdef012345)"},
		{"dev without vcs", "dev", nil, "dev"},
		{"short revision is kept whole", "dev", rev("abc", "false"), "dev (abc)"},
	} {
		if got := formatVersion(c.v, c.s); got != c.want {
			t.Errorf("%s: formatVersion = %q, want %q", c.name, got, c.want)
		}
	}
}
