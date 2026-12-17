package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/gitread"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// gitEntry is one root entry of a test commit: a git mode and the blob content. Mode 120000
// makes a symlink whose target is content.
type gitEntry struct{ mode, content string }

// fixtureEnv is the environment for the test's own git calls, which build the fixtures.
func fixtureEnv() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_AUTHOR_DATE=2026-01-01T00:00:00Z",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z",
	}
}

// fixtureGit runs the system git against the bare repo with stdin and returns its trimmed stdout.
func fixtureGit(t *testing.T, repo, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"--git-dir=" + repo}, args...)...) //nolint:gosec // test fixture: system git on a temp bare repo
	cmd.Env = fixtureEnv()
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

// bareRepo makes an empty bare repository in a temporary directory.
func bareRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	repo := filepath.Join(t.TempDir(), "repo.git")
	cmd := exec.Command("git", "init", "-q", "--bare", repo) //nolint:gosec // test fixture: temp dir
	cmd.Env = fixtureEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	return repo
}

// commitTree writes files as the root tree of a new commit with the given parents, moves HEAD
// to it and returns its SHA.
func commitTree(t *testing.T, repo string, files map[string]gitEntry, parents ...string) string {
	t.Helper()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var tree strings.Builder
	for _, n := range names {
		e := files[n]
		blob := fixtureGit(t, repo, e.content, "hash-object", "-w", "--stdin")
		tree.WriteString(e.mode + " blob " + blob + "\t" + n + "\n")
	}
	treeID := fixtureGit(t, repo, tree.String(), "mktree")
	args := []string{"commit-tree", treeID, "-m", "c"}
	for _, p := range parents {
		args = append(args, "-p", p)
	}
	sha := fixtureGit(t, repo, "", args...)
	fixtureGit(t, repo, "", "update-ref", "HEAD", sha)
	return sha
}

// lockOf returns the bytes lock --update writes for a run of files (cfg, when non-empty, is the
// fastassert.yaml that orders the roles).
func lockOf(t *testing.T, cfg string, files ...sf) gitEntry {
	t.Helper()
	dir := t.TempDir()
	if cfg != "" {
		writeConfig(t, dir, cfg)
	}
	seedLock(t, dir, files...)
	return gitEntry{"100644", readFile(t, lockPath(dir))}
}

func yamlOf(body string) gitEntry   { return gitEntry{"100644", body} }
func linkTo(target string) gitEntry { return gitEntry{"120000", target} }

// useReader makes audit read git through r for the rest of the test.
func useReader(t *testing.T, r func(workdir string) *gitread.Reader) {
	t.Helper()
	old := newGitReader
	newGitReader = r
	t.Cleanup(func() { newGitReader = old })
}

// fakeGit installs a git that records each call to a log and fails, and returns the log path.
func fakeGit(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake git is a shell script")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	script := filepath.Join(dir, "git")
	body := "#!/bin/sh\necho \"$@\" >> '" + log + "'\nexit 1\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil { //nolint:gosec // test fixture: an executable script
		t.Fatal(err)
	}
	useReader(t, func(workdir string) *gitread.Reader { return &gitread.Reader{Git: script, Dir: workdir} })
	return log
}

// listing describes every file under dir: its path, mode and content digest.
func listing(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		b.WriteString(rel + " " + info.Mode().String())
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(p) //nolint:gosec // test temp dir
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			b.WriteString(" " + hex.EncodeToString(sum[:]))
		}
		b.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

const twoRoles = "schemaVersion: 1\nroles: [viewer, admin]\n"

// ciCase is one CI scenario: the base and HEAD trees (HEAD is a child of the base unless
// orphan), the surface of the run, and the flags, where "BASE" stands for the base commit.
type ciCase struct {
	name        string
	base, head  map[string]gitEntry
	orphan      bool
	run         []sf
	args        []string
	env         func(string) string
	reader      string // "" the bare repo, "subdir" it with the work tree one level up, "none" the real -C reader, "fake" a recording fake git
	want        int
	status      string
	verdict     string // line 1 when status is set: the verdict (cli#102)
	stdoutHas   []string
	stdoutLacks []string // stdout substrings that must not appear
	stderrHas   []string
	inOrder     []string // stdout substrings that must appear in this order
}

func ciCases(t *testing.T) []ciCase {
	viewerA := sf{role: "viewer", tools: []any{tool("a", "")}}
	adminB := sf{role: "admin", tools: []any{tool("b", "")}}
	cosmetic := sf{role: "viewer", tools: []any{map[string]any{"name": "a", "inputSchema": map[string]any{"type": []any{"object"}}}}}
	lockA := lockOf(t, "", viewerA)
	lockTwo := lockOf(t, twoRoles, viewerA, adminB)
	other := sf{role: "other", tools: []any{tool("o", "")}}
	lockOther := lockOf(t, "", other)
	lockTwoViews := lockOf(t, "", viewerA, sf{role: "viewer", view: "extra", tools: []any{tool("x", "")}})
	gate := []string{"--ci", "--base", "BASE"}
	failOn := func(level, extra string) gitEntry {
		return yamlOf("schemaVersion: 1\n" + extra + "ci:\n  failOn: " + level + "\n")
	}
	return []ciCase{
		{name: "1 match", base: map[string]gitEntry{"fastassert.lock": lockA}, head: map[string]gitEntry{"fastassert.lock": lockA},
			run: []sf{viewerA}, args: gate, want: 0, status: "match", verdict: "PASS: fastassert.lock match; no finding at or above high"},
		{name: "2 lockfile deleted", base: map[string]gitEntry{"fastassert.lock": lockA}, head: map[string]gitEntry{"README": yamlOf("x")},
			run: []sf{{role: "viewer", tools: []any{tool("a", ""), tool("b", "")}}}, args: gate, want: 4, status: "lockfile-deleted", verdict: "ERROR: fastassert.lock lockfile-deleted (exit 4)"},
		{name: "2 lockfile deleted with --init", base: map[string]gitEntry{"fastassert.lock": lockA}, head: map[string]gitEntry{"README": yamlOf("x")},
			run: []sf{{role: "viewer", tools: []any{tool("a", ""), tool("b", "")}}}, args: append(gate, "--init"), want: 4, status: "lockfile-deleted", verdict: "ERROR: fastassert.lock lockfile-deleted (exit 4)"},
		{name: "3 HEAD lockfile is a symlink", base: map[string]gitEntry{"fastassert.lock": lockA}, head: map[string]gitEntry{"fastassert.lock": linkTo("x")},
			run: []sf{viewerA}, args: gate, want: 4, status: "unreadable", verdict: "ERROR: fastassert.lock unreadable (exit 4)"},
		{name: "3b HEAD lockfile does not parse", base: map[string]gitEntry{"fastassert.lock": lockA}, head: map[string]gitEntry{"fastassert.lock": yamlOf("<<<<<<< ours\n")},
			run: []sf{viewerA}, args: gate, want: 4, status: "unreadable", verdict: "ERROR: fastassert.lock unreadable (exit 4)"},
		{name: "3c HEAD lockfile from a newer fastassert", base: map[string]gitEntry{"fastassert.lock": lockA},
			head: map[string]gitEntry{"fastassert.lock": {"100644", strings.Replace(lockA.content, `"schemaVersion": 1,`, `"schemaVersion": 2,`+"\n  \"instructions\": [],", 1)}},
			run:  []sf{viewerA}, args: gate, want: 4, status: "unreadable", verdict: "ERROR: fastassert.lock unreadable (exit 4)", stdoutHas: []string{"upgrade fastassert"}, stdoutLacks: []string{"lock --update"}},
		{name: "3d base lockfile from a newer fastassert", head: map[string]gitEntry{"fastassert.lock": lockA},
			base: map[string]gitEntry{"fastassert.lock": {"100644", strings.Replace(lockA.content, `"schemaVersion": 1,`, `"schemaVersion": 2,`+"\n  \"instructions\": [],", 1)}},
			run:  []sf{viewerA}, args: gate, want: 4, status: "unreadable", verdict: "ERROR: fastassert.lock unreadable (exit 4)", stdoutHas: []string{"base fastassert.lock was written by a newer fastassert"}},
		{name: "4 no lockfile anywhere", base: map[string]gitEntry{"README": yamlOf("x")}, head: map[string]gitEntry{"README": yamlOf("y")},
			run: []sf{viewerA}, args: gate, want: 1, status: "changed", verdict: "FAIL: fastassert.lock changed (2 failing changes); no finding at or above high", stdoutHas: []string{"pass --init"}},
		{name: "4 no lockfile anywhere with --init", base: map[string]gitEntry{"README": yamlOf("x")}, head: map[string]gitEntry{"README": yamlOf("y")},
			run: []sf{viewerA}, args: append(gate, "--init"), want: 0, status: "init", verdict: "PASS: fastassert.lock init; no finding at or above high"},
		{name: "5 failOn raised, no approvers",
			base: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": failOn("high", "")},
			head: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": failOn("critical", "")},
			run:  []sf{cosmetic}, args: gate, want: 0, status: "refresh-needed", verdict: "PASS: fastassert.lock refresh-needed; no finding at or above high",
			inOrder: []string{"fastassert.lock: refresh-needed\n", "GATE.config-loosened high: \"ci.failOn\" \"high\" -> \"critical\"\n",
				"\nchanges not failing: 1; fastassert lock --update refreshes them\n  viewer: 1 changed\n    changed a: inputSchema (cosmetic)\n"}},
		{name: "5 failOn raised, base approvers",
			base: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": failOn("high", "approvers: [alice]\n")},
			head: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": failOn("critical", "approvers: [alice]\n")},
			run:  []sf{viewerA}, args: gate, want: 1, status: "changed", verdict: "FAIL: fastassert.lock changed (loosening needs approval); no finding at or above high",
			inOrder: []string{"GATE.config-loosened high: \"ci.failOn\"", "  loosening needs approval"}},
		{name: "5 failOn lowered",
			base: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": failOn("high", "approvers: [alice]\n")},
			head: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": failOn("medium", "approvers: [alice]\n")},
			run:  []sf{cosmetic}, args: gate, want: 0, status: "refresh-needed", verdict: "PASS: fastassert.lock refresh-needed; no finding at or above high",
			inOrder: []string{"config info: \"ci.failOn\" \"high\" -> \"medium\"\n", "\n    changed a: inputSchema (cosmetic)\n"}},
		{name: "6 volatileTools added with the tool",
			base: map[string]gitEntry{"fastassert.lock": lockA},
			head: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": yamlOf("schemaVersion: 1\nvolatileTools: [new_tool]\n")},
			run:  []sf{{role: "viewer", tools: []any{tool("a", ""), tool("new_tool", "")}}}, args: gate, want: 1, status: "changed", verdict: "FAIL: fastassert.lock changed (1 failing change); no finding at or above high",
			inOrder: []string{"GATE.config-loosened high: \"volatileTools\" \"new_tool\" \"\" -> \"new_tool\"\n", "\n    added new_tool\n"}},
		{name: "7 --role with --base on a two-role base",
			base: map[string]gitEntry{"fastassert.lock": lockTwo}, head: map[string]gitEntry{"fastassert.lock": lockTwo},
			run: []sf{viewerA, adminB}, args: append(gate, "--role", "viewer"), want: 4, status: "scoped-in-ci", verdict: "ERROR: fastassert.lock scoped-in-ci (exit 4)"},
		{name: "8 base lockfile is a symlink, --role",
			base: map[string]gitEntry{"fastassert.lock": linkTo("x")}, head: map[string]gitEntry{"fastassert.lock": lockA},
			run: []sf{viewerA}, args: append(gate, "--role", "viewer"), want: 4, status: "scoped-in-ci", verdict: "ERROR: fastassert.lock scoped-in-ci (exit 4)"},
		{name: "9 gate without --base", run: []sf{viewerA}, args: []string{"--ci"}, reader: "fake", want: 2, stderrHas: []string{"--base"}},
		{name: "9 gate without --base, CI set", run: []sf{viewerA}, env: envOf(map[string]string{"CI": "true"}), reader: "fake", want: 2, stderrHas: []string{"--base"}},
		{name: "10 option-like --base", run: []sf{viewerA}, args: []string{"--ci", "--base=-x"}, reader: "fake", want: 2, stderrHas: []string{"--base"}},
		{name: "10 all-zero --base", run: []sf{viewerA}, args: []string{"--ci", "--base=0000000000000000000000000000000000000000"}, reader: "fake", want: 4, stderrHas: []string{"all zeros"}},
		{name: "11 base not an ancestor", orphan: true, // a different tree, so a different root commit
			base: map[string]gitEntry{"fastassert.lock": lockA}, head: map[string]gitEntry{"fastassert.lock": lockA, "README": yamlOf("x")},
			run: []sf{viewerA}, args: gate, want: 4, stderrHas: []string{"--base", "is not an ancestor of HEAD", "too shallow", "fetch-depth: 2"}},
		{name: "11b base not in the clone",
			base: map[string]gitEntry{"fastassert.lock": lockA}, head: map[string]gitEntry{"fastassert.lock": lockA},
			run: []sf{viewerA}, args: []string{"--ci", "--base", strings.Repeat("ab", 20)}, want: 3,
			stderrHas: []string{"not in this clone", "fetch"}},
		{name: "12 HEAD config is a symlink",
			base: map[string]gitEntry{"fastassert.lock": lockA}, head: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": linkTo("x")},
			run: []sf{viewerA}, args: gate, want: 4, stderrHas: []string{"fastassert.yaml"}},
		{name: "12 HEAD config is invalid YAML",
			base: map[string]gitEntry{"fastassert.lock": lockA}, head: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": yamlOf("a: [\n")},
			run: []sf{viewerA}, args: gate, want: 2},
		{name: "12b base config is invalid YAML",
			base: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": yamlOf("schemaVersion: 2\n")}, head: map[string]gitEntry{"fastassert.lock": lockA},
			run: []sf{viewerA}, args: gate, want: 2},
		{name: "13 CI helper flow without --base", run: []sf{viewerA}, args: []string{"--ci", "--role", "viewer"}, reader: "fake",
			want: 1, status: "changed", verdict: "FAIL: fastassert.lock changed (2 failing changes); rules not run", stdoutHas: []string{"--init"}},
		{name: "14 no repository", run: []sf{viewerA}, args: []string{"--ci", "--base", "main"}, reader: "none",
			want: 3, stderrHas: []string{"not a git repository"}},
		{name: "15 role removed against the base",
			base: map[string]gitEntry{"fastassert.lock": lockTwo}, head: map[string]gitEntry{"fastassert.lock": lockA},
			run: []sf{viewerA}, args: gate, want: 1, status: "changed", verdict: "FAIL: fastassert.lock changed (removed from the base); 1 finding at or above high",
			stdoutHas: []string{"\n  MCP02.roles.role-removed: A role in the base fastassert.lock is missing from this change's fastassert.lock\n    admin  fastassert.lock:4\n"}, stdoutLacks: []string{"role \"admin\" is in the base fastassert.lock and was removed"}},
		{name: "12c base config is a symlink",
			base: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": linkTo("x")}, head: map[string]gitEntry{"fastassert.lock": lockA},
			run: []sf{viewerA}, args: gate, want: 4, stderrHas: []string{"fastassert.yaml"}},
		{name: "14b workdir below the repository root", reader: "subdir",
			base: map[string]gitEntry{"fastassert.lock": lockA}, head: map[string]gitEntry{"fastassert.lock": lockA},
			run: []sf{viewerA}, args: gate, want: 2, stderrHas: []string{"repository root"}},
		{name: "17 helper flow drops the scoped role from HEAD's lockfile",
			base: map[string]gitEntry{"fastassert.lock": lockA}, head: map[string]gitEntry{"fastassert.lock": lockOther},
			run: []sf{other}, args: append(gate, "--role", "viewer"), want: 1, status: "changed", verdict: "FAIL: fastassert.lock changed (removed from the base); 1 finding at or above high",
			stdoutHas: []string{"\n  MCP02.roles.role-removed: A role in the base fastassert.lock is missing from this change's fastassert.lock\n    viewer  fastassert.lock:4\n"}, stdoutLacks: []string{"role \"viewer\" is in the base fastassert.lock and was removed"}},
		{name: "18 view removed against the base",
			base: map[string]gitEntry{"fastassert.lock": lockTwoViews}, head: map[string]gitEntry{"fastassert.lock": lockA},
			run: []sf{viewerA}, args: gate, want: 1, status: "changed", verdict: "FAIL: fastassert.lock changed (removed from the base); no finding at or above high",
			stdoutHas: []string{"\n  view \"extra\" of role \"viewer\" is in the base fastassert.lock and was removed\n"}},
		{name: "19 base lockfile unreadable: removals not checked",
			base: map[string]gitEntry{"fastassert.lock": yamlOf("<<<<<<< ours\n")}, head: map[string]gitEntry{"fastassert.lock": lockA},
			run: []sf{viewerA}, args: gate, want: 0, status: "match", verdict: "PASS: fastassert.lock match; no finding at or above high",
			stdoutHas: []string{"\n  base fastassert.lock is unreadable; role and view removal were not checked\n"}},
		{name: "20 Gate 4 with a scoped role removal stays 4",
			base: map[string]gitEntry{"fastassert.lock": lockTwo}, head: map[string]gitEntry{"fastassert.lock": lockA},
			run: []sf{viewerA}, args: append(gate, "--role", "admin"), want: 4, status: "scoped-in-ci", verdict: "ERROR: fastassert.lock scoped-in-ci (exit 4)",
			stdoutHas: []string{"\n  MCP02.roles.role-removed: A role in the base fastassert.lock is missing from this change's fastassert.lock\n    admin  fastassert.lock:4\n"}, stdoutLacks: []string{"role \"admin\" is in the base fastassert.lock and was removed"}},
		{name: "21 Gate 4 with a strict loosening stays 4",
			base: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": failOn("high", "approvers: [alice]\n")},
			head: map[string]gitEntry{"fastassert.yaml": failOn("critical", "approvers: [alice]\n")},
			run:  []sf{viewerA}, args: gate, want: 4, status: "lockfile-deleted", verdict: "ERROR: fastassert.lock lockfile-deleted (exit 4)",
			inOrder: []string{"GATE.config-loosened high: \"ci.failOn\"", "  fastassert.lock exists in the base", "  loosening needs approval"}},
		{name: "22 role removal with a strict loosening",
			base: map[string]gitEntry{"fastassert.lock": lockTwo, "fastassert.yaml": failOn("high", "roles: [viewer, admin]\napprovers: [alice]\n")},
			head: map[string]gitEntry{"fastassert.lock": lockA, "fastassert.yaml": failOn("critical", "roles: [viewer, admin]\napprovers: [alice]\n")},
			run:  []sf{viewerA}, args: gate, want: 1, status: "changed", verdict: "FAIL: fastassert.lock changed (removed from the base, loosening needs approval); 1 finding at or above high",
			inOrder:     []string{"GATE.config-loosened high: \"ci.failOn\"", "  loosening needs approval", "\n  MCP02.roles.role-removed: A role in the base fastassert.lock is missing from this change's fastassert.lock\n    admin  fastassert.lock:4\n"},
			stdoutLacks: []string{"role \"admin\" is in the base fastassert.lock and was removed"}},
		{name: "23 CI helper flow with --init and no --base", run: []sf{viewerA}, args: []string{"--ci", "--role", "viewer", "--init"},
			reader: "fake", want: 2, stderrHas: []string{"--init needs --base <rev>: init is accepted only when the base has no lockfile"}},
		{name: "23 gate with --init and no --base", run: []sf{viewerA}, args: []string{"--ci", "--init"},
			reader: "fake", want: 2, stderrHas: []string{"--base"}},
		{name: "24 --base resolves to HEAD itself",
			base: map[string]gitEntry{"fastassert.lock": lockA}, head: map[string]gitEntry{"fastassert.lock": lockA},
			run: []sf{viewerA}, args: []string{"--ci", "--base", "HEAD"}, want: 4,
			stderrHas: []string{"--base resolves to HEAD itself", "HEAD^1 on pull requests"}},
		{name: "16 helper flow with --base reads the commits",
			base: map[string]gitEntry{"fastassert.lock": lockA}, head: map[string]gitEntry{"fastassert.lock": lockA},
			run: []sf{viewerA}, args: append(gate, "--role", "viewer"), want: 0, status: "match", verdict: "PASS: fastassert.lock match; no finding at or above high"},
	}
}

// runCICase builds the case's repository and run, runs audit and checks that the workdir is
// unchanged (TestAuditCINeverWrites). It returns the exit code and both streams.
func runCICase(t *testing.T, c ciCase) (int, string, string) {
	t.Helper()
	workdir := t.TempDir()
	newRun(t, workdir, c.run...)
	var log string
	args := slices.Clone(c.args)
	switch c.reader {
	case "fake":
		log = fakeGit(t)
	case "none":
		useReader(t, func(workdir string) *gitread.Reader { return &gitread.Reader{Dir: workdir} })
	default:
		repo := bareRepo(t)
		base := commitTree(t, repo, c.base)
		var parents []string
		if !c.orphan {
			parents = []string{base}
		}
		commitTree(t, repo, c.head, parents...)
		for i, a := range args {
			if a == "BASE" {
				args[i] = base
			}
		}
		subdir := c.reader == "subdir"
		useReader(t, func(workdir string) *gitread.Reader {
			wt := workdir
			if subdir {
				wt = filepath.Dir(workdir)
			}
			return &gitread.Reader{Dir: workdir, GitDir: repo, WorkTree: wt}
		})
	}
	env := c.env
	if env == nil {
		env = noEnv
	}
	before := listing(t, workdir)
	code, stdout, stderr := auditIn(t, workdir, env, args...)
	if after := listing(t, workdir); after != before {
		t.Errorf("the workdir changed:\nbefore\n%s\nafter\n%s", before, after)
	}
	if log != "" {
		if _, err := os.Lstat(log); !os.IsNotExist(err) {
			t.Errorf("git was called (log err %v): %q", err, readFile(t, log))
		}
	}
	return code, stdout, stderr
}

func TestAuditCIScenarios(t *testing.T) {
	for _, c := range ciCases(t) {
		t.Run(c.name, func(t *testing.T) {
			code, stdout, stderr := runCICase(t, c)
			t.Logf("exit %d\nstdout:\n%sstderr:\n%s", code, stdout, stderr)
			if code != c.want {
				t.Errorf("exit %d, want %d; stdout %q stderr %q", code, c.want, stdout, stderr)
			}
			if c.status != "" && statusLine(stdout) != "fastassert.lock: "+c.status {
				t.Errorf("status line %q, want status %q; stderr %q", statusLine(stdout), c.status, stderr)
			}
			if c.status != "" && firstLine(stdout) != c.verdict {
				t.Errorf("line 1 %q, want the verdict %q", firstLine(stdout), c.verdict)
			}
			for _, s := range c.stdoutHas {
				if !strings.Contains(stdout, s) {
					t.Errorf("stdout %q lacks %q", stdout, s)
				}
			}
			for _, s := range c.stdoutLacks {
				if strings.Contains(stdout, s) {
					t.Errorf("stdout %q has %q", stdout, s)
				}
			}
			for _, s := range c.stderrHas {
				if !strings.Contains(stderr, s) {
					t.Errorf("stderr %q lacks %q", stderr, s)
				}
			}
			at := 0
			for _, s := range c.inOrder {
				i := strings.Index(stdout[at:], s)
				if i < 0 {
					t.Errorf("stdout %q lacks %q after offset %d", stdout, s, at)
					break
				}
				at += i + len(s)
			}
			if code == 0 && stderr != "" {
				t.Errorf("exit 0 with stderr %q", stderr)
			}
		})
	}
}

// TestAuditCINeverWrites: no CI scenario changes the workdir (runCICase compares its listing),
// and the gate never writes a lockfile even when the run differs from it.
func TestAuditCINeverWrites(t *testing.T) {
	for _, c := range ciCases(t) {
		t.Run(c.name, func(t *testing.T) {
			_, _, _ = runCICase(t, c)
		})
	}
}

// TestAuditCIReadsHeadCommit (Review focus 2): the working tree's lockfile and config match the
// run, while HEAD's do not; the verdict comes from HEAD.
func TestAuditCIReadsHeadCommit(t *testing.T) {
	viewerA := sf{role: "viewer", tools: []any{tool("a", "")}}
	both := sf{role: "viewer", tools: []any{tool("a", ""), tool("b", "")}}
	repo := bareRepo(t)
	sha := commitTree(t, repo, map[string]gitEntry{"fastassert.lock": lockOf(t, "", viewerA)})
	commitTree(t, repo, map[string]gitEntry{"fastassert.lock": lockOf(t, "", viewerA), "README": yamlOf("x")}, sha)

	workdir := t.TempDir()
	seedLock(t, workdir, both) // the working tree lockfile matches the run
	writeConfig(t, workdir, "schemaVersion: 1\nvolatileTools: [b]\n")
	newRun(t, workdir, both)
	useReader(t, func(workdir string) *gitread.Reader {
		return &gitread.Reader{Dir: workdir, GitDir: repo, WorkTree: workdir}
	})
	before := listing(t, workdir)
	code, stdout, stderr := auditIn(t, workdir, noEnv, "--ci", "--base", sha)
	if code != 1 || statusLine(stdout) != "fastassert.lock: changed" || !strings.Contains(stdout, "\n    added b\n") {
		t.Errorf("exit %d stdout %q stderr %q, want 1 from HEAD's lockfile", code, stdout, stderr)
	}
	// cli#84: with --base the audit line names the base commit (12 hex), not the working tree.
	if !strings.Contains(stdout, "\naudited: base "+sha[:12]+", 1 role, 2 tools, fastassert dev\n") {
		t.Errorf("stdout %q lacks the audited line for base %s", stdout, sha[:12])
	}
	if listing(t, workdir) != before {
		t.Error("the workdir changed")
	}
}

// TestJudgeAgainstBaseNotes: every line judgeAgainstBase adds is a note, in Reasons and Notes
// alike, and raisedBy says which check raised the exit (cli#102 Task 1, verdict item 19).
func TestJudgeAgainstBaseNotes(t *testing.T) {
	files := func(role string, views ...string) []*surface.File {
		var out []*surface.File
		for _, v := range views {
			out = append(out, &surface.File{Role: role, View: v})
		}
		return out
	}
	headLock := &lock.Lock{Roles: []string{"viewer"}, Files: files("viewer", "default")}
	viewGone := &lock.Lock{Roles: []string{"viewer"}, Files: files("viewer", "default", "extra")}
	roleGone := &lock.Lock{Roles: []string{"viewer", "admin"}, Files: append(files("viewer", "default"), files("admin", "default")...)}
	loosens := []config.Change{{Key: "ci.failOn", Old: "high", New: "critical", Loosens: true}}
	const viewLine = `view "extra" of role "viewer" is in the base fastassert.lock and was removed`
	tests := []struct {
		name     string
		in       auditInputs
		reported map[string]bool
		lines    []string
		exit     int
		raised   raisedBy
	}{
		{"removed view", auditInputs{head: headLock, baseLock: viewGone.Names(), baseHasLock: true}, nil,
			[]string{viewLine}, 1, raisedBy{removed: true}},
		{"removed role reported as a finding", auditInputs{head: headLock, baseLock: roleGone.Names(), baseHasLock: true}, map[string]bool{"admin": true},
			nil, 1, raisedBy{removed: true}},
		{"strict loosening", auditInputs{strict: true, cfgChanges: loosens}, nil,
			[]string{msgNeedsApproval}, 1, raisedBy{loosening: true}},
		{"both", auditInputs{head: headLock, baseLock: viewGone.Names(), baseHasLock: true, strict: true, cfgChanges: loosens}, nil,
			[]string{viewLine, msgNeedsApproval}, 1, raisedBy{removed: true, loosening: true}},
		{"loosening not strict", auditInputs{cfgChanges: loosens}, nil, nil, 0, raisedBy{}},
		{"unreadable base", auditInputs{head: headLock, baseHasLock: true}, nil,
			[]string{msgBaseUnreadable}, 0, raisedBy{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Spare capacity, so an append that does not clone writes into the caller's arrays.
			in := lock.GateResult{Exit: 0, Status: lock.StatusRefreshNeeded,
				Reasons: append(make([]string, 0, 8), `scoped to "viewer"`, `cosmetic: tool-changed role "viewer" view "default" key "a"`),
				Named:   []lock.NamedChange{{Index: 0, Class: "cosmetic"}},
				Notes:   append(make([]string, 0, 8), `scoped to "viewer"`)}
			inReasons, inNotes := slices.Clone(in.Reasons), slices.Clone(in.Notes)
			got, raised := judgeAgainstBase(in, &tt.in, nil, tt.reported)
			if got.Exit != tt.exit || raised != tt.raised {
				t.Fatalf("exit %d raised %+v, want %d %+v", got.Exit, raised, tt.exit, tt.raised)
			}
			if !slices.Equal(got.Reasons, append(slices.Clone(inReasons), tt.lines...)) {
				t.Errorf("Reasons = %q, want %q then %q", got.Reasons, inReasons, tt.lines)
			}
			if !slices.Equal(got.Notes, append(slices.Clone(inNotes), tt.lines...)) {
				t.Errorf("Notes = %q, want %q then %q", got.Notes, inNotes, tt.lines)
			}
			if !slices.Equal(got.Named, in.Named) {
				t.Errorf("Named = %+v, want it kept: %+v", got.Named, in.Named)
			}
			if !slices.Equal(in.Reasons, inReasons) || !slices.Equal(in.Notes, inNotes) {
				t.Errorf("the input verdict was modified: %q %q", in.Reasons, in.Notes)
			}
			if r, n := in.Reasons[:len(in.Reasons)+1][len(in.Reasons)], in.Notes[:len(in.Notes)+1][len(in.Notes)]; r != "" || n != "" {
				t.Errorf("judgeAgainstBase wrote past the input's length: Reasons %q, Notes %q", r, n)
			}
		})
	}
}
