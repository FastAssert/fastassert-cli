package gitread

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// entry is one root entry of a test commit: a git mode and the blob content. Mode 040000 makes
// a subtree holding one file; 120000 makes a symlink whose target is content.
type entry struct{ mode, content string }

// gitEnv is the environment for the test's own git calls, which build the fixtures.
func gitEnv() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_AUTHOR_DATE=2026-01-01T00:00:00Z",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z",
	}
}

// gitIn runs the system git against the bare repo with stdin and returns its trimmed stdout.
func gitIn(t *testing.T, repo, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"--git-dir=" + repo}, args...)...) //nolint:gosec // test fixture: system git on a temp bare repo
	cmd.Env = gitEnv()
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

// newRepo makes an empty bare repository in a temporary directory.
func newRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo.git")
	cmd := exec.Command("git", "init", "-q", "--bare", repo) //nolint:gosec // test fixture: temp dir
	cmd.Env = gitEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	return repo
}

// commit writes files as the root tree of a new commit with the given parents and returns its SHA.
// HEAD is moved to it.
func commit(t *testing.T, repo string, files map[string]entry, parents ...string) string {
	t.Helper()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var tree strings.Builder
	for _, n := range names {
		e := files[n]
		switch e.mode {
		case "040000":
			blob := gitIn(t, repo, e.content, "hash-object", "-w", "--stdin")
			sub := gitIn(t, repo, "100644 blob "+blob+"\tx\n", "mktree")
			tree.WriteString("040000 tree " + sub + "\t" + n + "\n")
		default:
			blob := gitIn(t, repo, e.content, "hash-object", "-w", "--stdin")
			tree.WriteString(e.mode + " blob " + blob + "\t" + n + "\n")
		}
	}
	treeID := gitIn(t, repo, tree.String(), "mktree")
	args := []string{"commit-tree", treeID, "-m", "c"}
	for _, p := range parents {
		args = append(args, "-p", p)
	}
	sha := gitIn(t, repo, "", args...)
	gitIn(t, repo, "", "update-ref", "HEAD", sha)
	return sha
}

// reader returns a Reader for the bare repo with a fresh work tree.
func reader(t *testing.T, repo string) *Reader {
	t.Helper()
	return &Reader{Dir: t.TempDir(), GitDir: repo}
}

// wantCode checks err is a *surface.PathError with the code.
func wantCode(t *testing.T, err error, code int) *surface.PathError {
	t.Helper()
	var pe *surface.PathError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v (%T), want *surface.PathError code %d", err, err, code)
	}
	if pe.Code != code {
		t.Fatalf("code = %d (%v), want %d", pe.Code, pe, code)
	}
	return pe
}

const lockText = "{\n  \"schemaVersion\": 1\n}\n"
const configText = "schemaVersion: 1\n"

func TestSnapshotAbsent(t *testing.T) {
	repo := newRepo(t)
	sha := commit(t, repo, map[string]entry{"README.md": {"100644", "hi\n"}})
	s, err := reader(t, repo).Snapshot(context.Background(), "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if s.SHA != sha || s.LockPresent || s.LockReadable || s.Lock != nil || s.Config != nil {
		t.Fatalf("snapshot = %+v, want SHA %s and nothing present", s, sha)
	}
}

func TestSnapshotReads(t *testing.T) {
	repo := newRepo(t)
	sha := commit(t, repo, map[string]entry{
		"fastassert.lock": {"100644", lockText},
		"fastassert.yaml": {"100755", configText},
		"src":             {"040000", "x"},
	})
	s, err := reader(t, repo).Snapshot(context.Background(), sha)
	if err != nil {
		t.Fatal(err)
	}
	if s.SHA != sha || !s.LockPresent || !s.LockReadable {
		t.Fatalf("snapshot = %+v", s)
	}
	if string(s.Lock) != lockText || string(s.Config) != configText {
		t.Fatalf("lock = %q, config = %q", s.Lock, s.Config)
	}
}

func TestSnapshotEmptyConfig(t *testing.T) {
	repo := newRepo(t)
	commit(t, repo, map[string]entry{"fastassert.yaml": {"100644", ""}})
	s, err := reader(t, repo).Snapshot(context.Background(), "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if s.Config == nil || len(s.Config) != 0 {
		t.Fatalf("config = %#v, want empty and non-nil", s.Config)
	}
}

func TestSnapshotLockSymlink(t *testing.T) {
	repo := newRepo(t)
	commit(t, repo, map[string]entry{"fastassert.lock": {"120000", "/etc/passwd"}})
	s, err := reader(t, repo).Snapshot(context.Background(), "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if !s.LockPresent || s.LockReadable || s.Lock != nil {
		t.Fatalf("snapshot = %+v, want present and unreadable", s)
	}
}

func TestSnapshotLockTree(t *testing.T) {
	repo := newRepo(t)
	commit(t, repo, map[string]entry{"fastassert.lock": {"040000", lockText}})
	s, err := reader(t, repo).Snapshot(context.Background(), "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if !s.LockPresent || s.LockReadable || s.Lock != nil {
		t.Fatalf("snapshot = %+v, want present and unreadable", s)
	}
}

func TestSnapshotConfigSymlink(t *testing.T) {
	repo := newRepo(t)
	commit(t, repo, map[string]entry{"fastassert.yaml": {"120000", "../../etc/passwd"}})
	_, err := reader(t, repo).Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 4)
}

func TestSnapshotConfigTree(t *testing.T) {
	repo := newRepo(t)
	commit(t, repo, map[string]entry{"fastassert.yaml": {"040000", configText}})
	_, err := reader(t, repo).Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 4)
}

func TestSnapshotConfigYml(t *testing.T) {
	repo := newRepo(t)
	commit(t, repo, map[string]entry{"fastassert.yml": {"100644", configText}})
	_, err := reader(t, repo).Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 2)
}

func TestSnapshotConfigCase(t *testing.T) {
	repo := newRepo(t)
	commit(t, repo, map[string]entry{
		"FastAssert.yaml": {"100644", configText},
		"fastassert.yaml": {"100644", configText},
	})
	_, err := reader(t, repo).Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 2)

	alone := newRepo(t)
	commit(t, alone, map[string]entry{"FastAssert.yaml": {"100644", configText}})
	_, err = reader(t, alone).Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 2)
}

func TestSnapshotBadRev(t *testing.T) {
	repo := newRepo(t)
	commit(t, repo, map[string]entry{"a": {"100644", "a"}})
	for _, rev := range []string{"no-such-branch", "0000000000000000000000000000000000000000", "HEAD^{tree}"} {
		_, err := reader(t, repo).Snapshot(context.Background(), rev)
		_ = wantCode(t, err, 3)
	}
}

func TestSnapshotNotARepo(t *testing.T) {
	r := &Reader{Dir: t.TempDir(), GitDir: filepath.Join(t.TempDir(), "missing.git")}
	_, err := r.Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 3)
}

func TestMissingGit(t *testing.T) {
	r := &Reader{Git: filepath.Join(t.TempDir(), "no-git"), Dir: t.TempDir()}
	_, err := r.Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 3)
}

func TestMissingDir(t *testing.T) {
	r := &Reader{Dir: filepath.Join(t.TempDir(), "gone")}
	_ = wantCode(t, r.CheckRoot(context.Background()), 3)
}

func TestIsAncestor(t *testing.T) {
	repo := newRepo(t)
	parent := commit(t, repo, map[string]entry{"a": {"100644", "1"}})
	child := commit(t, repo, map[string]entry{"a": {"100644", "2"}}, parent)
	other := commit(t, repo, map[string]entry{"b": {"100644", "3"}})
	r := reader(t, repo)
	ctx := context.Background()
	if ok, err := r.IsAncestor(ctx, parent, child); err != nil || !ok {
		t.Fatalf("parent of child: %v, %v; want true", ok, err)
	}
	if ok, err := r.IsAncestor(ctx, other, child); err != nil || ok {
		t.Fatalf("unrelated root: %v, %v; want false", ok, err)
	}
	if ok, err := r.IsAncestor(ctx, child, parent); err != nil || ok {
		t.Fatalf("child of parent: %v, %v; want false", ok, err)
	}
	_, err := r.IsAncestor(ctx, "no-such-rev", child)
	_ = wantCode(t, err, 3)
}

func TestCheckRoot(t *testing.T) {
	repo := newRepo(t)
	commit(t, repo, map[string]entry{"a": {"100644", "1"}})
	if err := reader(t, repo).CheckRoot(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestCheckRootSubdir(t *testing.T) {
	repo := newRepo(t)
	commit(t, repo, map[string]entry{"a": {"100644", "1"}})
	wt := t.TempDir()
	sub := filepath.Join(wt, "sub")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	r := &Reader{Dir: sub, GitDir: repo, WorkTree: wt}
	pe := wantCode(t, r.CheckRoot(context.Background()), 2)
	if !strings.Contains(pe.Reason, "repository root") {
		t.Fatalf("reason = %q", pe.Reason)
	}
}

func TestCheckRootBare(t *testing.T) {
	// The real -C path: a bare repository has no top level, so rev-parse fails (code 3).
	repo := newRepo(t)
	r := &Reader{Dir: repo}
	_ = wantCode(t, r.CheckRoot(context.Background()), 3)
}

func TestParseTree(t *testing.T) {
	oid := strings.Repeat("a", 40)
	for _, bad := range []string{
		"100644 blob " + oid + " 1",                       // no tab
		"100644 blob " + oid + "\tx",                      // three fields
		"100644 blob zz 1\tx",                             // bad oid
		"100644 blob " + oid + " -1\tx",                   // negative size
		"100644 blob " + oid + " -\tx",                    // blob without a size
		"100644 blob " + oid + " 99999999999999999999\tx", // size overflow
		"100644 blob " + oid + " 1\t",                     // empty name
	} {
		if _, err := parseTree([]byte(bad + "\x00")); err == nil {
			t.Errorf("parseTree(%q) = nil error", bad)
		}
	}
	got, err := parseTree([]byte("040000 tree " + oid + "       -\td\x00100644 blob " + oid + "      12\tf\x00"))
	if err != nil || len(got) != 2 || got[0].size != -1 || got[1].size != 12 || got[1].name != "f" {
		t.Fatalf("parseTree = %+v, %v", got, err)
	}
}
