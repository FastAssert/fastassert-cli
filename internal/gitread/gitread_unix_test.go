//go:build unix

package gitread

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/lock"
)

const fakeSHA = "1111111111111111111111111111111111111111"
const fakeOID = "2222222222222222222222222222222222222222"

// fakeGit writes a /bin/sh script standing in for git and returns its path. The script runs with
// the Reader's environment, which has no PATH, so it names every program by absolute path.
func fakeGit(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "git")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { //nolint:gosec // the fake git must be executable
		t.Fatal(err)
	}
	return p
}

// treeScript answers rev-parse with fakeSHA, ls-tree with the printf format ls, and cat-file
// with the shell command cat.
func treeScript(ls, cat string) string {
	return `case "$*" in
*rev-parse*) echo ` + fakeSHA + ` ;;
*ls-tree*) printf '` + ls + `' ;;
*cat-file*) ` + cat + ` ;;
*) exit 9 ;;
esac`
}

func fake(t *testing.T, body string) *Reader {
	return &Reader{Git: fakeGit(t, body), Dir: t.TempDir()}
}

func TestSnapshotLockTooLarge(t *testing.T) {
	mark := filepath.Join(t.TempDir(), "cat-file-ran")
	r := fake(t, treeScript(`100644 blob `+fakeOID+` `+strconv.Itoa(lock.MaxLockBytes+1)+`\tfastassert.lock\0`, `: > '`+mark+`'; exit 1`))
	s, err := r.Snapshot(context.Background(), "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if !s.LockPresent || s.LockReadable || s.Lock != nil {
		t.Fatalf("snapshot = %+v, want present and unreadable", s)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("cat-file ran for a lockfile over the size limit")
	}
}

func TestSnapshotLockOddEntries(t *testing.T) {
	for _, ls := range []string{
		`160000 commit ` + fakeOID + `       -\tfastassert.lock\0`,
		`100664 blob ` + fakeOID + `       5\tfastassert.lock\0`,
	} {
		r := fake(t, treeScript(ls, `exit 1`))
		s, err := r.Snapshot(context.Background(), "HEAD")
		if err != nil {
			t.Fatal(err)
		}
		if !s.LockPresent || s.LockReadable {
			t.Fatalf("%q: snapshot = %+v, want present and unreadable", ls, s)
		}
	}
}

func TestSnapshotConfigTooLarge(t *testing.T) {
	r := fake(t, treeScript(`100644 blob `+fakeOID+` `+strconv.Itoa(config.MaxBytes+1)+`\tfastassert.yaml\0`, `exit 1`))
	_, err := r.Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 4)
}

func TestSnapshotConfigGitlink(t *testing.T) {
	r := fake(t, treeScript(`160000 commit `+fakeOID+`       -\tfastassert.yaml\0`, `exit 1`))
	_, err := r.Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 4)
}

func TestSnapshotBlobLongerThanListed(t *testing.T) {
	// ls-tree claims 10 bytes; cat-file returns more than the config limit: the cap stops it (4).
	r := fake(t, treeScript(`100644 blob `+fakeOID+`      10\tfastassert.yaml\0`, `/usr/bin/head -c 300000 /dev/zero`))
	_, err := r.Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 4)
}

func TestSnapshotBlobSizeMismatch(t *testing.T) {
	r := fake(t, treeScript(`100644 blob `+fakeOID+`      10\tfastassert.lock\0`, `printf abc`))
	_, err := r.Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 4)
}

func TestSnapshotCatFileFails(t *testing.T) {
	r := fake(t, treeScript(`100644 blob `+fakeOID+`       3\tfastassert.lock\0`, `exit 1`))
	_, err := r.Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 3)
}

func TestSnapshotDuplicateEntry(t *testing.T) {
	ls := `100644 blob ` + fakeOID + `       3\tfastassert.lock\000100644 blob ` + fakeOID + `       3\tfastassert.lock\0`
	r := fake(t, treeScript(ls, `printf abc`))
	_, err := r.Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 4)
}

func TestSnapshotMalformedTree(t *testing.T) {
	r := fake(t, treeScript(`garbage\0`, `exit 1`))
	_, err := r.Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 3)
}

func TestSnapshotLsTreeFails(t *testing.T) {
	r := fake(t, `case "$*" in *rev-parse*) echo `+fakeSHA+` ;; *) exit 128 ;; esac`)
	_, err := r.Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 3)
}

func TestSnapshotRevParseNotHex(t *testing.T) {
	for _, out := range []string{"echo nothex", "echo", "printf '%s\\n%s\\n' " + fakeSHA + " " + fakeSHA} {
		r := fake(t, out)
		_, err := r.Snapshot(context.Background(), "HEAD")
		_ = wantCode(t, err, 3)
	}
}

func TestIsAncestorOtherFailure(t *testing.T) {
	r := fake(t, `exit 2`)
	_, err := r.IsAncestor(context.Background(), fakeSHA, fakeSHA)
	_ = wantCode(t, err, 3)
}

func TestTimeoutKillsGroup(t *testing.T) {
	r := fake(t, `/bin/sh -c '/bin/sleep 5 & wait'`)
	r.Timeout = 200 * time.Millisecond
	start := time.Now()
	_, err := r.Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 4)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v, want under 2s", d)
	}
}

func TestGrandchildHoldsPipe(t *testing.T) {
	// git exits at once but leaves a child holding stdout: WaitDelay ends the wait (4).
	// The grandchild must be killed, not left running.
	pidFile := filepath.Join(t.TempDir(), "pid")
	r := fake(t, `/bin/sleep 5 &
echo $! > '`+pidFile+`'
exit 0`)
	start := time.Now()
	err := r.CheckRoot(context.Background())
	_ = wantCode(t, err, 4)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %v, want under 3s", d)
	}
	b, err := os.ReadFile(pidFile) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); ; {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("grandchild %d still running after the call returned", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestOutputCap(t *testing.T) {
	r := fake(t, treeScript(`x`, `exit 1`))
	r.Git = fakeGit(t, `case "$*" in
*rev-parse*) echo `+fakeSHA+` ;;
*ls-tree*) /usr/bin/head -c 9437184 /dev/zero ;;
esac`)
	_, err := r.Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 4)
}

func TestRevParseOutputCap(t *testing.T) {
	r := fake(t, `/usr/bin/head -c 100000 /dev/zero`)
	_, err := r.Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 4)
}

func TestStderrCapped(t *testing.T) {
	r := fake(t, `/usr/bin/head -c 100000 /dev/zero | /usr/bin/tr '\0' e >&2; exit 1`)
	err := r.CheckRoot(context.Background())
	pe := wantCode(t, err, 3)
	if len(pe.Reason) > 4*1024+200 {
		t.Fatalf("reason is %d bytes; stderr not capped", len(pe.Reason))
	}
}

func TestCheckRootMatches(t *testing.T) {
	dir := t.TempDir()
	r := &Reader{Git: fakeGit(t, `echo '`+dir+`'`), Dir: dir}
	if err := r.CheckRoot(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.Git = fakeGit(t, `echo '`+filepath.Join(dir, "missing")+`'`)
	_ = wantCode(t, r.CheckRoot(context.Background()), 3)
}

func TestEnv(t *testing.T) {
	t.Setenv("HOME", "/home/x")
	t.Setenv("CI", "true")
	t.Setenv("GIT_DIR", "/evil")
	t.Setenv("GIT_CONFIG_PARAMETERS", "'core.fsmonitor=/evil'")
	out := t.TempDir()
	envFile, argsFile := filepath.Join(out, "env"), filepath.Join(out, "args")
	dir := t.TempDir()
	r := &Reader{Git: fakeGit(t, `/usr/bin/env > '`+envFile+`'
for a in "$@"; do printf '%s\n' "$a"; done > '`+argsFile+`'
exit 1`), Dir: dir}
	_, err := r.Snapshot(context.Background(), "HEAD")
	_ = wantCode(t, err, 3)

	envOut, err := os.ReadFile(envFile) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	var env []string
	for _, l := range strings.Split(strings.TrimSpace(string(envOut)), "\n") {
		// /bin/sh itself exports these three.
		if strings.HasPrefix(l, "PWD=") || strings.HasPrefix(l, "SHLVL=") || strings.HasPrefix(l, "_=") {
			continue
		}
		env = append(env, l)
	}
	slices.Sort(env)
	want := []string{
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_NO_LAZY_FETCH=1",
		"GIT_NO_REPLACE_OBJECTS=1", "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0", "LC_ALL=C",
	}
	if !slices.Equal(env, want) {
		t.Fatalf("env = %q, want %q", env, want)
	}

	argsOut, err := os.ReadFile(argsFile) //nolint:gosec // test temp dir
	if err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSuffix(string(argsOut), "\n"), "\n")
	wantArgs := []string{
		"-c", "safe.bareRepository=explicit", "-c", "core.fsmonitor=false", "-c", "safe.directory=" + real,
		"-C", real, "rev-parse", "--verify", "--end-of-options", "HEAD^{commit}",
	}
	if !slices.Equal(args, wantArgs) {
		t.Fatalf("args = %q, want %q", args, wantArgs)
	}
}
