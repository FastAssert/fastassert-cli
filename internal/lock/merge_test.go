package lock

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// mergeFiles runs git merge-file -p on copies of testdata/merge/<name>/{ours,base,theirs}.lock
// in a temp directory (no repository) and returns the merged bytes and the conflict count.
func mergeFiles(t *testing.T, name string) ([]byte, int) {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	for _, f := range []string{"ours", "base", "theirs"} {
		b, err := os.ReadFile(filepath.Join("testdata", "merge", name, f+".lock")) //nolint:gosec // G304: fixed testdata path
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f+".lock"), b, 0o600); err != nil { //nolint:gosec // G703: a temp dir and a fixed name
			t.Fatal(err)
		}
	}
	cmd := exec.Command(gitPath, "merge-file", "-p", "ours.lock", "base.lock", "theirs.lock") //nolint:gosec // G204: fixed arguments
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "PATH=" + os.Getenv("PATH")}
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	conflicts := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() < 1 || ee.ExitCode() > 127 {
			t.Fatalf("git merge-file: %v: %s", err, stderr.String())
		}
		conflicts = ee.ExitCode()
	}
	return out.Bytes(), conflicts
}

// TestSameSpotMerge (L12, R16): two branches adding a tool at the same spot conflict, and the
// conflicted file is refused; changes far apart merge cleanly into a lockfile Read accepts.
func TestSameSpotMerge(t *testing.T) {
	t.Run("same spot conflicts and Read refuses", func(t *testing.T) {
		out, conflicts := mergeFiles(t, "same-spot")
		if conflicts == 0 || !strings.Contains(string(out), "<<<<<<<") {
			t.Fatalf("no conflict (exit %d):\n%s", conflicts, out)
		}
		if _, err := Read(out); !errors.Is(err, ErrNotCanonical) && !errors.Is(err, ErrInvalid) {
			t.Fatalf("Read of a conflicted lockfile = %v; want a refusal", err)
		}
	})
	t.Run("far apart merges cleanly", func(t *testing.T) {
		out, conflicts := mergeFiles(t, "far-apart")
		if conflicts != 0 {
			t.Fatalf("%d conflicts:\n%s", conflicts, out)
		}
		l, err := Read(out)
		if err != nil {
			t.Fatalf("Read of the clean merge: %v", err)
		}
		if l.EntryLine("tools", "viewer", "default", "b") == 0 || l.EntryLine("tools", "admin", "default", "r") == 0 {
			t.Fatalf("merged lockfile lacks one side's tool:\n%s", out)
		}
	})
}
