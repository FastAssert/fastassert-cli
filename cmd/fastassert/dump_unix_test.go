//go:build unix

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// lockedBuffer is a bytes.Buffer safe to read while exec's copier writes it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// D6: SIGINT to a dump process ends it with 4, and the server and its child are gone.
func TestDumpSIGINT(t *testing.T) {
	dir := t.TempDir()
	pidfile := filepath.Join(t.TempDir(), "pids")
	cmd := exec.Command(os.Args[0], argDump, "dump", "--cmd", fakeCmd("slow", pidfile)) //nolint:gosec // G204: re-exec of this test binary
	cmd.Dir = dir
	// A clean environment: a CI variable from the test runner would make dump ask for --base.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + os.TempDir(), "GORACE=atexit_sleep_ms=0"}
	var stderr lockedBuffer
	cmd.Stdout, cmd.Stderr = io.Discard, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	var pids []int
	for deadline := time.Now().Add(10 * time.Second); len(pids) < 2; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the fake never wrote its pids; stderr %q", stderr.String())
		}
		b, err := os.ReadFile(pidfile) //nolint:gosec // G304: the test's own temp file
		if err != nil || !bytes.HasSuffix(b, []byte("\n")) {
			continue
		}
		pids = nil
		for _, f := range strings.Fields(string(b)) {
			n, err := strconv.Atoi(f)
			if err != nil {
				t.Fatal(err)
			}
			pids = append(pids, n)
		}
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 4 {
			t.Fatalf("dump: %v, want exit 4; stderr %q", err, stderr.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("dump did not stop after SIGINT; stderr %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "stopped by signal") {
		t.Errorf("stderr %q lacks \"stopped by signal\"", stderr.String())
	}
	if exists(t, filepath.Join(dir, ".fastassert")) {
		t.Error(".fastassert was written")
	}
	for _, pid := range pids {
		gone := false
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if syscall.Kill(pid, 0) != nil {
				gone = true
				break
			}
		}
		if !gone {
			t.Errorf("pid %d outlived dump", pid)
		}
	}
}
