//go:build unix

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO named fastassert.lock is refused without blocking.
func TestLockUpdateFIFO(t *testing.T) {
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}})
	writeMarker(t, dir, "r1")
	if err := syscall.Mkfifo(filepath.Join(dir, "fastassert.lock"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		code, _, _ := lockIn(t, dir, noEnv, "--update")
		done <- code
	}()
	select {
	case code := <-done:
		if code != 4 {
			t.Fatalf("exit %d, want 4", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("lock --update blocked on a FIFO")
	}
}

// A lockfile that cannot be read for lack of permission is an I/O error (exit 3), not a refusal.
func TestLockUpdateUnreadableLockfile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 000 file")
	}
	dir := t.TempDir()
	writeRun(t, dir, "r1", sf{role: "viewer", tools: []any{tool("a", "")}})
	writeMarker(t, dir, "r1")
	if err := os.WriteFile(filepath.Join(dir, "fastassert.lock"), []byte("{}"), 0o000); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 3 {
		t.Fatalf("exit %d stderr %q, want 3", code, stderr)
	}
}
