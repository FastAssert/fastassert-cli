//go:build unix

package files

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// walkWithin fails the test if Walk does not return within d (a FIFO opened for reading
// without O_NONBLOCK would block forever).
func walkWithin(t *testing.T, d time.Duration, root string, hook func(File)) result {
	t.Helper()
	done := make(chan result, 1)
	go func() { done <- walk(t, root, DefaultLimits(), hook) }()
	select {
	case r := <-done:
		return r
	case <-time.After(d):
		t.Fatalf("Walk blocked for %v", d)
		return result{}
	}
}

func TestWalkFIFODoesNotBlock(t *testing.T) {
	root := tree(t, map[string]string{"ok.txt": "ok"})
	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	r := walkWithin(t, 5*time.Second, root, nil)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := reasonOf(r.skipped, "pipe"); got != ReasonNotRegular {
		t.Fatalf("pipe: %q, want %q", got, ReasonNotRegular)
	}
}

// TestWalkSwappedToFIFO: a file listed as regular and replaced by a FIFO before it is opened
// must not block the walk.
func TestWalkSwappedToFIFO(t *testing.T) {
	root := tree(t, map[string]string{"a.txt": "a", "b.txt": "b", "c.txt": "c"})
	swapped := false
	r := walkWithin(t, 5*time.Second, root, func(f File) {
		if f.Path == "a.txt" && !swapped {
			swapped = true
			b := filepath.Join(root, "b.txt")
			if err := os.Remove(b); err != nil {
				t.Error(err)
				return
			}
			if err := syscall.Mkfifo(b, 0o600); err != nil {
				t.Error(err)
			}
		}
	})
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := reasonOf(r.skipped, "b.txt"); got != ReasonChanged {
		t.Fatalf("b.txt: %q, want %q", got, ReasonChanged)
	}
}

func TestWalkUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	root := tree(t, map[string]string{"locked.txt": "x", "ok.txt": "ok"})
	// An empty directory: removable by t.TempDir cleanup whatever its own mode.
	if err := os.Mkdir(filepath.Join(root, "lockeddir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "locked.txt"), 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "lockeddir"), 0); err != nil {
		t.Fatal(err)
	}
	r := walk(t, root, DefaultLimits(), nil)
	if r.err != nil {
		t.Fatal(r.err)
	}
	for _, p := range []string{"locked.txt", "lockeddir"} {
		if got := reasonOf(r.skipped, p); got != ReasonUnreadable {
			t.Errorf("%s: %q, want %q", p, got, ReasonUnreadable)
		}
	}
	if r.read["ok.txt"] != "ok" {
		t.Fatal("ok.txt not read")
	}
}
