//go:build linux || darwin

package probe

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

const missingServer = "probe: containment: the server's own process is missing from the listing"

// TestSnapNeedsTheServer: while the server is unreaped its pid must be in the listing (a zombie
// is listed); snap refuses a listing without it unless done closes within reapWait, the window
// between cmd.Wait's reap and close(done). The refusal is latched (cli#81). Runs on the real
// listing (/proc on Linux, sysctl on macOS), so it checks snap's wiring on both.
func TestSnapNeedsTheServer(t *testing.T) {
	const absent = 1 << 30 // no process has this pid
	t.Run("never reaped", func(t *testing.T) {
		p := &Proc{pid: absent, done: make(chan struct{})}
		start := time.Now()
		_, err := p.snap(time.Now().Add(time.Second))
		if !errors.Is(err, ErrListUnavailable) || !strings.Contains(err.Error(), missingServer) {
			t.Fatalf("snap = %v, want %q", err, missingServer)
		}
		if took := time.Since(start); took < reapWait || took > reapWait+slack {
			t.Fatalf("snap took %v, want reapWait (%v) of waiting for the reaper, + %v slack", took, reapWait, slack)
		}
		close(p.done) // reaped now: the refusal still stands (latched)
		if _, err := p.snap(time.Now().Add(time.Second)); !errors.Is(err, ErrListUnavailable) || !strings.Contains(err.Error(), missingServer) {
			t.Fatalf("snap after a refusal = %v, want %q", err, missingServer)
		}
	})
	t.Run("reaped", func(t *testing.T) {
		p := &Proc{pid: absent, done: make(chan struct{})}
		close(p.done)
		if _, err := p.snap(time.Now().Add(time.Second)); err != nil {
			t.Fatalf("snap = %v; the server was reaped, its absence is expected", err)
		}
	})
	t.Run("listed", func(t *testing.T) {
		p := &Proc{pid: os.Getpid(), done: make(chan struct{})} // this process is always listed
		if _, err := p.snap(time.Now().Add(time.Second)); err != nil {
			t.Fatalf("snap = %v", err)
		}
	})
}

// TestWaitFor: a closed channel wins even with no time left; an open one times out. The branch
// where the timer and a close race inside the select is not reachable deterministically; it
// is covered by reading (a re-check of ch after the timer fires).
func TestWaitFor(t *testing.T) {
	ch := make(chan struct{})
	close(ch)
	if !waitFor(ch, 0) || !waitFor(ch, time.Millisecond) {
		t.Fatal("waitFor = false for a closed channel")
	}
	if waitFor(make(chan struct{}), time.Millisecond) {
		t.Fatal("waitFor = true for an open channel")
	}
}
