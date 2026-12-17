// Package probe starts an MCP server as a contained child for fastassert dump: a clean
// environment, no controlling terminal, captured and capped stderr, and a Close that kills the
// whole process tree and fails loudly (Err) when it cannot prove it did.
//
// The server runs with the job's privileges. The clean environment is hygiene, not isolation.
package probe

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"
)

// ErrUnsupported is returned by Start on an OS without a tree kill (not Linux or macOS).
var ErrUnsupported = errors.New("probe: not supported on this OS")

// Spec is one server start.
type Spec struct {
	Cmd string // run as /bin/sh -c Cmd
	Dir string // working directory ("" = this process's)
	Env []string
	// Secrets maps each forwarded env: name to its value, for Tail's redaction.
	Secrets map[string]string
}

// KillBound bounds Close's waiting (D9): Close returns within it plus a small fixed overhead.
const KillBound = 3 * time.Second

// killBound is KillBound; a var so tests can shrink it.
var killBound = KillBound

const (
	termGrace    = 2 * time.Second        // SIGTERM before SIGKILL (spec)
	freezeRounds = 10                     // SIGSTOP re-enumeration rounds (S8)
	pollEvery    = 10 * time.Millisecond  // liveness polling
	drainJoin    = 200 * time.Millisecond // joining the stderr drainer after its pipe is closed
)

// sleep is time.Sleep; a var so a test can make settle's wait run past its deadline.
var sleep = time.Sleep

// walkHook, when set, runs before every process enumeration; an error fails that walk. Tests
// use it to inject a failure.
var walkHook func() error

// sem allows one live probe child per process (F12): Start takes it, Close gives it back.
var sem = make(chan struct{}, 1)

// Proc is a running server. It satisfies mcpclient.Conn.
type Proc struct {
	cmd     *exec.Cmd
	pid     int
	start   uint64 // the child's starttime on Linux, 0 elsewhere
	stdin   *os.File
	stdout  *os.File
	stderr  *os.File
	secrets map[string]string
	tail    tailBuf
	// excluded holds this process's children from before Start, by (pid, starttime) (Linux).
	excluded map[int]uint64
	done     chan struct{} // closed when cmd.Wait returns
	drained  chan struct{} // closed when the stderr drainer returns
	held     bool          // this Proc holds sem
	// sid is this process's session (Linux). A re-parented orphan with our session is not the
	// server's: the server runs in its own session and its descendants keep it or make their own.
	sid int
	// group: the last snapshot showed some process whose pgid equals the server's pid. sendAll
	// sends kill(-pid) while this is true or the direct child is unreaped. Starts true; every
	// snapshot sets it. Nothing checks that the match is the server's group (no starttime guard):
	// once the child is reaped and the group empties, the ID can be reused, and a reused group
	// seen by a later snapshot, or created between a snapshot and a signal, is signalled. That
	// window is bounded by killBound and accepted.
	group     bool
	sigFailed bool          // a member signal failed; reported once
	unlisted  bool          // a listing missed the unreaped server; every later one is refused (serverListed)
	grace     time.Duration // the SIGTERM grace stop used (shorter when the first walk was slow)
	once      sync.Once
	mu        sync.Mutex
	errs      []failure // sticky containment errors, one per distinct text (cli#82)
}

// failure is one distinct containment error and how often it was reported.
type failure struct {
	err error
	n   int
}

// ErrListUnavailable marks a containment failure caused by an unreadable process table. It is the
// only way dump tells that case from a survivor, so it is matched with errors.Is, never by text.
var ErrListUnavailable = errors.New("probe: containment: cannot list the server's processes")

func (p *Proc) Read(b []byte) (int, error) { return p.stdout.Read(b) }

func (p *Proc) Write(b []byte) (int, error) { return p.stdin.Write(b) }

// Close kills the server's whole process tree, unblocks any pending Read or Write and returns
// within killBound plus a small fixed overhead. It is idempotent and returns Err().
func (p *Proc) Close() error {
	p.once.Do(func() {
		p.stop()
		if p.held {
			<-sem
		}
	})
	return p.Err()
}

// Err is the sticky containment error: a survivor, a failed enumeration or an expired bound.
// Invariant: the result is a single errors.Join, so Unwrap() []error yields one entry per distinct
// cause and a wrapped entry is never split further (cli#82).
// mcpclient discards Close's error, so dump checks Err after every listing.
func (p *Proc) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.errs) == 0 {
		return nil
	}
	es := make([]error, len(p.errs))
	for i, f := range p.errs {
		es[i] = f.err
		if f.n > 1 {
			// %w keeps errors.Is working on the entry.
			es[i] = fmt.Errorf("%w (%d times)", f.err, f.n)
		}
	}
	return errors.Join(es...)
}

// fail records err. The same listing failure repeats on every walk, so equal texts are counted,
// not stored again (cli#82).
func (p *Proc) fail(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.errs {
		if p.errs[i].err.Error() == err.Error() {
			p.errs[i].n++
			return
		}
	}
	p.errs = append(p.errs, failure{err, 1})
}

// Tail is the server's stderr for an error message (D10): the last 4 MiB with the forwarded
// values redacted (secrets.RedactValues), then known secret patterns redacted, then cut to the
// last 2 KiB at a line boundary. Complete only after Close.
func (p *Proc) Tail() string { return tailText(p.tail.bytes(), p.secrets) }
