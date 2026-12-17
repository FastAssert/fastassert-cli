//go:build linux || darwin

package probe

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestStartRefusesEmptyCommand(t *testing.T) {
	if _, err := Start(context.Background(), Spec{}); err == nil {
		t.Fatal("an empty command started")
	}
	// The mutex was released: a real start still works.
	p := startProbe(t, Spec{Cmd: "exit 0"})
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestStartFailureReleasesTheMutex(t *testing.T) {
	_, err := Start(context.Background(), Spec{Cmd: "exit 0", Dir: filepath.Join(t.TempDir(), "missing"), Env: baseEnv()})
	if err == nil {
		t.Fatal("started in a missing directory")
	}
	p := startProbe(t, Spec{Cmd: "exit 0"})
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestStartWithEndedContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Start(ctx, Spec{Cmd: "exit 0", Env: baseEnv()}); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	// A context that ends while the child starts: the child is stopped and the error returned.
	// Err is called once before the mutex and once after the child started.
	if q, err := Start(&endsAfter{n: 1}, Spec{Cmd: "exec /bin/sleep 60", Env: baseEnv()}); !errors.Is(err, context.Canceled) {
		if q != nil {
			_ = q.Close()
		}
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	// A containment error from that stop is returned with the ctx error, not dropped.
	walkHook = func() error { return errors.New("injected walk failure") }
	t.Cleanup(func() { walkHook = nil })
	shrinkKillBound(t, time.Second)
	q, err := Start(&endsAfter{n: 1}, Spec{Cmd: "exec /bin/sleep 60", Env: baseEnv()})
	walkHook = nil
	if q != nil {
		_ = q.Close()
	}
	if !errors.Is(err, context.Canceled) || err == nil || !strings.Contains(err.Error(), "injected walk failure") {
		t.Fatalf("err = %v, want context.Canceled joined with the walk failure", err)
	}
	p := startProbe(t, Spec{Cmd: "exit 0"})
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
}

// endsAfter is a context whose Err turns to Canceled after n calls; Done never fires.
type endsAfter struct {
	context.Context
	mu sync.Mutex
	n  int
}

func (c *endsAfter) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *endsAfter) Done() <-chan struct{}       { return nil }
func (c *endsAfter) Value(any) any               { return nil }
func (c *endsAfter) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n--
	if c.n < 0 {
		return context.Canceled
	}
	return nil
}

func TestOneLiveProbePerProcess(t *testing.T) {
	p := startProbe(t, Spec{Cmd: "exec /bin/sleep 60"})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if q, err := Start(ctx, Spec{Cmd: "exit 0", Env: baseEnv()}); !errors.Is(err, context.DeadlineExceeded) {
		if q != nil {
			_ = q.Close()
		}
		t.Fatalf("second Start = %v, want it to wait for the first and time out", err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	q := startProbe(t, Spec{Cmd: "exit 0"})
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestChildGetsExactlyItsEnv(t *testing.T) {
	t.Setenv("FASTASSERT_PROBE_LEAK", "leaked-value")
	dir := t.TempDir()
	env, _, _, err := Env(func(k string) string {
		return map[string]string{"PATH": "/usr/bin:/bin", "WANTED": "w-value", "FASTASSERT_PROBE_LEAK": "leaked-value"}[k]
	}, []string{"WANTED"}, map[string]string{"FASTASSERT_ROLE": "viewer"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	env = append(env, "GORACE=atexit_sleep_ms=0")
	p := startProbe(t, Spec{Cmd: fixtureCmd(t, "env", dir), Env: env})
	b, ok := waitFile(filepath.Join(dir, "env"), 20*time.Second)
	if !ok {
		t.Fatal("the fixture never reported its env")
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, kv := range strings.Split(string(b), "\n") {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "PWD", "OLDPWD", "SHLVL", "_": // set by /bin/sh itself
			continue
		}
		got = append(got, kv)
	}
	slices.Sort(got)
	want := slices.Clone(env)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("child env:\n got %q\nwant %q", got, want)
	}
}

func TestChildRunsInDir(t *testing.T) {
	dir := t.TempDir()
	// Written then renamed: waitFile returns as soon as the name exists, and a plain "> out"
	// creates it empty before pwd writes.
	p := startProbe(t, Spec{Cmd: "/bin/pwd -P > .out.tmp && /bin/mv .out.tmp out", Dir: dir})
	b, ok := waitFile(filepath.Join(dir, "out"), 20*time.Second)
	_ = p.Close()
	real, _ := filepath.EvalSymlinks(dir)
	if !ok || strings.TrimSpace(string(b)) != real {
		t.Fatalf("pwd = %q, want %q", b, real)
	}
}

func TestReadWriteThroughTheChild(t *testing.T) {
	p := startProbe(t, Spec{Cmd: "exec /bin/cat"})
	if _, err := p.Write([]byte("ping\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := ioReadFull(p, buf); err != nil || string(buf) != "ping\n" {
		t.Fatalf("read %q, %v", buf, err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
}

func ioReadFull(p *Proc, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := p.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func TestCloseUnblocksReadAndWriteAndIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	p := startProbe(t, Spec{Cmd: shPidfile(dir, "child.pid") + "; exec /bin/sleep 60"})
	pid := readPid(t, dir, "child.pid")
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := p.Read(make([]byte, 10))
		errs <- err
	}()
	go func() {
		defer wg.Done()
		chunk := make([]byte, 64<<10)
		for {
			if _, err := p.Write(chunk); err != nil {
				errs <- err
				return
			}
		}
	}()
	time.Sleep(100 * time.Millisecond) // let both block: the child never reads or writes
	took, err := timedClose(p)
	if err != nil {
		t.Fatalf("Close: %v", err)
	}
	checkBound(t, took)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not unblock a pending Read or Write")
	}
	close(errs)
	for err := range errs {
		if err == nil {
			t.Error("a blocked call returned no error")
		}
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := p.Write([]byte("x")); err == nil {
		t.Error("Write after Close succeeded")
	}
	assertGone(t, pid)
}

// TestKilledByContextEnd mirrors mcpclient's guard: the caller closes the Conn when its ctx
// ends. Start adds no hook of its own (D5).
func TestKilledByContextEnd(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	p := startProbe(t, Spec{Cmd: shPidfile(dir, "child.pid") + "; exec /bin/sleep 60"})
	closed := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() { closed <- p.Close() })
	defer stop()
	pid := readPid(t, dir, "child.pid")
	cancel()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(killBound + slack):
		t.Fatal("Close after ctx end did not return")
	}
	assertGone(t, pid)
}

func TestNoControllingTerminal(t *testing.T) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		t.Skip("this process has no controlling terminal, so the check proves nothing:", err)
	}
	_ = f.Close()
	dir := t.TempDir()
	p := startProbe(t, Spec{Cmd: fixtureCmd(t, "tty", dir)})
	b, ok := waitFile(filepath.Join(dir, "tty"), 20*time.Second)
	_ = p.Close()
	if !ok || !strings.HasPrefix(string(b), "error:") {
		t.Fatalf("the child opened /dev/tty: %q", b)
	}
}

func TestTreeKill(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cmd   func(t *testing.T, dir string) string
		pids  []string // files with one pid each
		bound time.Duration
		// graced: a SIGTERM-ignoring tree waits out the grace Close actually used.
		graced bool
	}{
		{"sleep forever", func(_ *testing.T, dir string) string {
			return shPidfile(dir, "child.pid") + "; exec /bin/sleep 60"
		}, []string{"child.pid"}, killBound, false},
		{"ignores SIGTERM", func(_ *testing.T, dir string) string {
			return "trap '' TERM; " + shPidfile(dir, "child.pid") + "; exec /bin/sleep 60"
		}, []string{"child.pid"}, killBound, true},
		{"grandchild", func(t *testing.T, dir string) string {
			return fixtureCmd(t, "spawn", dir, "0", "0")
		}, []string{"middle.pid", "grandchild.pid"}, killBound, false},
		{"setsid grandchild", func(t *testing.T, dir string) string {
			return fixtureCmd(t, "spawn", dir, "1", "0")
		}, []string{"middle.pid", "grandchild.pid"}, killBound, false},
		{"double-fork orphan in the group", func(t *testing.T, dir string) string {
			return fixtureCmd(t, "spawn", dir, "0", "1") + "; exec /bin/sleep 60"
		}, []string{"grandchild.pid"}, killBound, false},
		{"descendant ignoring SIGTERM, short bound", func(_ *testing.T, dir string) string {
			return "/bin/sh -c " + sq("trap '' TERM; "+shPidfile(dir, "gc.pid")+"; exec /bin/sleep 60") + " & " +
				shPidfile(dir, "child.pid") + "; wait"
		}, []string{"child.pid", "gc.pid"}, time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shrinkKillBound(t, tc.bound)
			dir := t.TempDir()
			p := startProbe(t, Spec{Cmd: tc.cmd(t, dir)})
			var pids []int
			for _, f := range tc.pids {
				pids = append(pids, readPid(t, dir, f))
			}
			took, err := timedClose(p)
			if err != nil {
				t.Fatalf("Close: %v", err)
			}
			checkBound(t, took)
			if tc.graced && (p.grace <= 0 || took < p.grace) {
				t.Errorf("Close took %v; a SIGTERM-ignoring child must get the %v grace first", took, p.grace)
			}
			assertGone(t, pids...)
		})
	}
}

func TestForkLoopIsStopped(t *testing.T) {
	dir := t.TempDir()
	d := sq(dir)
	// Ignores SIGTERM, so only the freeze and SIGKILL stop it; the subshell keeps forking
	// while Close runs.
	cmd := "trap '' TERM; i=0; while [ $i -lt 60 ]; do /bin/sleep 60 & echo $! >> " + d + "/pids; i=$((i+1)); done; " +
		"( j=0; while [ $j -lt 400 ]; do /bin/sleep 60 & echo $! >> " + d + "/pids; j=$((j+1)); /bin/sleep 0.01; done; wait ) & " +
		shPidfile(dir, "child.pid") + "; wait"
	p := startProbe(t, Spec{Cmd: cmd})
	pid := readPid(t, dir, "child.pid")
	for end := time.Now().Add(20 * time.Second); len(readPids(dir, "pids")) < 80; {
		if time.Now().After(end) {
			t.Fatal("the fork loop never got going")
		}
		time.Sleep(20 * time.Millisecond)
	}
	took, err := timedClose(p)
	if err != nil {
		t.Fatalf("Close: %v", err)
	}
	checkBound(t, took)
	pids := readPids(dir, "pids")
	n := len(pids)
	time.Sleep(200 * time.Millisecond)
	if m := len(readPids(dir, "pids")); m != n {
		t.Errorf("the loop still forks after Close: %d pids, then %d", n, m)
	}
	assertGone(t, append(pids, pid)...)
}

// TestOrphanHoldingStderr: a setsid'd grandchild whose parent exits holds the server's stderr.
// Linux adopts it (subreaper) and kills it. On macOS it is re-parented to launchd in its own
// session, so no walk finds it; the held stderr gives it away, Close still returns within the
// bound and Err reports it.
func TestOrphanHoldingStderr(t *testing.T) {
	shrinkKillBound(t, time.Second)
	dir := t.TempDir()
	p := startProbe(t, Spec{Cmd: fixtureCmd(t, "spawn", dir, "1", "1") + "; exec /bin/sleep 60"})
	gc := readPid(t, dir, "grandchild.pid")
	t.Cleanup(func() { _ = syscall.Kill(gc, syscall.SIGKILL) })
	middle := readPid(t, dir, "middle.pid")
	for end := time.Now().Add(10 * time.Second); pidAlive(middle); {
		if time.Now().After(end) {
			t.Fatal("the grandchild was never orphaned")
		}
		time.Sleep(10 * time.Millisecond)
	}
	took, err := timedClose(p)
	checkBound(t, took)
	if adoptsOrphans {
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
		assertGone(t, gc)
		return
	}
	if err == nil || !strings.Contains(err.Error(), "stderr") {
		t.Fatalf("Close = %v, want a containment error naming the held stderr", err)
	}
	if !errors.Is(p.Err(), err) && p.Err().Error() != err.Error() {
		t.Fatalf("Err() = %v, Close = %v", p.Err(), err)
	}
}

func TestFailedWalkSetsErr(t *testing.T) {
	shrinkKillBound(t, time.Second)
	dir := t.TempDir()
	p := startProbe(t, Spec{Cmd: shPidfile(dir, "child.pid") + "; exec /bin/sleep 60"})
	pid := readPid(t, dir, "child.pid")
	// The listing is forced to fail, so Close cannot reap an adopted mv: let the shell reap it and
	// exec first (cli#89).
	waitExec(t, pid, "sleep")
	// Set after startProbe, so its cleanup runs after startProbe's Close: a Fatal above never leaves
	// a probe closed with a failing listing (cli#89).
	walkHook = func() error { return errors.New("injected walk failure") }
	t.Cleanup(func() { walkHook = nil })
	took, err := timedClose(p)
	checkBound(t, took)
	if err == nil || !strings.Contains(err.Error(), "injected walk failure") {
		t.Fatalf("Close = %v, want the walk failure", err)
	}
	if p.Err() == nil {
		t.Fatal("Err() is nil after a failed walk")
	}
	// cli#82: a real listing failure carries the sentinel, and the repeats collapse to one entry.
	u, ok := p.Err().(interface{ Unwrap() []error })
	if !ok || len(u.Unwrap()) != 1 {
		t.Fatalf("Err() = %v, want exactly one entry", p.Err())
	}
	e := u.Unwrap()[0]
	if !errors.Is(e, ErrListUnavailable) {
		t.Errorf("entry %q does not wrap ErrListUnavailable", e)
	}
	if !regexp.MustCompile(` \(\d+ times\)$`).MatchString(e.Error()) {
		t.Errorf("entry %q: the repeated walk failure was not counted", e)
	}
	walkHook = nil
	assertGone(t, pid) // the group kill still ran
}

func TestTailAfterClose(t *testing.T) {
	dir := t.TempDir()
	env := append(baseEnv(), "MY_TOKEN=tok-abcdef-123")
	p := startProbe(t, Spec{
		Cmd:     `printf 'starting\ntoken is %s\n' "$MY_TOKEN" >&2; ` + shPidfile(dir, "child.pid") + "; exec /bin/sleep 60",
		Env:     env,
		Secrets: map[string]string{"MY_TOKEN": "tok-abcdef-123"},
	})
	readPid(t, dir, "child.pid")
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if got, want := p.Tail(), "starting\ntoken is <redacted:MY_TOKEN>\n"; got != want {
		t.Fatalf("Tail = %q, want %q", got, want)
	}
}

// TestOwnSessionFailureFailsStart: without our own session ID the Linux orphan filter cannot
// tell the server's orphans from ours, so Start fails closed and releases the mutex.
func TestOwnSessionFailureFailsStart(t *testing.T) {
	old := getsid
	getsid = func() (int, error) { return 0, errors.New("injected getsid failure") }
	t.Cleanup(func() { getsid = old })
	if p, err := Start(context.Background(), Spec{Cmd: "exec /bin/sleep 60", Env: baseEnv()}); err == nil || !strings.Contains(err.Error(), "injected getsid failure") {
		if p != nil {
			_ = p.Close()
		}
		t.Fatalf("Start = %v, want it to fail closed on the session lookup", err)
	}
	getsid = old
	p := startProbe(t, Spec{Cmd: "exit 0"})
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
}

// cli#82: the same listing failure repeats on every walk; Err reports each distinct cause once,
// with a count, and every entry still matches the sentinel through errors.Is.
func TestFailDedupes(t *testing.T) {
	p := &Proc{}
	for range 3 {
		p.fail(fmt.Errorf("%w: ps: boom", ErrListUnavailable))
	}
	p.fail(errors.New("probe: containment: survivor 42"))
	u, ok := p.Err().(interface{ Unwrap() []error })
	if !ok {
		t.Fatalf("Err() = %T, want a multi-error", p.Err())
	}
	es := u.Unwrap()
	if len(es) != 2 {
		t.Fatalf("%d entries, want 2: %v", len(es), es)
	}
	if !strings.HasSuffix(es[0].Error(), " (3 times)") || !errors.Is(es[0], ErrListUnavailable) {
		t.Errorf("first entry %q", es[0])
	}
	if es[1].Error() != "probe: containment: survivor 42" {
		t.Errorf("second entry %q", es[1])
	}
	// One already-wrapped failure is one entry: the outer Join must not be flattened further.
	q := &Proc{}
	q.fail(fmt.Errorf("%w: %w", ErrListUnavailable, errors.New("ps: boom")))
	if u, ok := q.Err().(interface{ Unwrap() []error }); !ok || len(u.Unwrap()) != 1 {
		t.Errorf("one wrapped failure: Err() = %v, want exactly one entry", q.Err())
	}
	if (&Proc{}).Err() != nil {
		t.Error("a fresh Proc has an error")
	}
}
