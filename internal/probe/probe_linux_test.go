//go:build linux

package probe

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func isZombie(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat") //nolint:gosec // G304: /proc
	if err != nil {
		return false
	}
	in, err := parseStat(b)
	return err == nil && (in.state == 'Z' || in.state == 'X')
}

// checkReaped fails if any zombie child of this process is left: Close must reap every
// orphan it adopted (subreaper).
func checkReaped(t *testing.T) {
	t.Helper()
	snap, err := snapshot(time.Now().Add(time.Second))
	if err != nil {
		t.Fatalf("cannot read /proc: %v", err)
	}
	self := os.Getpid()
	for pid, in := range snap {
		if in.ppid == self && (in.state == 'Z' || in.state == 'X') {
			t.Errorf("zombie child %d (%s) of the test process was not reaped by Close", pid, commOf(pid))
		}
	}
}

// waitExec waits until pid runs comm. shPidfile writes the pid file with /bin/mv and then execs;
// until the exec, the shell may still be reaping mv, and a group kill in that window leaves mv
// re-parented to this test process (cli#89).
func waitExec(t *testing.T, pid int, comm string) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); commOf(pid) != comm; {
		if time.Now().After(end) {
			t.Fatalf("pid %d never became %q (it is %q)", pid, comm, commOf(pid))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// commOf is pid's command name from /proc/<pid>/stat (readable for a zombie), for diagnosing cli#89.
func commOf(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat") //nolint:gosec // G304: /proc
	if err != nil {
		return "?"
	}
	i, j := strings.IndexByte(string(b), '('), strings.LastIndexByte(string(b), ')')
	if i < 0 || j <= i {
		return "?"
	}
	return string(b[i+1 : j])
}

// parentOf polls pid's parent until it is want or 10 s pass, and returns the last one read. A
// re-exec'd middle is a multi-threaded Go process: /proc shows its leader as a zombie while its
// other threads are still exiting, and its children move to the subreaper only after the last.
func parentOf(pid, want int) (int, error) {
	end := time.Now().Add(10 * time.Second)
	for {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat") //nolint:gosec // G304: /proc
		if err != nil {
			return 0, err
		}
		in, err := parseStat(b)
		if err != nil || in.ppid == want || time.Now().After(end) {
			return in.ppid, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDoubleForkOrphanIsAdoptedAndKilled(t *testing.T) {
	for _, setsid := range []string{"0", "1"} {
		t.Run("setsid="+setsid, func(t *testing.T) {
			dir := t.TempDir()
			// The direct child is the middle process itself; it exits once the grandchild runs.
			p := startProbe(t, Spec{Cmd: "exec " + fixtureCmd(t, "spawn", dir, setsid, "1")})
			gc := readPid(t, dir, "grandchild.pid")
			middle := readPid(t, dir, "middle.pid")
			for end := time.Now().Add(10 * time.Second); pidAlive(middle); {
				if time.Now().After(end) {
					t.Fatal("the middle process never exited")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if ppid, err := parentOf(gc, os.Getpid()); err != nil || ppid != os.Getpid() {
				t.Fatalf("orphan %d has parent %d (%v); want this process (the subreaper)", gc, ppid, err)
			}
			took, err := timedClose(p)
			if err != nil {
				t.Fatalf("Close: %v", err)
			}
			checkBound(t, took)
			assertGone(t, gc)
		})
	}
}

func TestChildCannotReadParentEnviron(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("uid 0 can read any process's environ; the dumpable check needs an unprivileged runner")
	}
	dir := t.TempDir()
	p := startProbe(t, Spec{Cmd: fixtureCmd(t, "environ", dir, strconv.Itoa(os.Getpid()))})
	b, ok := waitFile(filepath.Join(dir, "environ"), 20*time.Second)
	_ = p.Close()
	if !ok || !strings.HasPrefix(string(b), "error:") {
		t.Fatalf("the server read the probe's /proc/<pid>/environ (%q): PR_SET_DUMPABLE 0 did not hold", b)
	}
}

func TestPreexistingChildSurvivesClose(t *testing.T) {
	helper := exec.Command("/bin/sleep", "60")
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = helper.Process.Kill(); _ = helper.Wait() })
	dir := t.TempDir()
	p := startProbe(t, Spec{Cmd: shPidfile(dir, "child.pid") + "; exec /bin/sleep 60"})
	pid := readPid(t, dir, "child.pid")
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	assertGone(t, pid)
	if !pidAlive(helper.Process.Pid) {
		t.Fatalf("Close killed pid %d, a child this process had before Start", helper.Process.Pid)
	}
}

// TestMeasureContainment logs what the runner offers (D8): whether the subreaper adopts
// orphans and whether a writable delegated cgroup v2 subtree exists (for a later cgroup.kill).
// It measures; it fails only when it cannot run.
func TestMeasureContainment(t *testing.T) {
	if err := setup(); err != nil {
		t.Fatalf("setup: %v", err)
	}
	var v int32
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prGetChildSubreaper, uintptr(unsafe.Pointer(&v)), 0); e != 0 { //nolint:gosec // G103: prctl writes the int at &v
		t.Logf("subreaper: PR_GET_CHILD_SUBREAPER failed: %v", e)
	} else {
		t.Logf("subreaper: PR_GET_CHILD_SUBREAPER = %d", v)
	}
	dir := t.TempDir()
	p := startProbe(t, Spec{Cmd: "exec " + fixtureCmd(t, "spawn", dir, "1", "1")})
	gc := readPid(t, dir, "grandchild.pid")
	middle := readPid(t, dir, "middle.pid")
	for end := time.Now().Add(10 * time.Second); pidAlive(middle) && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if ppid, err := parentOf(gc, os.Getpid()); err == nil {
		t.Logf("subreaper: a setsid double-fork orphan has parent %d (this process is %d): adopted=%v", ppid, os.Getpid(), ppid == os.Getpid())
	} else {
		t.Logf("subreaper: cannot read the orphan: %v", err)
	}
	took, err := timedClose(p)
	t.Logf("close: took %v, containment error %v", took, err)

	cg, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Logf("cgroup: cannot read /proc/self/cgroup: %v", err)
		return
	}
	t.Logf("cgroup: /proc/self/cgroup = %q", strings.TrimSpace(string(cg)))
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		t.Logf("cgroup: no cgroup v2 unified hierarchy at /sys/fs/cgroup (%v)", err)
		return
	}
	var rel string
	for _, l := range strings.Split(string(cg), "\n") {
		if r, ok := strings.CutPrefix(l, "0::"); ok {
			rel = r
		}
	}
	base := filepath.Join("/sys/fs/cgroup", rel)
	for _, f := range []string{"", "cgroup.procs", "cgroup.subtree_control", "cgroup.kill"} {
		path := filepath.Join(base, f)
		_, statErr := os.Stat(path) //nolint:gosec // G703: a /sys/fs/cgroup path from /proc/self/cgroup
		t.Logf("cgroup: %s exists=%v writable=%v", path, statErr == nil, syscall.Access(path, 2) == nil)
	}
	sub := filepath.Join(base, fmt.Sprintf("fastassert-measure-%d", os.Getpid()))
	if err := os.Mkdir(sub, 0o755); err != nil { //nolint:gosec // G301: a cgroup directory, removed below
		t.Logf("cgroup: delegated subtree NOT available: mkdir %s: %v", sub, err)
		return
	}
	t.Logf("cgroup: delegated subtree available: created %s", sub)
	if err := os.Remove(sub); err != nil { //nolint:gosec // G703: the directory created above
		t.Logf("cgroup: could not remove %s: %v", sub, err)
	}
}

// TestLaterChildOfThisProcessSurvivesClose: a child another goroutine starts after Start (git,
// say) keeps this process's session, so it is not the server's: Close neither kills it nor
// reaps it (its owner's Wait must see the real status, not ECHILD).
func TestLaterChildOfThisProcessSurvivesClose(t *testing.T) {
	dir := t.TempDir()
	p := startProbe(t, Spec{Cmd: shPidfile(dir, "child.pid") + "; exec /bin/sleep 60"})
	pid := readPid(t, dir, "child.pid")
	sleeper := exec.Command("/bin/sleep", "60")
	quick := exec.Command("/bin/sh", "-c", "exit 3")
	for _, c := range []*exec.Cmd{sleeper, quick} {
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() })
	for end := time.Now().Add(10 * time.Second); !isZombie(quick.Process.Pid); {
		if time.Now().After(end) {
			t.Fatal("the quick helper never exited")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !pidAlive(sleeper.Process.Pid) {
		t.Fatal("Close killed a child this process started after Start")
	}
	err := quick.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 {
		t.Fatalf("the helper's Wait = %v, want exit status 3 (Close must not reap it)", err)
	}
	assertGone(t, pid) // after quick.Wait: checkReaped would count the test's own zombie
}

// TestPreexistingChildsOrphanSurvivesClose: a child from before Start double-forks without
// setsid; its orphan is re-parented to us (the subreaper) but keeps our session, so it is not
// the server's.
func TestPreexistingChildsOrphanSurvivesClose(t *testing.T) {
	if err := setup(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	helper := exec.Command(self, fixtureArg, "spawn", dir, "0", "1") //nolint:gosec // G204: fixture re-exec
	helper.Env = []string{"GORACE=atexit_sleep_ms=0"}
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = helper.Wait() }) // reaped even when the test fails before its own Wait
	p := startProbe(t, Spec{Cmd: shPidfile(dir, "child.pid") + "; exec /bin/sleep 60"})
	pid := readPid(t, dir, "child.pid")
	gc := readPid(t, dir, "grandchild.pid")
	// The orphan is this process's child (subreaper) and Close rightly leaves it, so the test
	// reaps it; a zombie left here fails checkReaped in every later test.
	t.Cleanup(func() {
		_ = syscall.Kill(gc, syscall.SIGKILL)
		var ws syscall.WaitStatus
		_, _ = syscall.Wait4(gc, &ws, 0, nil)
	})
	_ = helper.Wait()                                          // the middle exits once the grandchild runs
	b, _ := os.ReadFile("/proc/" + strconv.Itoa(gc) + "/stat") //nolint:gosec // G304: /proc
	if in, err := parseStat(b); err != nil || in.ppid != os.Getpid() {
		t.Fatalf("orphan %d has parent %+v (%v); want this process (the subreaper)", gc, in, err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	assertGone(t, pid)
	if !pidAlive(gc) {
		t.Fatal("Close killed the orphan of a child this process had before Start")
	}
}

// TestSignalGoneMember: signalling a pid that no longer exists is not a containment error.
func TestSignalGoneMember(t *testing.T) {
	c := exec.Command("/bin/true")
	if err := c.Run(); err != nil {
		t.Fatal(err)
	}
	if err := signalMember(c.Process.Pid, 1, syscall.SIGKILL); err != nil {
		t.Fatalf("signalMember on a reaped pid: %v", err)
	}
}
