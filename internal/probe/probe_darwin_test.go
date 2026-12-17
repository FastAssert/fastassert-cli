//go:build darwin

package probe

import (
	"errors"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// isZombie reads one process with sysctl kern.proc.pid, not ps: the sandbox refuses ps (cli#81).
func isZombie(pid int) bool {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	return err == nil && int(k.Proc.P_pid) == pid && k.Proc.P_stat == sZomb
}

// checkReaped: on macOS killed orphans belong to launchd, which reaps them.
func checkReaped(*testing.T) {}

// waitExec: on macOS an orphaned mv goes to launchd, so there is no zombie to avoid (cli#89).
func waitExec(*testing.T, int, string) {}

func TestMeasureContainment(t *testing.T) {
	t.Log("darwin: no subreaper and no cgroups; containment is the process-group kill plus the sysctl walk, and a setsid double-fork orphan is caught only by the stderr it holds")
}

// kinfo builds one kern.proc.all entry.
func kinfo(pid, ppid, pgid int32, stat int8) unix.KinfoProc {
	var k unix.KinfoProc
	k.Proc.P_pid, k.Proc.P_stat = pid, stat
	k.Eproc.Ppid, k.Eproc.Pgid = ppid, pgid
	return k
}

// plausible is a table snapshot accepts: this process and pid 1, plus extra.
func plausible(extra ...unix.KinfoProc) []unix.KinfoProc {
	self := int32(os.Getpid())                                                             //nolint:gosec // G115: a pid fits int32
	base := []unix.KinfoProc{kinfo(1, 0, 1, 3), kinfo(self, int32(os.Getppid()), self, 2)} //nolint:gosec // G115: a pid fits int32
	return append(base, extra...)
}

// setKinfo makes kinfoRead return ks, err until the test ends.
func setKinfo(t *testing.T, ks []unix.KinfoProc, err error) {
	t.Helper()
	old := kinfoRead
	kinfoRead = func() ([]unix.KinfoProc, error) { return ks, err }
	t.Cleanup(func() { kinfoRead = old })
}

func TestFromKinfo(t *testing.T) {
	got := fromKinfo([]unix.KinfoProc{
		kinfo(10, 1, 10, 2),
		kinfo(11, 10, 10, sZomb),
		kinfo(12, 10, 10, 3), // SSLEEP: live
		kinfo(13, 10, 10, 4), // SSTOP: live
		kinfo(14, 10, 10, 1), // SIDL: being created, live
		kinfo(-7, 1, 1, 2),   // a negative pid is skipped
	})
	want := map[int]pinfo{
		10: {ppid: 1, pgid: 10, state: 'R'},
		11: {ppid: 10, pgid: 10, state: 'Z'},
		12: {ppid: 10, pgid: 10, state: 'R'},
		13: {ppid: 10, pgid: 10, state: 'R'},
		14: {ppid: 10, pgid: 10, state: 'R'},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("fromKinfo = %v, want %v", got, want)
	}
}

// TestFromKinfoSkipsPidZero: pid 0 is kernel_task; it is never part of a server's tree.
func TestFromKinfoSkipsPidZero(t *testing.T) {
	got := fromKinfo([]unix.KinfoProc{kinfo(0, 0, 0, 2), kinfo(1, 0, 1, 3)})
	if _, ok := got[0]; ok || len(got) != 1 {
		t.Fatalf("fromKinfo = %v, want only pid 1", got)
	}
}

// TestFromKinfoDuplicatePidKeepsLive: the kernel walks allproc then zombproc without one lock,
// so a pid can appear twice; a live entry is never hidden behind a zombie one.
func TestFromKinfoDuplicatePidKeepsLive(t *testing.T) {
	live, zombie := kinfo(20, 10, 10, 2), kinfo(20, 1, 0, sZomb)
	want := pinfo{ppid: 10, pgid: 10, state: 'R'}
	for _, order := range [][]unix.KinfoProc{{live, zombie}, {zombie, live}} {
		if got := fromKinfo(order)[20]; got != want {
			t.Fatalf("fromKinfo[20] = %+v, want the live entry %+v", got, want)
		}
	}
}

// TestSnapshotRefusesImplausibleTable: a table with no entries, without this process or
// without pid 1 is not a process table the walk can trust (fail closed, B7).
func TestSnapshotRefusesImplausibleTable(t *testing.T) {
	self := int32(os.Getpid()) //nolint:gosec // G115: a pid fits int32
	for _, tc := range []struct {
		name string
		ks   []unix.KinfoProc
	}{
		{"empty", nil},
		{"no self", []unix.KinfoProc{kinfo(1, 0, 1, 3), kinfo(500, 1, 500, 2)}},
		{"no pid 1", []unix.KinfoProc{kinfo(self, 1, self, 2)}},
		{"self only as negative", []unix.KinfoProc{kinfo(1, 0, 1, 3), kinfo(-self, 1, self, 2)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setKinfo(t, tc.ks, nil)
			if m, err := snapshot(time.Now().Add(time.Second)); err == nil {
				t.Fatalf("snapshot = %v, want a refusal", m)
			}
			p := &Proc{pid: 1 << 30, done: closedChan()}
			_, err := p.snap(time.Now().Add(time.Second))
			if err == nil || !strings.Contains(err.Error(), "probe: containment: cannot list the server's processes") {
				t.Fatalf("snap = %v, want the containment listing error", err)
			}
		})
	}
}

func TestSnapshotFailureWraps(t *testing.T) {
	setKinfo(t, nil, unix.EPERM)
	p := &Proc{pid: 1 << 30, done: closedChan()}
	_, err := p.snap(time.Now().Add(time.Second))
	if !errors.Is(err, unix.EPERM) || !strings.Contains(err.Error(), "probe: containment: cannot list the server's processes") {
		t.Fatalf("snap = %v, want EPERM wrapped as a containment listing error", err)
	}
}

// TestSnapshotPastDeadlineStillReads: a deadline already past still gets one read (ported from
// the ps stand-in check; sysctl has no timeout of its own).
func TestSnapshotPastDeadlineStillReads(t *testing.T) {
	setKinfo(t, plausible(kinfo(600, 1, 600, 3)), nil)
	m, err := snapshot(time.Now().Add(-time.Second))
	if err != nil || m[600] != (pinfo{ppid: 1, pgid: 600, state: 'R'}) {
		t.Fatalf("snapshot with a past deadline = %v, %v", m, err)
	}
}

func TestSnapshotSeesSelf(t *testing.T) {
	m, err := snapshot(time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	in, ok := m[os.Getpid()]
	if !ok || in.ppid != os.Getppid() || in.pgid != syscall.Getpgrp() || in.state == 'Z' {
		t.Fatalf("snapshot[self] = %v, %v; want ppid %d pgid %d, live", in, ok, os.Getppid(), syscall.Getpgrp())
	}
	if _, ok := m[1]; !ok {
		t.Fatal("snapshot has no pid 1")
	}
}

func TestSnapshotZombieIsZ(t *testing.T) {
	cmd := exec.Command("/usr/bin/true")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Wait() }()
	pid := cmd.Process.Pid
	var in pinfo
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		m, err := snapshot(time.Now().Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if in = m[pid]; in.state == 'Z' {
			break
		}
	}
	if in.state != 'Z' || in.ppid != os.Getpid() {
		t.Fatalf("unreaped child = %v, want state Z with this process as parent", in)
	}
	if !isZombie(pid) {
		t.Fatal("isZombie = false for an unreaped child")
	}
}

func closedChan() chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}

// TestSnapRefusesMissingServer: snap applies serverListed to the sysctl table (the cases are
// in proc_unix_test.go, shared with Linux).
func TestSnapRefusesMissingServer(t *testing.T) {
	setKinfo(t, plausible(), nil)
	p := &Proc{pid: 1 << 30, done: make(chan struct{})}
	_, err := p.snap(time.Now().Add(time.Second))
	if !errors.Is(err, ErrListUnavailable) || !strings.Contains(err.Error(), missingServer) {
		t.Fatalf("snap = %v, want %q", err, missingServer)
	}
}

// TestListFailureSetsErrAndStillKillsTheGroup (was TestPSFailureSetsErrAndStillKillsTheGroup):
// a failed process listing is a containment error, and the group kill still runs.
func TestListFailureSetsErrAndStillKillsTheGroup(t *testing.T) {
	shrinkKillBound(t, time.Second)
	setKinfo(t, nil, unix.EPERM)
	dir := t.TempDir()
	p := startProbe(t, Spec{Cmd: shPidfile(dir, "child.pid") + "; exec /bin/sleep 60"})
	pid := readPid(t, dir, "child.pid")
	took, err := timedClose(p)
	checkBound(t, took)
	if !errors.Is(err, unix.EPERM) || !strings.Contains(err.Error(), "cannot list the server's processes") {
		t.Fatalf("Close = %v, want the listing failure", err)
	}
	if !errors.Is(p.Err(), ErrListUnavailable) {
		t.Errorf("Err() = %v, want it to wrap ErrListUnavailable", p.Err())
	}
	assertGone(t, pid)
}

// TestUnlistedServerKeepsGroupKill: once a listing missed the unreaped server, later listings on
// that Proc are refused too. A later listing taken after the reap could otherwise pass, clear
// p.group through see, and let the SIGKILL fallback skip kill(-pid), leaving a SIGTERM-ignoring
// group member frozen but alive (cli#81).
func TestUnlistedServerKeepsGroupKill(t *testing.T) {
	shrinkKillBound(t, time.Second)
	dir := t.TempDir()
	gc := "/bin/sh -c " + sq("trap '' TERM; "+shPidfile(dir, "gc.pid")+"; exec /bin/sleep 60") + " >/dev/null 2>&1 & exec /bin/sleep 60"
	p := startProbe(t, Spec{Cmd: gc})
	pid := readPid(t, dir, "gc.pid")
	setKinfo(t, plausible(), nil) // a plausible table that shows neither the server nor its group
	took, err := timedClose(p)
	checkBound(t, took)
	if err == nil || !strings.Contains(err.Error(), missingServer) {
		t.Fatalf("Close = %v, want %q", err, missingServer)
	}
	assertGone(t, pid)
}
