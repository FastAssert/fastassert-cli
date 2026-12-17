//go:build linux || darwin

package probe

import (
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// TestGroupSignalOnlyWhileTheGroupLives: once the direct child is reaped and the last snapshot
// showed no member of its group, the group ID may belong to someone else; sendAll must not
// signal it.
func TestGroupSignalOnlyWhileTheGroupLives(t *testing.T) {
	other := exec.Command("/bin/sleep", "60")
	other.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // its own group, pgid == its pid
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Process.Kill(); _ = other.Wait() })
	done := make(chan struct{})
	close(done)
	p := &Proc{pid: other.Process.Pid, done: done, group: false}
	p.sendAll(map[int]pinfo{}, syscall.SIGKILL)
	time.Sleep(100 * time.Millisecond)
	if !pidAlive(other.Process.Pid) {
		t.Fatal("sendAll signalled a group it no longer owned")
	}
	p.group = true // the last snapshot still showed a member: the group is ours
	p.sendAll(map[int]pinfo{}, syscall.SIGKILL)
	if err := other.Wait(); err == nil {
		t.Fatal("the group signal was not sent while the group was live")
	}
}

func TestSeeTracksTheGroup(t *testing.T) {
	p := &Proc{pid: 100, group: true}
	p.see(map[int]pinfo{5: {pgid: 7}})
	if p.group {
		t.Fatal("a snapshot with no member of group 100 left it marked live")
	}
	p.see(map[int]pinfo{5: {pgid: 100}})
	if !p.group {
		t.Fatal("a snapshot with a member of group 100 left it marked gone")
	}
}

// TestSettleNeedsTwoCleanScans: settle returns only after two consecutive scans find nothing, so
// a zombie re-parented right after one scan is still reaped by the next.
func TestSettleNeedsTwoCleanScans(t *testing.T) {
	scans := 0
	walkHook = func() error { scans++; return nil }
	t.Cleanup(func() { walkHook = nil })
	done := make(chan struct{})
	close(done)
	p := &Proc{pid: 1 << 30, done: done} // no process has this group or pid
	p.settle(map[int]pinfo{}, time.Now().Add(5*time.Second))
	walkHook = nil
	if err := p.Err(); err != nil {
		t.Fatal(err)
	}
	if scans != 2 {
		t.Fatalf("settle took %d scans of a clean tree, want 2", scans)
	}
}

// TestSettleStopsAtTheDeadline (#52): when the deadline passes during the sleep after the first
// clean scan, settle returns without a second scan; a second one could fail (a slow listing) and
// turn a clean tree into a containment error.
func TestSettleStopsAtTheDeadline(t *testing.T) {
	scans := 0
	walkHook = func() error { scans++; return nil }
	deadline := time.Now().Add(2 * time.Second)
	sleep = func(time.Duration) { time.Sleep(time.Until(deadline) + time.Millisecond) }
	t.Cleanup(func() { walkHook = nil; sleep = time.Sleep })
	done := make(chan struct{})
	close(done)
	p := &Proc{pid: 1 << 30, done: done} // no process has this group or pid
	p.settle(map[int]pinfo{}, deadline)
	walkHook = nil
	if err := p.Err(); err != nil {
		t.Fatal(err)
	}
	if scans != 1 {
		t.Fatalf("settle took %d scans when the deadline passed after the first, want 1", scans)
	}
}
