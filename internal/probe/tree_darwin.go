//go:build darwin

package probe

import (
	"fmt"
	"os"
	"syscall"
	"time"
)

// macOS has no subreaper: an orphan goes to launchd. A setsid double-fork orphan is out of the
// group and the tree, so the walk cannot see it (D14); Close catches one that holds stderr.
// Pid reuse between the walk and a signal is not guarded on macOS (no pidfd); accepted (D9).
const adoptsOrphans = false

func setup() error { return nil }

func sysProcAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }

func preexisting() (map[int]uint64, error) { return nil, nil }

func childStart(int) uint64 { return 0 }

// snapshot reads the process table once through kinfoRead (cli#81). The deadline is unused:
// one read always runs, and x/sys retries ENOMEM (a growing table) itself, without a deadline. A table
// without this process or pid 1 is not one the walk can trust, so it is refused (fail closed).
func snapshot(time.Time) (map[int]pinfo, error) {
	ks, err := kinfoRead()
	if err != nil {
		return nil, fmt.Errorf("sysctl kern.proc.all: %w", err)
	}
	m := fromKinfo(ks)
	if _, ok := m[os.Getpid()]; !ok {
		return nil, fmt.Errorf("sysctl kern.proc.all: %d entries without this process", len(ks))
	}
	if _, ok := m[1]; !ok {
		return nil, fmt.Errorf("sysctl kern.proc.all: %d entries without pid 1", len(ks))
	}
	return m, nil
}

// ownSid: macOS never adopts orphans, so the session filter is unused there.
func ownSid() (int, error) { return 0, nil }

// signalMember: a failed kill means the process is gone or no longer ours (EPERM after reuse).
func signalMember(pid int, _ uint64, sig syscall.Signal) error {
	_ = syscall.Kill(pid, sig)
	return nil
}

// alive counts a zombie as alive; launchd reaps a killed orphan a moment later.
func alive(pid int, _ uint64) bool { return syscall.Kill(pid, 0) == nil }

func reap(int) {}
