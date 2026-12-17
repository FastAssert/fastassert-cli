//go:build linux

package probe

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// Linux adopts orphans: the probe process is a child subreaper, so a double-fork orphan is
// re-parented to us and found by the walk.
const adoptsOrphans = true

// Raw syscall and prctl numbers; stdlib only, no x/sys.
const (
	sysPidfdOpen        = 434 // pidfd_open(2): the same number on every Linux architecture
	sysPidfdSendSignal  = 424 // pidfd_send_signal(2): likewise
	prSetDumpable       = 4   // PR_SET_DUMPABLE
	prSetChildSubreaper = 36  // PR_SET_CHILD_SUBREAPER
	prGetChildSubreaper = 37  // PR_GET_CHILD_SUBREAPER (measurement test)
)

var (
	setupOnce sync.Once
	setupErr  error
)

// setup runs once per process: not dumpable, so a same-uid server cannot read our
// /proc/<pid>/environ or ptrace us (S1); and a child subreaper, so orphans come back to us.
// Both are process-wide, so the calling thread does not matter.
func setup() error {
	setupOnce.Do(func() {
		if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); e != 0 {
			setupErr = fmt.Errorf("probe: prctl(PR_SET_DUMPABLE, 0): %w", e)
			return
		}
		if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0); e != 0 {
			setupErr = fmt.Errorf("probe: prctl(PR_SET_CHILD_SUBREAPER, 1): %w", e)
		}
	})
	return setupErr
}

// sysProcAttr: a new session, and SIGKILL to the direct child if we die (D6). Pdeathsig fires
// when the forking thread exits; the probe never calls LockOSThread, so Go never retires that
// thread while we live.
func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL}
}

// preexisting records this process's children before Start as (pid, starttime), so the walk
// never touches them or their descendants (F4, G6).
func preexisting() (map[int]uint64, error) {
	snap, err := snapshot(time.Time{})
	if err != nil {
		return nil, err
	}
	self := os.Getpid()
	out := map[int]uint64{}
	for pid, in := range snap {
		if in.ppid == self {
			out[pid] = in.start
		}
	}
	return out, nil
}

func childStart(pid int) uint64 {
	in, ok := stat(pid)
	if !ok {
		return 0
	}
	return in.start
}

// stat reads one /proc/<pid>/stat; ok is false when the process is gone or unreadable.
func stat(pid int) (pinfo, bool) {
	in, ok, err := readStat(statReader(strconv.Itoa(pid)))
	return in, ok && err == nil
}

func statReader(pid string) func() ([]byte, error) {
	return func() ([]byte, error) {
		return os.ReadFile("/proc/" + pid + "/stat") //nolint:gosec // G304: a /proc path built from an integer
	}
}

// ownSid is this process's session ID, from getsid(0) (syscall.SYS_GETSID; the syscall
// package has no wrapper on Linux). An error fails Start: without it the orphan filter could
// not tell the server's orphans from ours.
func ownSid() (int, error) {
	sid, _, e := syscall.RawSyscall(syscall.SYS_GETSID, 0, 0, 0)
	if e != 0 {
		return 0, e
	}
	return int(sid), nil //nolint:gosec // G115: a pid from the kernel
}

// snapshot walks /proc. A process that exits mid-walk is skipped (readStat); any other read
// error or a stat that stays malformed fails the walk. Reading /proc does not block, so the
// deadline is not needed.
func snapshot(time.Time) (map[int]pinfo, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	out := map[int]pinfo{}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		in, ok, err := readStat(statReader(e.Name()))
		if err != nil {
			return nil, fmt.Errorf("/proc/%d/stat: %w", pid, err)
		}
		if ok {
			out[pid] = in
		}
	}
	return out, nil
}

// signalMember signals one descendant only if it is still the process the walk saw (S8, F10,
// T5): pidfd_open, re-read its starttime, and only on a match pidfd_send_signal. A reused pid
// is never signalled. Without pidfd (ENOSYS: kernel < 5.3; EPERM: an old container seccomp
// profile) it falls back to the starttime check + kill. A gone process is not an error; any
// other failure is a containment error.
func signalMember(pid int, start uint64, sig syscall.Signal) error {
	fd, _, e := syscall.Syscall(sysPidfdOpen, uintptr(pid), 0, 0) //nolint:gosec // G115: a positive pid
	switch e {
	case 0:
	case syscall.ESRCH:
		return nil
	case syscall.ENOSYS, syscall.EPERM:
		if in, ok := stat(pid); ok && in.start == start {
			if err := syscall.Kill(pid, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
				return fmt.Errorf("probe: containment: kill(%d, %v): %w", pid, sig, err)
			}
		}
		return nil
	default:
		return fmt.Errorf("probe: containment: pidfd_open(%d): %w", pid, e)
	}
	defer func() { _ = syscall.Close(int(fd)) }() //nolint:gosec // G115: an fd from the kernel
	if in, ok := stat(pid); !ok || in.start != start {
		return nil
	}
	if _, _, e := syscall.Syscall6(sysPidfdSendSignal, fd, uintptr(sig), 0, 0, 0, 0); e != 0 && e != syscall.ESRCH {
		return fmt.Errorf("probe: containment: pidfd_send_signal(%d, %v): %w", pid, sig, e)
	}
	return nil
}

// alive: present, the same process (starttime), and not a zombie.
func alive(pid int, start uint64) bool {
	in, ok := stat(pid)
	return ok && in.start == start && in.state != 'Z' && in.state != 'X'
}

// reap collects one adopted zombie by pid, never with -1, so nobody else's child is taken.
func reap(pid int) {
	var ws syscall.WaitStatus
	_, _ = syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
}
