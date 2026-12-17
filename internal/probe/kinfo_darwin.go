//go:build darwin

package probe

import "golang.org/x/sys/unix"

// sZomb is SZOMB in <sys/proc.h>: an exited process its parent has not reaped yet.
const sZomb = 5

// kinfoRead reads the whole process table with sysctl kern.proc.all, not ps: agent sandboxes
// refuse to exec the setuid /bin/ps (cli#81). x/sys retries on ENOMEM when the table grows.
// A var so a test can feed it a table or an error.
var kinfoRead = func() ([]unix.KinfoProc, error) { return unix.SysctlKinfoProcSlice("kern.proc.all") }

// fromKinfo maps a kern.proc.all table by pid. pid 0 (kernel_task) and negative pids are never
// part of a server's tree and are skipped. The kernel lists allproc then zombproc without one
// lock, so a pid can appear twice; a live entry is never replaced by a zombie one, so a dup
// cannot hide a live process from the walk (cli#81).
func fromKinfo(ks []unix.KinfoProc) map[int]pinfo {
	out := make(map[int]pinfo, len(ks))
	for i := range ks {
		k := &ks[i]
		pid := int(k.Proc.P_pid)
		if pid <= 0 {
			continue
		}
		if have, ok := out[pid]; ok && have.state != 'Z' {
			continue
		}
		out[pid] = pinfo{ppid: int(k.Eproc.Ppid), pgid: int(k.Eproc.Pgid), state: stateOf(k.Proc.P_stat)}
	}
	return out
}

// stateOf: the walk only asks whether a process is a zombie ('Z'); every other P_stat reads as
// live ('R'), so an unknown state errs towards killing and reporting.
func stateOf(s int8) byte {
	if s == sZomb {
		return 'Z'
	}
	return 'R'
}
