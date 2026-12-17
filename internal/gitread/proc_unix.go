//go:build unix

package gitread

import (
	"os/exec"
	"syscall"
)

// killGroup starts git in its own process group and makes a cancel (the timeout) kill the whole
// group, so a forked grandchild cannot outlive the call or hold its pipes open (F7).
func killGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}

// killLeftovers kills what is left of git's process group after git itself exited while a
// grandchild still held its pipes (WaitDelay). The group still exists while that grandchild
// lives, so its ID cannot have been reused.
func killLeftovers(cmd *exec.Cmd) {
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
