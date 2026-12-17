//go:build !unix

package gitread

import "os/exec"

// killGroup leaves exec's default cancel (kill the process) in place; WaitDelay still bounds a
// child that holds the pipes. Windows CI is a separate follow-up.
func killGroup(*exec.Cmd) {}

// killLeftovers is a no-op: without process groups there is no handle on a grandchild.
func killLeftovers(*exec.Cmd) {}
