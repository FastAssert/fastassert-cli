//go:build linux || darwin

package probe

import (
	"context"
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
)

// fixtureArg makes the test binary a fixture. The mode comes from argv because the probe gives
// the child a clean environment: an env-var switch would never arrive, which is itself under test.
const fixtureArg = "__probe_fixture__"

// fixtureLife bounds every fixture, so one that escapes a failed test still ends.
const fixtureLife = 2 * time.Minute

func TestMain(m *testing.M) {
	if len(os.Args) > 3 && os.Args[1] == fixtureArg {
		os.Exit(fixture(os.Args[2], os.Args[3:]))
	}
	os.Exit(m.Run())
}

// fixture is the child side. Every mode reports into the directory args[0].
func fixture(mode string, args []string) int {
	dir := args[0]
	switch mode {
	case "env": // the environment it was given
		report(dir, "env", strings.Join(os.Environ(), "\n"))
	case "tty": // whether it can reach a controlling terminal
		f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err == nil {
			_ = f.Close()
			report(dir, "tty", "opened")
		} else {
			report(dir, "tty", "error: "+err.Error())
		}
	case "environ": // whether it can read the parent's environment (args[1] is the test's pid)
		if _, err := os.ReadFile("/proc/" + args[1] + "/environ"); err == nil { //nolint:gosec // G304: fixture
			report(dir, "environ", "read")
		} else {
			report(dir, "environ", "error: "+err.Error())
		}
	case "sleep": // report a pid under args[1], then sleep
		report(dir, args[1]+".pid", strconv.Itoa(os.Getpid()))
		time.Sleep(fixtureLife)
	case "spawn": // args: setsid (0/1), orphan (0/1). Starts a grandchild that holds stderr.
		self, err := os.Executable()
		if err != nil {
			return 1
		}
		cmd := exec.Command(self, fixtureArg, "sleep", dir, "grandchild") //nolint:gosec // G204: fixture re-exec
		cmd.Stderr = os.Stderr
		if args[1] == "1" {
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		}
		if err := cmd.Start(); err != nil {
			return 1
		}
		report(dir, "middle.pid", strconv.Itoa(os.Getpid()))
		if args[2] == "1" {
			waitFile(filepath.Join(dir, "grandchild.pid"), 30*time.Second)
			return 0 // the grandchild is now an orphan
		}
		time.Sleep(fixtureLife)
	default:
		return 2
	}
	return 0
}

// report writes name atomically, so a reader never sees half a file.
func report(dir, name, body string) {
	tmp := filepath.Join(dir, "."+name+".tmp")
	if os.WriteFile(tmp, []byte(body), 0o600) == nil { //nolint:gosec // G703: fixture writing into the test's temp dir
		_ = os.Rename(tmp, filepath.Join(dir, name)) //nolint:gosec // G703: likewise
	}
}

func waitFile(path string, d time.Duration) ([]byte, bool) {
	end := time.Now().Add(d)
	for {
		b, err := os.ReadFile(path) //nolint:gosec // G304: test temp dir
		if err == nil {
			return b, true
		}
		if time.Now().After(end) {
			return nil, false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// sq quotes s for /bin/sh.
func sq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// fixtureCmd is the shell command that runs this test binary in a fixture mode.
func fixtureCmd(t *testing.T, mode string, args ...string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	parts := []string{sq(self), fixtureArg, mode}
	for _, a := range args {
		parts = append(parts, sq(a))
	}
	return strings.Join(parts, " ")
}

// baseEnv is a minimal child env. GORACE: a -race fixture otherwise sleeps 1 s at exit.
func baseEnv() []string {
	return []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "GORACE=atexit_sleep_ms=0"}
}

// startProbe starts s and registers a Close at test end.
func startProbe(t *testing.T, s Spec) *Proc {
	t.Helper()
	if s.Env == nil {
		s.Env = baseEnv()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p, err := Start(ctx, s)
	if err != nil {
		t.Fatalf("Start(%q): %v", s.Cmd, err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// readPid waits for dir/name and returns the pid in it.
func readPid(t *testing.T, dir, name string) int {
	t.Helper()
	b, ok := waitFile(filepath.Join(dir, name), 20*time.Second)
	if !ok {
		t.Fatalf("the fixture never reported %s", name)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		t.Fatalf("bad pid in %s: %q", name, b)
	}
	return pid
}

// readPids returns every whole pid line in dir/name (a line being written may be cut).
func readPids(dir, name string) []int {
	b, _ := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: test temp dir
	var out []int
	for _, l := range strings.Split(string(b), "\n") {
		if pid, err := strconv.Atoi(strings.TrimSpace(l)); err == nil && pid > 1 {
			out = append(out, pid)
		}
	}
	return out
}

// pidAlive reports whether pid exists and is not a zombie.
func pidAlive(pid int) bool {
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return false
	}
	return !isZombie(pid)
}

// assertGone checks that every pid is dead after Close. On darwin launchd reaps a killed
// orphan a moment later, so a zombie counts as dead there; Linux also checks the reaping.
func assertGone(t *testing.T, pids ...int) {
	t.Helper()
	end := time.Now().Add(2 * time.Second)
	for _, pid := range pids {
		for pidAlive(pid) {
			if time.Now().After(end) {
				t.Errorf("pid %d is still alive after Close", pid)
				_ = syscall.Kill(pid, syscall.SIGKILL)
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	checkReaped(t)
}

// shrinkKillBound sets killBound for one test.
func shrinkKillBound(t *testing.T, d time.Duration) {
	t.Helper()
	old := killBound
	killBound = d
	t.Cleanup(func() { killBound = old })
}

// timedClose closes p and returns how long it took.
func timedClose(p *Proc) (time.Duration, error) {
	t0 := time.Now()
	err := p.Close()
	return time.Since(t0), err
}

// slack is the upper allowance over killBound for a loaded -race CI runner.
const slack = 2 * time.Second

func checkBound(t *testing.T, took time.Duration) {
	t.Helper()
	if took > killBound+slack {
		t.Errorf("Close took %v, bound %v (+%v slack)", took, killBound, slack)
	}
}

func shPidfile(dir, name string) string {
	return fmt.Sprintf("echo $$ > %s/.%s.tmp && /bin/mv %s/.%s.tmp %s/%s", sq(dir), name, sq(dir), name, sq(dir), name)
}
