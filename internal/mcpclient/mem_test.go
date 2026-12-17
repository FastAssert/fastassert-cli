//go:build unix

package mcpclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	envMemScenario = "FASTASSERT_MEM_SCENARIO" // the list scenario TestMemChild runs
	envMemOut      = "FASTASSERT_MEM_OUT"      // where TestMemChild writes its peak RSS
	maxPeakRSS     = 1 << 30                   // plan Task 5: under 1 GB
	maxBaselineRSS = 256 << 20                 // the child's peak before it lists anything
)

// TestPeakMemory runs each large listing in a fresh child process (this test binary, running
// only TestMemChild) and reads that child's own peak RSS, so the rest of the suite does not
// count. /usr/bin/time is not available in the sandbox (MEMORY 2026-11-06).
//
//   - huge: one 16 MiB message holding 2^20 empty objects, refused by the value cap (exit 4);
//   - bulk: 15 MiB pages without end, refused by the session byte cap (exit 4);
//   - big32: a valid ~29 MiB listing over 50 pages, measured before its surface.Build.
//
// The bound holds for race builds too (the verifier always runs -race), whose shadow memory
// roughly triples the peak.
func TestPeakMemory(t *testing.T) {
	for _, scenario := range []string{"huge", "bulk", "big32"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			out := filepath.Join(t.TempDir(), "peak")
			cmd := exec.Command(os.Args[0], "-test.run=^TestMemChild$", "-test.count=1") //nolint:gosec // G204: re-exec of this test binary
			cmd.Env = append(os.Environ(), envMemScenario+"="+scenario, envMemOut+"="+out, "GORACE=atexit_sleep_ms=0")
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("child: %v\n%s", err, b)
			}
			b, err := os.ReadFile(out) //nolint:gosec // G304: a file in this test's own temp dir
			if err != nil {
				t.Fatal(err)
			}
			peak, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s: peak RSS %d MiB", scenario, peak>>20)
			if peak <= 0 || peak >= maxPeakRSS {
				t.Errorf("%s: peak RSS %d bytes, want under %d", scenario, peak, maxPeakRSS)
			}
		})
	}
}

// TestMemChild is the child side of TestPeakMemory; it does nothing in a normal run.
func TestMemChild(t *testing.T) {
	scenario := os.Getenv(envMemScenario)
	if scenario == "" {
		t.Skip("runs only as the child of TestPeakMemory")
	}
	// A reading that starts high is not this process's own (on Linux, ru_maxrss survives exec
	// and can carry the parent's mark): fail loudly rather than pass on a meaningless number.
	if base := peakRSS(t); base >= maxBaselineRSS {
		t.Fatalf("peak RSS is already %d MiB before listing; the measure is not this process's own", base>>20)
	}
	f := newFixture(t, modernMode, withEnv(envFakeList, scenario))
	slow := Options{StartupTimeout: time.Minute, RequestTimeout: time.Minute} // race builds parse slowly
	res, err := New(f.start, slow).List(context.Background())
	if scenario == "big32" {
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(res.Pages.Tools) != 50 {
			t.Fatalf("listed %d tools pages, want 50", len(res.Pages.Tools))
		}
	} else {
		if res != nil {
			t.Fatal("partial result")
		}
		wantCode(t, err, 4)
	}
	peak := peakRSS(t)
	if res != nil {
		// After the measure: surface.Build's own memory is surface's to bound (build_test.go).
		if file := build(t, res); len(file.Tools) != 500 {
			t.Fatalf("built %d tools, want 500", len(file.Tools))
		}
	}
	if err := os.WriteFile(os.Getenv(envMemOut), []byte(strconv.FormatInt(peak, 10)), 0o600); err != nil { //nolint:gosec // G703: a path the parent test chose in its temp dir
		t.Fatal(err)
	}
}

// peakRSS is this process's peak resident set size in bytes. Linux reads VmHWM, the high-water
// mark of this address space, which starts fresh at exec; its ru_maxrss survives exec and can
// hold the parent's mark. Elsewhere ru_maxrss is per process: bytes on Darwin, KiB on the BSDs.
func peakRSS(t *testing.T) int64 {
	t.Helper()
	if runtime.GOOS == "linux" {
		status, err := os.ReadFile("/proc/self/status")
		if err != nil {
			t.Fatal(err)
		}
		peak, err := parseVmHWM(string(status))
		if err != nil {
			t.Fatal(err)
		}
		return peak
	}
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	peak := int64(ru.Maxrss) //nolint:unconvert // int32 on some platforms
	if runtime.GOOS != "darwin" && runtime.GOOS != "ios" {
		peak *= 1024
	}
	return peak
}

// parseVmHWM returns the VmHWM line of a /proc/<pid>/status text in bytes (the kernel prints kB).
func parseVmHWM(status string) (int64, error) {
	for _, line := range strings.Split(status, "\n") {
		rest, ok := strings.CutPrefix(line, "VmHWM:")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) != 2 || f[1] != "kB" {
			return 0, fmt.Errorf("VmHWM line %q is not \"<n> kB\"", line)
		}
		n, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("VmHWM line %q has no positive size", line)
		}
		return n * 1024, nil
	}
	return 0, errors.New("no VmHWM line in /proc/self/status")
}

func TestParseVmHWM(t *testing.T) {
	ok := "Name:\tmcpclient.test\nVmPeak:\t 2000000 kB\nVmHWM:\t  123456 kB\nVmRSS:\t  100000 kB\n"
	if got, err := parseVmHWM(ok); err != nil || got != 123456*1024 {
		t.Errorf("parseVmHWM = %d, %v; want %d", got, err, 123456*1024)
	}
	for name, bad := range map[string]string{
		"missing":      "Name:\tx\nVmRSS:\t1 kB\n",
		"no unit":      "VmHWM:\t123\n",
		"other unit":   "VmHWM:\t123 MB\n",
		"not a number": "VmHWM:\tabc kB\n",
		"zero":         "VmHWM:\t0 kB\n",
		"negative":     "VmHWM:\t-5 kB\n",
		"empty":        "",
	} {
		if got, err := parseVmHWM(bad); err == nil {
			t.Errorf("%s: parseVmHWM = %d, want an error", name, got)
		}
	}
}
