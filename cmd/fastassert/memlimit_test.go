package main

import (
	"math"
	"runtime/debug"
	"testing"
)

// TestApplyMemLimit (cli#46): with GOMEMLIMIT unset or empty, the binary caps its heap at
// memLimit (soft: it bounds garbage, the value caps bound the live heap); a GOMEMLIMIT the
// operator set, off and higher values included, is left as the runtime already applied it.
// main calls applyMemLimit with os.Getenv; run does not, so no other test is affected.
func TestApplyMemLimit(t *testing.T) {
	saved := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(saved) })
	const untouched = int64(math.MaxInt64 - 7) // a value applyMemLimit would never choose
	for _, c := range []struct {
		env  string
		want int64
	}{
		{"", memLimit},
		{"off", untouched},
		{"2GiB", untouched},
		{"100MiB", untouched},
	} {
		debug.SetMemoryLimit(untouched)
		applyMemLimit(func(k string) string {
			if k == "GOMEMLIMIT" {
				return c.env
			}
			return ""
		})
		if got := debug.SetMemoryLimit(-1); got != c.want {
			t.Errorf("GOMEMLIMIT=%q: limit %d, want %d", c.env, got, c.want)
		}
	}
	if memLimit != 896<<20 {
		t.Fatalf("memLimit = %d, want 896 MiB", memLimit)
	}
}
