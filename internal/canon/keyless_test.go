package canon

import (
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestKeyLess(t *testing.T) {
	// U+FFFD sorts after U+1F600 in UTF-16 code units (0xD83D < 0xFFFD) though not in bytes.
	if !KeyLess("a", "b") || KeyLess("b", "a") || KeyLess("a", "a") || !KeyLess("\U0001F600", "\uFFFD") {
		t.Fatal("KeyLess does not follow RFC 8785 order")
	}
}

// lessKeyUTF16 is the original, allocating implementation, kept as the reference.
func lessKeyUTF16(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func randKey(r *rand.Rand) string {
	pools := [][]rune{
		{'a', 'b', 'c', '0', '_'},
		{0x7f, 0x80, 0x7ff, 0x800, 0xd7ff, 0xe000, 0xf000, 0xfb33, 0xffff, 0xfffd},
		{0x10000, 0x1f600, 0x10ffff, 0x20000},
	}
	var sb strings.Builder
	for n := r.IntN(5); n > 0; n-- {
		p := pools[r.IntN(len(pools))]
		sb.WriteRune(p[r.IntN(len(p))])
	}
	return sb.String()
}

// TestLessKeyMatchesUTF16 (D8): the allocation-free lessKey orders exactly as the UTF-16
// implementation, on ASCII, BMP-high (U+E000 to U+FFFF) and astral strings. FASTASSERT_SEED replays.
func TestLessKeyMatchesUTF16(t *testing.T) {
	seeds := []uint64{1, 2, 3, 42, 1337}
	if s := os.Getenv("FASTASSERT_SEED"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatalf("FASTASSERT_SEED: %v", err)
		}
		seeds = append(seeds, n)
	}
	for _, seed := range seeds {
		r := rand.New(rand.NewPCG(seed, 0)) //nolint:gosec // G404: a seeded, reproducible test generator (D8), not security randomness
		for i := 0; i < 20000; i++ {
			a, b := randKey(r), randKey(r)
			if got, want := lessKey(a, b), lessKeyUTF16(a, b); got != want {
				t.Fatalf("seed %d: lessKey(%q, %q) = %v, UTF-16 order says %v", seed, a, b, got, want)
			}
		}
	}
}

func TestLessKeyDoesNotAllocate(t *testing.T) {
	for _, p := range [][2]string{{"abc", "abd"}, {"\U0001F600x", "דּx"}} {
		if n := testing.AllocsPerRun(100, func() { _ = lessKey(p[0], p[1]) }); n != 0 {
			t.Fatalf("lessKey(%q, %q) allocates %v times", p[0], p[1], n)
		}
	}
}
