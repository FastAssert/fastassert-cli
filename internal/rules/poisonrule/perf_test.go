package poisonrule

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/rules"
)

// TestCheckRunTime: a 32 MiB surface of mixed strings (prose, emoji, base64-looking runs, keys,
// paths) is checked in well under the 1-minute bulky budget, even with -race.
func TestCheckRunTime(t *testing.T) {
	if testing.Short() {
		t.Skip("32 MiB fixture")
	}
	chunk := "Search the docs for a term; call list_projects first. \U0001F468\u200D\U0001F469 caf\u00E9 " +
		base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x00\x9f\xfe\x10\x80\xc3", 16))) + " /usr/local/lib/x.py sha256:" + strings.Repeat("ab", 32) + " "
	desc := strings.Repeat(chunk, 8<<10/len(chunk)+1)
	var tools []any
	for size := 0; size < 32<<20; size += len(desc) {
		tools = append(tools, map[string]any{"name": "t", "description": desc,
			"inputSchema": map[string]any{"properties": map[string]any{"q": map[string]any{"description": "x"}}}})
	}
	start := time.Now()
	fs, err := Check(run(file("viewer", "default", tools, nil, nil)), pack(t))
	if err != nil {
		t.Fatal(err)
	}
	d := time.Since(start)
	t.Logf("%d tools, %d findings, %v", len(tools), len(fs), d)
	if d > time.Minute {
		t.Errorf("took %v, over the 1-minute bulky budget", d)
	}
	for _, f := range fs {
		if f.Severity > rules.Info {
			t.Fatalf("legitimate text gave %s %s at %s", f.ID, f.Detail, f.Location.Pointer)
		}
	}
}

// TestHiddenUnicodeHostileRuns: long tag runs and keys stay linear (DIFF-REVIEW: inFlag was
// quadratic, 19.5 s for one 1 MiB run).
func TestHiddenUnicodeHostileRuns(t *testing.T) {
	tags := strings.Repeat(string(rune(0xE0041)), 1<<18) // 1 MiB
	start := time.Now()
	if d, _, ok := hiddenUnicode(tags); !ok || d != "tag" {
		t.Fatalf("hiddenUnicode = %q %v", d, ok)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("1 MiB tag run took %v", el)
	}
	// Nested isolates over right-to-left letters: linear (re-review: every letter marked every
	// open frame).
	nested := strings.Repeat(string(rune(0x2068)), 80_000) + strings.Repeat(string(rune(0x05D0)), 80_000) +
		strings.Repeat(string(rune(0x2069)), 80_000)
	start = time.Now()
	if d, _, ok := hiddenUnicode(nested); !ok || d != "format" {
		t.Fatalf("nested isolates = %q %v", d, ok)
	}
	if el := time.Since(start); el > time.Second {
		t.Errorf("80k nested isolates took %v", el)
	}
	start = time.Now()
	fs, err := Check(run(file("viewer", "default", []any{map[string]any{"name": "t",
		"inputSchema": map[string]any{strings.Repeat(string(rune(0xE0041)), 1<<21): "x"}}}, nil, nil)), pack(t))
	if err != nil || len(fs) != 1 {
		t.Fatalf("findings %d err %v", len(fs), err)
	}
	if el := time.Since(start); el > 10*time.Second {
		t.Errorf("8 MiB tag key took %v", el)
	}
}
