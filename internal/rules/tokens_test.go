package rules

import (
	"slices"
	"strings"
	"testing"
)

// TestTokens: the shared name tokenizer (moved from schemarule for cli#55), case by case.
func TestTokens(t *testing.T) {
	zw, bidi := string(rune(0x200b)), string(rune(0x202e))
	for _, c := range []struct {
		in   string
		want []string
	}{
		{"output_path", []string{"output", "path"}},
		{"fileURL", []string{"file", "url"}},
		{"URLPath", []string{"url", "path"}},
		{"URLs", []string{"urls"}},
		{"imageURLs", []string{"image", "urls"}},
		{"IDs", []string{"ids"}},
		{"files", []string{"files"}},
		{"s", []string{"s"}},
		{"is", []string{"is"}},
		{"shellCommand", []string{"shell", "command"}},
		{"a-b.c9", []string{"a", "b", "c"}},
		{"", nil},
		{"__", nil},
		{"path" + zw, []string{"path" + zw}},
		{"Dir", []string{"dir"}},
		// cli#55 destructive names.
		{"deleteUser", []string{"delete", "user"}},
		{"user_delete", []string{"user", "delete"}},
		{"rm-file", []string{"rm", "file"}},
		{"DROP.table", []string{"drop", "table"}},
		{"reset_password", []string{"reset", "password"}},
		{"deleted_items", []string{"deleted", "items"}},
		{"purgeCache", []string{"purge", "cache"}},
		{"delete_42x", []string{"delete", "x"}},
		{bidi + "delete", []string{bidi + "delete"}},
	} {
		if got := Tokens(c.in); !slices.Equal(got, c.want) {
			t.Errorf("Tokens(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// Linear in the name: 64 KiB of camel pairs gives a, then ba repeated, then b.
	if n := len(Tokens(strings.Repeat("aB", 32<<10))); n != 32<<10+1 {
		t.Errorf("Tokens of 32Ki camel pairs gave %d tokens", n)
	}
}
