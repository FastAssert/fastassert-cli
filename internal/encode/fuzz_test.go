package encode

import (
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"unicode"
)

// FuzzEncode checks the invariants of every encoder function on each input.
func FuzzEncode(f *testing.F) {
	for _, s := range []string{
		"##[error]x", "::stop-commands::t", "::error::x",
		"``\n```\n![x](https://e.x)",
		"\x1b[31m", "\u202e", "\U000e0041", "\U000e0001", "\xff\xfe", "%0A", "\r\n::warning::",
		strings.Repeat("`", 64*1024),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := Text(s)
		for _, r := range out {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
				t.Fatalf("Text(%q) holds rune %U", s, r)
			}
		}
		for _, r := range out {
			if r > 0x7f && unicode.IsSpace(r) {
				t.Fatalf("Text(%q) holds space %U", s, r)
			}
		}
		if strings.Contains(out, "##[") || strings.HasPrefix(strings.TrimLeftFunc(out, unicode.IsSpace), "::") {
			t.Fatalf("Text(%q) = %q", s, out)
		}

		cmd := Command(Error, CommandProps{File: s, Title: s}, s)
		if strings.ContainsAny(cmd, "\r\n") || !strings.HasPrefix(cmd, "::error") {
			t.Fatalf("Command(%q) = %q", s, cmd)
		}
		msg := cmd[strings.Index(cmd[2:], "::")+4:]
		if dec, err := url.PathUnescape(msg); err != nil || dec != Text(s) {
			t.Fatalf("Command message %q decodes to %q (%v), want %q", msg, dec, err, Text(s))
		}

		sum := Summary(s)
		if strings.ContainsAny(sum, "\r\n") || strings.Contains(sum, "://") {
			t.Fatalf("Summary(%q) = %q", s, sum)
		}
		fence := sum[:len(sum)-len(strings.TrimLeft(sum, "`"))]
		inner := strings.Trim(sum, "`")
		longest := 0
		for _, run := range strings.FieldsFunc(inner, func(r rune) bool { return r != '`' }) {
			longest = max(longest, len(run))
		}
		if len(fence) <= longest || !strings.HasSuffix(sum, fence) {
			t.Fatalf("Summary(%q) = %q: fence too short", s, sum)
		}

		v := map[string]string{s: s}
		j, err := JSON(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(j), "##[") || strings.Contains(string(j), "\n") {
			t.Fatalf("JSON(%q) = %q", s, j)
		}
		for _, r := range string(j) {
			if invisible(r) && r != unicode.ReplacementChar {
				t.Fatalf("JSON(%q) holds rune %U", s, r)
			}
		}
		std, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var a, b any
		if err := json.Unmarshal(j, &a); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(std, &b); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("round trip differs for %q", s)
		}
	})
}
