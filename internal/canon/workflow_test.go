package canon

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

// cli#45: GitHub's legacy command parser acts on "##[" anywhere in a log line, so the pretty
// form (lockfile and surface-file bytes) writes a '[' that follows "##" in a string as \u005b.
// The value is unchanged, and Compact (RFC 8785, used for hashes) is not affected.
func TestPrettyEscapesWorkflowCommand(t *testing.T) {
	v := map[string]any{
		"k##[":  []any{"a##[b ###[c #[d ##", map[string]any{"x": "##[##["}},
		"plain": "##",
		"slash": "\\##[",
	}
	p, err := Pretty(v, Order{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"k##\u005b"`,
		`"a##\u005bb ###\u005bc #[d ##"`,
		`"##\u005b##\u005b"`,
		`"plain": "##"`,
		`"\\##\u005b"`,
	} {
		if !bytes.Contains(p, []byte(want)) {
			t.Errorf("Pretty output lacks %s:\n%s", want, p)
		}
	}
	if bytes.Contains(p, []byte("##[")) {
		t.Errorf("Pretty output holds a raw ##[:\n%s", p)
	}
	back, err := Parse(p)
	if err != nil || !reflect.DeepEqual(back, v) {
		t.Fatalf("round trip: %v, %#v", err, back)
	}
	c, err := Compact(v)
	if err != nil || !bytes.Contains(c, []byte(`"a##[b ###[c #[d ##"`)) {
		t.Fatalf("Compact must stay RFC 8785 (raw ##[): %v %s", err, c)
	}
}

// The escape grows the output; PrettyLimit still stops with ErrTooLarge, not a cut file. The
// limit counts the bytes before the trailing newline.
func TestPrettyLimitCountsTheEscape(t *testing.T) {
	v := []any{"##[##[##[##["}
	p, err := Pretty(v, Order{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PrettyLimit(v, Order{}, len(p)-2); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("limit one byte short: %v", err)
	}
	if q, err := PrettyLimit(v, Order{}, len(p)-1); err != nil || !bytes.Equal(p, q) {
		t.Fatalf("limit exact: %v", err)
	}
}

// FuzzPretty: for any string s, the pretty form of a value holding s as a key, a map value and
// an array element has no raw "##[" and parses back to the same value.
func FuzzPretty(f *testing.F) {
	for _, s := range []string{"##[", "###[", "#[", "##", "\\##[", "a##[b##[", "##\\u005b", "#", "["} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v := map[string]any{s: []any{s, map[string]any{"k": s}}}
		p, err := Pretty(v, Order{})
		if err != nil {
			return // invalid UTF-8 is refused
		}
		if bytes.Contains(p, []byte("##[")) {
			t.Fatalf("raw ##[ in %s", p)
		}
		back, err := Parse(p)
		if err != nil || !reflect.DeepEqual(back, v) {
			t.Fatalf("round trip: %v", err)
		}
	})
}
