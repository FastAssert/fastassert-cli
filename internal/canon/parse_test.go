package canon

import (
	"errors"
	"math"
	"strings"
	"testing"
)

// TestParseRejects pins the hostile inputs first: everything Go's encoding/json would accept
// silently (duplicate keys, invalid UTF-8, lone surrogates turned into U+FFFD) is an error here.
func TestParseRejects(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want error // nil means "any error"
	}{
		{"duplicate key", `{"a":1,"a":2}`, ErrDuplicateKey},
		{"nested duplicate key", `{"a":{"b":1,"b":1}}`, ErrDuplicateKey},
		{"invalid utf-8 in string", "{\"a\":\"\xff\"}", ErrInvalidUTF8},
		{"invalid utf-8 in key", "{\"\xc3\":1}", ErrInvalidUTF8},
		{"lone high surrogate", `"\ud800"`, ErrInvalidUTF8},
		{"lone low surrogate", `"\udc00x"`, ErrInvalidUTF8},
		{"high surrogate then non-low", `"\ud800\u0041"`, ErrInvalidUTF8},
		{"high surrogate then plain char", `"\ud800A"`, ErrInvalidUTF8},
		{"too deep", strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1), ErrTooDeep},
		{"trailing value", `{} {}`, ErrTrailingData},
		{"trailing garbage", `{}x`, ErrTrailingData},
		{"number out of range", `1e400`, ErrNumberRange},
		{"empty input", ``, nil},
		{"NaN", `NaN`, nil},
		{"unterminated", `{"a":`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := Parse([]byte(tt.in))
			if err == nil {
				t.Fatalf("Parse(%q) = %v, want error", tt.in, v)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("Parse(%q) error = %v, want %v", tt.in, err, tt.want)
			}
		})
	}
}

func TestParseAccepts(t *testing.T) {
	v, err := Parse([]byte(`"\ud83d\ude00"`))
	if err != nil || v != "\U0001F600" {
		t.Fatalf("surrogate pair: got %#v, %v", v, err)
	}

	v, err = Parse([]byte(`-0`))
	f, ok := v.(float64)
	if err != nil || !ok || f != 0 || !math.Signbit(f) {
		t.Fatalf("-0: got %#v, %v; want float64 negative zero", v, err)
	}

	deep := strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth)
	if _, err := Parse([]byte(deep)); err != nil {
		t.Fatalf("depth %d: %v", MaxDepth, err)
	}

	v, err = Parse([]byte(" {\"b\": [true, null, 1.5, \"x\"], \"a\": {}} \n"))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) != 2 {
		t.Fatalf("object: got %#v", v)
	}
	arr, ok := m["b"].([]any)
	if !ok || len(arr) != 4 || arr[0] != true || arr[1] != nil || arr[2] != 1.5 || arr[3] != "x" {
		t.Fatalf("array: got %#v", m["b"])
	}
	if obj, ok := m["a"].(map[string]any); !ok || len(obj) != 0 {
		t.Fatalf("empty object: got %#v", m["a"])
	}
}

func TestParseLimit(t *testing.T) {
	if _, err := ParseLimit([]byte("[1,2]"), 3); err != nil {
		t.Fatalf("exactly max values must pass: %v", err)
	}
	if _, err := ParseLimit([]byte("[1,2,3]"), 3); !errors.Is(err, ErrTooManyValues) {
		t.Fatalf("max+1 values: got %v, want ErrTooManyValues", err)
	}
	if _, err := ParseLimit([]byte(`{"a":1}`), 2); err != nil {
		t.Fatalf("keys are not counted: %v", err)
	}
	// Depth wins over count: the depth cap is hit at the (MaxDepth+1)th value, so a limit
	// that admits that many values still reports the depth error.
	deep := []byte(strings.Repeat("[", MaxDepth+1))
	if _, err := ParseLimit(deep, MaxDepth+1); !errors.Is(err, ErrTooDeep) {
		t.Fatalf("deep input: got %v, want ErrTooDeep", err)
	}
	if _, err := ParseLimit(deep, 1); !errors.Is(err, ErrTooManyValues) {
		t.Fatalf("deep input with a tiny limit is refused on count first: %v", err)
	}
}

func TestParseDefaultCap(t *testing.T) {
	// 1 array + (MaxValues-1) zeros = MaxValues values; one more is refused.
	big := []byte("[" + strings.Repeat("0,", MaxValues-2) + "0]")
	if _, err := Parse(big); err != nil {
		t.Fatalf("MaxValues values must pass: %v", err)
	}
	big = []byte("[" + strings.Repeat("0,", MaxValues-1) + "0]")
	if _, err := Parse(big); !errors.Is(err, ErrTooManyValues) {
		t.Fatalf("got %v, want ErrTooManyValues", err)
	}
}

func TestCountValues(t *testing.T) {
	for _, doc := range []string{`0`, `{}`, `[]`, `{"a":1,"b":[true,null,"x"]}`, `[[1],[2,[3]],{"k":{"j":"v"}}]`} {
		v, err := Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		n := CountValues(v)
		if _, err := ParseLimit([]byte(doc), n); err != nil {
			t.Errorf("%s: limit %d (the count) refused: %v", doc, n, err)
		}
		if n > 1 {
			if _, err := ParseLimit([]byte(doc), n-1); !errors.Is(err, ErrTooManyValues) {
				t.Errorf("%s: limit %d accepted, count disagrees", doc, n-1)
			}
		}
	}
}
