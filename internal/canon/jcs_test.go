package canon

import (
	"encoding/hex"
	"math"
	"sort"
	"testing"
)

// TestNumberVectors is RFC 8785 Appendix B: IEEE 754 bit patterns and their canonical text.
func TestNumberVectors(t *testing.T) {
	vectors := []struct {
		bits uint64
		want string
	}{
		{0x0000000000000000, "0"},
		{0x8000000000000000, "0"}, // -0
		{0x0000000000000001, "5e-324"},
		{0x8000000000000001, "-5e-324"},
		{0x7fefffffffffffff, "1.7976931348623157e+308"},
		{0xffefffffffffffff, "-1.7976931348623157e+308"},
		{0x4340000000000000, "9007199254740992"},
		{0xc340000000000000, "-9007199254740992"},
		{0x4430000000000000, "295147905179352830000"},
		{0x44b52d02c7e14af5, "9.999999999999997e+22"},
		{0x44b52d02c7e14af6, "1e+23"},
		{0x44b52d02c7e14af7, "1.0000000000000001e+23"},
		{0x444b1ae4d6e2ef4e, "999999999999999700000"},
		{0x444b1ae4d6e2ef4f, "999999999999999900000"},
		{0x444b1ae4d6e2ef50, "1e+21"},
		{0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"},
		{0x3eb0c6f7a0b5ed8d, "0.000001"},
		{0x41b3de4355555553, "333333333.3333332"},
		{0x41b3de4355555554, "333333333.33333325"},
		{0x41b3de4355555555, "333333333.3333333"},
		{0x41b3de4355555556, "333333333.3333334"},
		{0x41b3de4355555557, "333333333.33333343"},
		{0xbecbf647612f3696, "-0.0000033333333333333333"},
		{0x43143ff3c1cb0959, "1424953923781206.2"},
	}
	for _, v := range vectors {
		f := math.Float64frombits(v.bits)
		if got := string(appendNumber(nil, f)); got != v.want {
			t.Errorf("%016x (%v): got %s, want %s", v.bits, f, got, v.want)
		}
	}
	// Decimal inputs from the agreed number goldens (D4).
	for in, want := range map[string]string{
		"1.0": "1", "1e21": "1e+21", "0.000001": "0.000001", "1e-7": "1e-7", "-0": "0",
		"9007199254740993": "9007199254740992", "100": "100", "1.5": "1.5",
	} {
		v, err := Parse([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		got, err := Compact(v)
		if err != nil || string(got) != want {
			t.Errorf("Compact(%s) = %s, %v; want %s", in, got, err, want)
		}
	}
}

func TestCompactRejectsNonFinite(t *testing.T) {
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := Compact(f); err == nil {
			t.Errorf("Compact(%v) succeeded, want error", f)
		}
	}
}

// TestKeyOrderUTF16 is the RFC 8785 §3.2.3 example. U+FB33 is the case byte order gets wrong:
// in UTF-8 it sorts before the emoji, in UTF-16 code units after it.
func TestKeyOrderUTF16(t *testing.T) {
	keys := []string{"\u20ac", "\r", "\ufb33", "1", "\U0001F600", "\u0080", "\u00f6"}
	want := []string{"\r", "1", "\u0080", "\u00f6", "\u20ac", "\U0001F600", "\ufb33"}
	sort.Slice(keys, func(i, j int) bool { return lessKey(keys[i], keys[j]) })
	for i := range want {
		if keys[i] != want[i] {
			t.Fatalf("order = %q, want %q", keys, want)
		}
	}
	if !lessKey("\U0001F600", "\ufb33") {
		t.Fatal("emoji must sort before U+FB33")
	}
}

func TestStringEscape(t *testing.T) {
	in := "<&\"\\\t" + "\u2028" + "\u007f\u0001\b\f\n\r\u001f"
	want := `"<&\"\\\t` + "\u2028" + "\u007f" + `\u0001\b\f\n\r\u001f"`
	if got := string(appendString(nil, in)); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestCompactSortsKeys(t *testing.T) {
	v, err := Parse([]byte(`{"b":null,"a":[1,"x",true],"c":{"d":0.5}}`))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Compact(v)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"a":[1,"x",true],"b":null,"c":{"d":0.5}}`; string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

// TestHashStable: SHA-256 over the compact form. The constant is `shasum -a 256` of the
// compact text in TestCompactSortsKeys, computed outside this package.
func TestHashStable(t *testing.T) {
	v, err := Parse([]byte(`{"c":{"d":0.5},"b":null,"a":[1,"x",true]}`))
	if err != nil {
		t.Fatal(err)
	}
	h, err := Hash(v)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hex.EncodeToString(h[:]), "7efd3496c61588a5e87d4440f2599004e731152cb880f982b54a33bfe0692de7"; got != want {
		t.Fatalf("hash = %s, want %s", got, want)
	}
}

// TestWritersRejectInvalidUTF8: a string built in Go (not by Parse) with invalid UTF-8 would
// produce a lockfile that Parse then rejects, so both writers refuse it.
func TestWritersRejectInvalidUTF8(t *testing.T) {
	for _, v := range []any{"\xff", map[string]any{"\xff": 1.0}, []any{"ok", "\xc3"}} {
		if _, err := Compact(v); err == nil {
			t.Errorf("Compact(%q) succeeded, want error", v)
		}
		if _, err := Pretty(map[string]any{"k": v}, Order{}); err == nil {
			t.Errorf("Pretty(%q) succeeded, want error", v)
		}
	}
	if _, err := Pretty(map[string]any{"\xff": 1.0}, Order{}); err == nil {
		t.Error("Pretty with an invalid key succeeded, want error")
	}
}

func TestCompactRejectsUnknownType(t *testing.T) {
	if _, err := Compact(struct{}{}); err == nil {
		t.Fatal("Compact(struct{}{}) succeeded, want error")
	}
}
