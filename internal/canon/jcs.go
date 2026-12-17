package canon

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// ErrNotJSON is returned when a value is not one of the types Parse produces, or is a
// non-finite number.
var ErrNotJSON = errors.New("value cannot be written as JSON")

// Compact returns the RFC 8785 (JCS) form of v: no whitespace, object keys sorted by UTF-16
// code units, ECMAScript number formatting, minimal string escaping. It is used only for
// hashing and comparison; the on-disk form is Pretty.
func Compact(v any) ([]byte, error) {
	return appendCompact(nil, v)
}

// Hash is SHA-256 over Compact(v). It is computed when an attestation needs it and is never
// stored in the lockfile (G5).
func Hash(v any) ([32]byte, error) {
	b, err := Compact(v)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

func appendCompact(dst []byte, v any) ([]byte, error) {
	switch x := v.(type) {
	case nil:
		return append(dst, "null"...), nil
	case bool:
		return strconv.AppendBool(dst, x), nil
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil, fmt.Errorf("%w: %v", ErrNotJSON, x)
		}
		return appendNumber(dst, x), nil
	case string:
		if err := checkString(x); err != nil {
			return nil, err
		}
		return appendString(dst, x), nil
	case []any:
		dst = append(dst, '[')
		for i, e := range x {
			if i > 0 {
				dst = append(dst, ',')
			}
			var err error
			if dst, err = appendCompact(dst, e); err != nil {
				return nil, err
			}
		}
		return append(dst, ']'), nil
	case map[string]any:
		dst = append(dst, '{')
		for i, k := range sortedKeys(x) {
			if i > 0 {
				dst = append(dst, ',')
			}
			if err := checkString(k); err != nil {
				return nil, err
			}
			dst = appendString(dst, k)
			dst = append(dst, ':')
			var err error
			if dst, err = appendCompact(dst, x[k]); err != nil {
				return nil, err
			}
		}
		return append(dst, '}'), nil
	default:
		return nil, fmt.Errorf("%w: %T", ErrNotJSON, v)
	}
}

// sortedKeys returns the keys of m in RFC 8785 order.
func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return lessKey(keys[i], keys[j]) })
	return keys
}

// lessKey orders strings by their UTF-16 code units (RFC 8785 §3.2.3), which differs from
// Go's byte order for characters above U+FFFF versus U+E000–U+FFFF. It allocates nothing: with
// no 4-byte sequence (a byte of 0xF0 or more) in either string, UTF-16 order is byte order;
// otherwise both strings are walked unit by unit.
func lessKey(a, b string) bool {
	if !hasAstral(a) && !hasAstral(b) {
		return a < b
	}
	var ia, ib int
	var pa, pb rune // a pending low surrogate
	for {
		ua, okA := nextUnit(a, &ia, &pa)
		ub, okB := nextUnit(b, &ib, &pb)
		switch {
		case !okA || !okB:
			return !okA && okB
		case ua != ub:
			return ua < ub
		}
	}
}

func hasAstral(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0xF0 {
			return true
		}
	}
	return false
}

// nextUnit returns the next UTF-16 code unit of s, reading from *i, and false at the end.
func nextUnit(s string, i *int, pending *rune) (rune, bool) {
	if *pending != 0 {
		u := *pending
		*pending = 0
		return u, true
	}
	if *i >= len(s) {
		return 0, false
	}
	r, n := utf8.DecodeRuneInString(s[*i:])
	*i += n
	if r1, r2 := utf16.EncodeRune(r); r1 != unicode.ReplacementChar {
		*pending = r2
		return r1, true
	}
	return r, true
}

// appendNumber writes f the way ECMAScript's Number.prototype.toString does (RFC 8785 §3.2.2.3):
// shortest round-trip digits, plain notation for 1e-6 <= |f| < 1e21, exponent form otherwise
// with no leading zeros in the exponent. Negative zero is written as 0.
func appendNumber(dst []byte, f float64) []byte {
	if f == 0 {
		return append(dst, '0')
	}
	if abs := math.Abs(f); abs >= 1e-6 && abs < 1e21 {
		return strconv.AppendFloat(dst, f, 'f', -1, 64)
	}
	s := strconv.FormatFloat(f, 'e', -1, 64) // e.g. 1e-07, 1.5e+22
	mant, exp, _ := strings.Cut(s, "e")
	sign := exp[0] // '+' or '-'
	digits := exp[1:]
	for len(digits) > 1 && digits[0] == '0' {
		digits = digits[1:]
	}
	dst = append(dst, mant...)
	dst = append(dst, 'e', sign)
	return append(dst, digits...)
}

// checkString refuses invalid UTF-8, which Parse never produces but a string built in Go might;
// writing it would give a lockfile that Parse then rejects.
func checkString(s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: invalid UTF-8 in %q", ErrNotJSON, s)
	}
	return nil
}

// appendString writes s with RFC 8785 escaping (§3.2.2.2): only '"', '\\' and U+0000–U+001F
// are escaped; everything else, including '<', '&', DEL and U+2028, is written as is.
func appendString(dst []byte, s string) []byte { return appendStr(dst, s, false) }

// appendFileString is appendString plus one escape for the on-disk files (cli#45): a '[' right
// after "##" is written as \u005b, because GitHub's legacy command parser acts on "##[" anywhere
// in a log line (a printed surface file, a git diff of the lockfile). '#' is never escaped and
// no escape sequence contains '#', so "##[" cannot form in the output any other
// way. The value is unchanged; Compact and Hash keep plain RFC 8785.
func appendFileString(dst []byte, s string) []byte { return appendStr(dst, s, true) }

func appendStr(dst []byte, s string, file bool) []byte {
	const hex = "0123456789abcdef"
	dst = append(dst, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			dst = append(dst, '\\', '"')
		case '\\':
			dst = append(dst, '\\', '\\')
		case '\b':
			dst = append(dst, '\\', 'b')
		case '\f':
			dst = append(dst, '\\', 'f')
		case '\n':
			dst = append(dst, '\\', 'n')
		case '\r':
			dst = append(dst, '\\', 'r')
		case '\t':
			dst = append(dst, '\\', 't')
		case '[':
			if file && i >= 2 && s[i-1] == '#' && s[i-2] == '#' {
				dst = append(dst, '\\', 'u', '0', '0', '5', 'b')
			} else {
				dst = append(dst, c)
			}
		default:
			if c < 0x20 {
				dst = append(dst, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
			} else {
				dst = append(dst, c)
			}
		}
	}
	return append(dst, '"')
}

// KeyLess reports whether a sorts before b in RFC 8785 key order. The surface package sorts
// evidence keys with it so they agree with the order of lockfile entries.
func KeyLess(a, b string) bool { return lessKey(a, b) }

// KeyCompare is KeyLess as a three-way comparison: -1, 0 or +1.
func KeyCompare(a, b string) int { return cmpKey(a, b) }
