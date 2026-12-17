// Package canon turns a lockfile or surface into the exact bytes that laptop and CI agree on:
// a strict JSON parser, the RFC 8785 compact form used for hashing, the pretty on-disk form,
// the lockfile layout, the semantic schema comparison and the bounded local-$ref walker.
// Spec: "fastassert.lock — the contract" and "Go binary: package layout".
package canon

import (
	"errors"
	"fmt"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxDepth is the deepest nesting of arrays and objects Parse accepts.
const MaxDepth = 128

// Parse errors. Each is wrapped with the byte offset where it was found.
var (
	ErrSyntax       = errors.New("invalid JSON")
	ErrDuplicateKey = errors.New("duplicate object key")
	ErrInvalidUTF8  = errors.New("invalid UTF-8 or lone surrogate")
	ErrTooDeep      = errors.New("nesting too deep")
	ErrTrailingData = errors.New("data after the JSON value")
	ErrNumberRange  = errors.New("number out of range")
	// ErrTooManyValues means the document holds more values than the caller allows.
	ErrTooManyValues = errors.New("too many JSON values")
)

// MaxValues is the default cap on values (objects, arrays and scalars; keys are not counted)
// that Parse accepts. Each value costs at most about 235 B once decoded, so parsing allocates
// at most about MaxValues x 250 B (about 500 MiB) plus about 3 x the input bytes.
const MaxValues = 1 << 21

// Parse decodes one JSON value strictly. Values are map[string]any, []any, string, float64,
// bool and nil. Unlike encoding/json it rejects duplicate keys, invalid UTF-8 and lone
// surrogate escapes instead of silently repairing them, because a repaired surface would
// not be the one the server sent.
func Parse(data []byte) (any, error) { return ParseLimit(data, MaxValues) }

// ParseLimit is Parse with a caller-chosen cap: a document with more than maxValues values is
// refused with ErrTooManyValues before the value that crosses the cap is allocated.
func ParseLimit(data []byte, maxValues int) (any, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w", ErrInvalidUTF8)
	}
	p := parser{data: data, max: maxValues}
	p.skipSpace()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(p.data) {
		return nil, p.errorf(ErrTrailingData)
	}
	return v, nil
}

type parser struct {
	data  []byte
	pos   int
	count int
	max   int
}

func (p *parser) errorf(err error) error {
	return fmt.Errorf("%w at offset %d", err, p.pos)
}

func (p *parser) skipSpace() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) value(depth int) (any, error) {
	p.count++
	if p.count > p.max {
		return nil, fmt.Errorf("%w: more than %d", ErrTooManyValues, p.max)
	}
	if p.pos >= len(p.data) {
		return nil, p.errorf(ErrSyntax)
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		return p.object(depth + 1)
	case c == '[':
		return p.array(depth + 1)
	case c == '"':
		return p.str()
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		for _, lit := range []struct {
			text string
			val  any
		}{{"true", true}, {"false", false}, {"null", nil}} {
			if len(p.data)-p.pos >= len(lit.text) && string(p.data[p.pos:p.pos+len(lit.text)]) == lit.text {
				p.pos += len(lit.text)
				return lit.val, nil
			}
		}
		return nil, p.errorf(ErrSyntax)
	}
}

func (p *parser) object(depth int) (any, error) {
	if depth > MaxDepth {
		return nil, p.errorf(ErrTooDeep)
	}
	p.pos++ // {
	m := map[string]any{}
	p.skipSpace()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return m, nil
	}
	for {
		p.skipSpace()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, p.errorf(ErrSyntax)
		}
		keyPos := p.pos
		k, err := p.str()
		if err != nil {
			return nil, err
		}
		if _, dup := m[k]; dup {
			p.pos = keyPos
			return nil, p.errorf(ErrDuplicateKey)
		}
		p.skipSpace()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, p.errorf(ErrSyntax)
		}
		p.pos++
		p.skipSpace()
		v, err := p.value(depth)
		if err != nil {
			return nil, err
		}
		m[k] = v
		p.skipSpace()
		if p.pos >= len(p.data) {
			return nil, p.errorf(ErrSyntax)
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return m, nil
		default:
			return nil, p.errorf(ErrSyntax)
		}
	}
}

func (p *parser) array(depth int) (any, error) {
	if depth > MaxDepth {
		return nil, p.errorf(ErrTooDeep)
	}
	p.pos++ // [
	a := []any{}
	p.skipSpace()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return a, nil
	}
	for {
		p.skipSpace()
		v, err := p.value(depth)
		if err != nil {
			return nil, err
		}
		a = append(a, v)
		p.skipSpace()
		if p.pos >= len(p.data) {
			return nil, p.errorf(ErrSyntax)
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return a, nil
		default:
			return nil, p.errorf(ErrSyntax)
		}
	}
}

// str decodes a string starting at the opening quote. The input is already known to be valid
// UTF-8; escapes are decoded here, and a \u escape that leaves a lone surrogate is an error.
func (p *parser) str() (string, error) {
	p.pos++ // "
	var out []byte
	for {
		if p.pos >= len(p.data) {
			return "", p.errorf(ErrSyntax)
		}
		c := p.data[p.pos]
		switch {
		case c == '"':
			p.pos++
			return string(out), nil
		case c < 0x20:
			return "", p.errorf(ErrSyntax)
		case c != '\\':
			out = append(out, c)
			p.pos++
			continue
		}
		// Escape.
		if p.pos+1 >= len(p.data) {
			return "", p.errorf(ErrSyntax)
		}
		e := p.data[p.pos+1]
		p.pos += 2
		switch e {
		case '"', '\\', '/':
			out = append(out, e)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, err := p.hex4()
			if err != nil {
				return "", err
			}
			if utf16.IsSurrogate(r) {
				// Must be a high surrogate followed by an escaped low surrogate.
				if r >= 0xDC00 || p.pos+1 >= len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
					return "", p.errorf(ErrInvalidUTF8)
				}
				p.pos += 2
				r2, err := p.hex4()
				if err != nil {
					return "", err
				}
				r = utf16.DecodeRune(r, r2)
				if r == utf8.RuneError {
					return "", p.errorf(ErrInvalidUTF8)
				}
			}
			out = utf8.AppendRune(out, r)
		default:
			return "", p.errorf(ErrSyntax)
		}
	}
}

func (p *parser) hex4() (rune, error) {
	if p.pos+4 > len(p.data) {
		return 0, p.errorf(ErrSyntax)
	}
	var r rune
	for _, c := range p.data[p.pos : p.pos+4] {
		var d byte
		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, p.errorf(ErrSyntax)
		}
		r = r<<4 | rune(d)
	}
	p.pos += 4
	return r, nil
}

// number scans a JSON number (RFC 8259 grammar) and converts it to float64, as RFC 8785 does.
func (p *parser) number() (any, error) {
	start := p.pos
	digits := func() int {
		n := 0
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
			n++
		}
		return n
	}
	if p.data[p.pos] == '-' {
		p.pos++
	}
	if p.pos < len(p.data) && p.data[p.pos] == '0' {
		p.pos++
	} else if digits() == 0 {
		return nil, p.errorf(ErrSyntax)
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		if digits() == 0 {
			return nil, p.errorf(ErrSyntax)
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		if digits() == 0 {
			return nil, p.errorf(ErrSyntax)
		}
	}
	f, err := strconv.ParseFloat(string(p.data[start:p.pos]), 64)
	if err != nil {
		p.pos = start
		return nil, p.errorf(ErrNumberRange)
	}
	return f, nil
}

// CountValues counts a decoded tree the way the parser does: every object, array and scalar,
// not keys. Types other than map[string]any and []any count as one scalar.
func CountValues(v any) int {
	n := 1
	switch t := v.(type) {
	case map[string]any:
		for _, e := range t {
			n += CountValues(e)
		}
	case []any:
		for _, e := range t {
			n += CountValues(e)
		}
	}
	return n
}
