package canon

import (
	"errors"
	"fmt"
)

// ErrTooLarge is returned by PrettyLimit when the output would pass the limit.
var ErrTooLarge = errors.New("output too large")

// Order fixes the key order of a pretty-printed document. Top lists the keys that come first,
// in this order, in the top-level object; Entries does the same for each object element of a
// named top-level array. Keys not listed, and every key at any other depth, follow sorted in
// RFC 8785 order.
type Order struct {
	Top     []string
	Entries map[string][]string
}

// Pretty writes v in the on-disk layout (D1): Go's json.MarshalIndent shape with a two-space
// indent, one property and one array element per line, empty arrays and objects as [] and {},
// and one trailing newline; strings and numbers as in RFC 8785 (D4, D5), except that a '[' right
// after "##" in a string is written as \u005b (cli#45, appendFileString); keys ordered by o.
func Pretty(v any, o Order) ([]byte, error) { return PrettyLimit(v, o, 0) }

// PrettyLimit is Pretty with a bound: as soon as the output passes max bytes it stops and
// returns ErrTooLarge, so deep input that grows under indentation cannot exhaust memory.
// max <= 0 means no limit.
func PrettyLimit(v any, o Order, max int) ([]byte, error) {
	w := prettyWriter{order: o, max: max}
	if err := w.value(v, 0, nil, nil); err != nil {
		return nil, err
	}
	if w.over() {
		return nil, w.limitErr()
	}
	return append(w.buf, '\n'), nil
}

type prettyWriter struct {
	buf   []byte
	order Order
	max   int
}

func (w *prettyWriter) over() bool { return w.max > 0 && len(w.buf) > w.max }

func (w *prettyWriter) limitErr() error {
	return fmt.Errorf("pretty: %w: more than %d bytes", ErrTooLarge, w.max)
}

func (w *prettyWriter) newline(depth int) {
	// Grow by doubling: append's 1.25x growth for large slices allocates about five times the
	// final size in total, which matters when the output is tens of megabytes.
	if need := len(w.buf) + 1 + 2*depth; need > cap(w.buf) {
		n := max(2*cap(w.buf), need)
		if w.max > 0 && n > w.max+4096 && need <= w.max+4096 {
			n = w.max + 4096 // never reserve far past the limit
		}
		nb := make([]byte, len(w.buf), n)
		copy(nb, w.buf)
		w.buf = nb
	}
	w.buf = append(w.buf, '\n')
	for i := 0; i < depth; i++ {
		w.buf = append(w.buf, ' ', ' ')
	}
}

// value writes v at the given depth. fixed is the list of keys that come first if v is an
// object; elemFixed is the same for each object element if v is an array.
func (w *prettyWriter) value(v any, depth int, fixed, elemFixed []string) error {
	switch x := v.(type) {
	case string:
		if err := checkString(x); err != nil {
			return fmt.Errorf("pretty: %w", err)
		}
		w.buf = appendFileString(w.buf, x)
		return nil
	case []any:
		if len(x) == 0 {
			w.buf = append(w.buf, '[', ']')
			return nil
		}
		w.buf = append(w.buf, '[')
		for i, e := range x {
			if i > 0 {
				w.buf = append(w.buf, ',')
			}
			w.newline(depth + 1)
			if w.over() {
				return w.limitErr()
			}
			if err := w.value(e, depth+1, elemFixed, nil); err != nil {
				return err
			}
		}
		w.newline(depth)
		w.buf = append(w.buf, ']')
		return nil
	case map[string]any:
		if len(x) == 0 {
			w.buf = append(w.buf, '{', '}')
			return nil
		}
		if depth == 0 {
			fixed = w.order.Top
		}
		w.buf = append(w.buf, '{')
		for i, k := range orderedKeys(x, fixed) {
			if i > 0 {
				w.buf = append(w.buf, ',')
			}
			w.newline(depth + 1)
			if w.over() {
				return w.limitErr()
			}
			if err := checkString(k); err != nil {
				return err
			}
			w.buf = appendFileString(w.buf, k)
			w.buf = append(w.buf, ':', ' ')
			var entries []string
			if depth == 0 {
				entries = w.order.Entries[k]
			}
			if err := w.value(x[k], depth+1, nil, entries); err != nil {
				return err
			}
		}
		w.newline(depth)
		w.buf = append(w.buf, '}')
		return nil
	default:
		b, err := appendCompact(w.buf, v)
		if err != nil {
			return fmt.Errorf("pretty: %w", err)
		}
		w.buf = b
		return nil
	}
}

// orderedKeys returns the keys of m: those in fixed first, in that order, then the rest in
// RFC 8785 order.
func orderedKeys(m map[string]any, fixed []string) []string {
	keys := make([]string, 0, len(m))
	seen := make(map[string]bool, len(fixed))
	for _, k := range fixed {
		if _, ok := m[k]; ok && !seen[k] {
			keys = append(keys, k)
			seen[k] = true
		}
	}
	for _, k := range sortedKeys(m) {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	return keys
}
