package canon

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Limits on following local $ref (spec: depth 16, 1 MB expanded; never fetch a remote $ref).
const (
	MaxRefDepth      = 16
	MaxExpandedBytes = 1 << 20
)

// $ref walker errors.
var (
	ErrRefDepth         = errors.New("$ref chain too deep")
	ErrExpandedTooLarge = errors.New("schema expands past 1 MB through $ref")
	ErrBadRef           = errors.New("$ref does not resolve")
)

// WalkSchema calls fn for every subschema of root, in schema positions only (the keyword table
// in semantic.go), and follows local "#" and "#/…" references. A reference resolves against
// the nearest enclosing schema with a non-fragment $id, else the document root. ptr is the
// JSON pointer of the visited schema from the document root; fn is called once per pointer,
// however many references reach it, while references are still followed so the depth and size
// limits below hold.
//
// Bounds: a schema already on the current path is not entered again (cycles end there, not in
// an error); a chain of more than MaxRefDepth references is ErrRefDepth; the summed compact
// size of every schema entered through a reference, charged before entering it, past
// MaxExpandedBytes is ErrExpandedTooLarge. Anchor fragments ("#name") and any other reference
// are never resolved or fetched: they are returned in unfollowed, once each.
func WalkSchema(root any, fn func(ptr string, s map[string]any) error) (unfollowed []string, err error) {
	w := walker{fn: fn, onPath: map[string]bool{}, reported: map[string]bool{}, seenUnfollowed: map[string]bool{}}
	err = w.visit(root, "", resource{node: root, ptr: ""}, 0)
	return w.unfollowed, err
}

type resource struct {
	node any
	ptr  string
}

type walker struct {
	fn             func(string, map[string]any) error
	budget         int
	onPath         map[string]bool
	reported       map[string]bool
	unfollowed     []string
	seenUnfollowed map[string]bool
}

func (w *walker) visit(node any, ptr string, base resource, refs int) error {
	m, ok := node.(map[string]any)
	if !ok {
		return nil // boolean schemas and malformed values have no subschemas
	}
	w.onPath[ptr] = true
	defer delete(w.onPath, ptr)

	if id, ok := m["$id"].(string); ok && id != "" && !strings.HasPrefix(id, "#") {
		base = resource{node: m, ptr: ptr}
	}
	if !w.reported[ptr] {
		w.reported[ptr] = true
		if err := w.fn(ptr, m); err != nil {
			return err
		}
	}
	if ref, ok := m["$ref"].(string); ok {
		if err := w.follow(ref, base, refs); err != nil {
			return err
		}
	}
	for _, k := range sortedKeys(m) {
		v := m[k]
		kp := ptr + "/" + escapeToken(k)
		switch {
		case schemaMapKeywords[k]:
			if sub, ok := v.(map[string]any); ok {
				for _, name := range sortedKeys(sub) {
					if err := w.visit(sub[name], kp+"/"+escapeToken(name), base, refs); err != nil {
						return err
					}
				}
			}
		case schemaArrayKeywords[k] || schemaKeywords[k]:
			if arr, ok := v.([]any); ok && schemaArrayKeywords[k] {
				for i, e := range arr {
					if err := w.visit(e, kp+"/"+strconv.Itoa(i), base, refs); err != nil {
						return err
					}
				}
			} else if schemaKeywords[k] {
				if err := w.visit(v, kp, base, refs); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (w *walker) follow(ref string, base resource, refs int) error {
	if !strings.HasPrefix(ref, "#") || (len(ref) > 1 && ref[1] != '/') {
		if !w.seenUnfollowed[ref] {
			w.seenUnfollowed[ref] = true
			w.unfollowed = append(w.unfollowed, ref)
		}
		return nil
	}
	target, tptr, err := resolvePointer(base, ref[1:])
	if err != nil {
		return fmt.Errorf("%w: %q: %w", ErrBadRef, ref, err)
	}
	if w.onPath[tptr] {
		return nil // cycle
	}
	if refs+1 > MaxRefDepth {
		return fmt.Errorf("%w (more than %d) at %q", ErrRefDepth, MaxRefDepth, ref)
	}
	size, err := Compact(target)
	if err != nil {
		return err
	}
	w.budget += len(size)
	if w.budget > MaxExpandedBytes {
		return fmt.Errorf("%w at %q", ErrExpandedTooLarge, ref)
	}
	return w.visit(target, tptr, base, refs+1)
}

// resolvePointer evaluates a JSON pointer fragment (RFC 6901 §6: percent-decoded first, then
// split on "/", then "~1" to "/" and "~0" to "~") against base, and returns the value and its
// pointer from the document root.
func resolvePointer(base resource, frag string) (any, string, error) {
	decoded, err := url.PathUnescape(frag)
	if err != nil {
		return nil, "", err
	}
	cur, ptr := base.node, base.ptr
	if decoded == "" {
		return cur, ptr, nil
	}
	for _, raw := range strings.Split(decoded[1:], "/") {
		tok, err := unescapeToken(raw)
		if err != nil {
			return nil, "", err
		}
		switch c := cur.(type) {
		case map[string]any:
			v, ok := c[tok]
			if !ok {
				return nil, "", fmt.Errorf("no key %q", tok)
			}
			cur = v
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(c) || strconv.Itoa(i) != tok {
				return nil, "", fmt.Errorf("bad array index %q", tok)
			}
			cur = c[i]
		default:
			return nil, "", fmt.Errorf("cannot index into a %T", cur)
		}
		ptr += "/" + escapeToken(tok)
	}
	return cur, ptr, nil
}

func escapeToken(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

func unescapeToken(s string) (string, error) {
	for i := 0; i < len(s); i++ {
		if s[i] == '~' && (i+1 >= len(s) || (s[i+1] != '0' && s[i+1] != '1')) {
			return "", fmt.Errorf("bad escape in %q", s)
		}
	}
	return strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~"), nil
}
