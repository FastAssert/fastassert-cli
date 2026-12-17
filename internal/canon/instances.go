package canon

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ErrBudget is returned by WalkInstances when its shared Budget is spent.
var ErrBudget = errors.New("$ref expansion budget spent")

// Budget is an expansion allowance shared across WalkInstances calls (the caller makes one per
// role and view). Left is the number of compact bytes of $ref targets still allowed.
type Budget struct{ Left int }

// Unfollowed is a $ref that WalkInstances did not follow (an anchor or any non-local
// reference), with the use-site path of the schema holding it.
type Unfollowed struct{ Path, Ref string }

// Keywords whose subschemas describe the instance itself or a part of it, by value shape.
// not, if and propertyNames are not input positions, and $defs/definitions are reached only
// through a $ref.
var (
	instanceMapKeywords   = map[string]bool{"properties": true, "patternProperties": true, "dependentSchemas": true, "dependencies": true}
	instanceKeywords      = map[string]bool{"items": true, "additionalProperties": true, "additionalItems": true, "unevaluatedProperties": true, "unevaluatedItems": true, "then": true, "else": true, "contains": true}
	instanceArrayKeywords = map[string]bool{"items": true, "prefixItems": true, "allOf": true, "anyOf": true, "oneOf": true}
)

// WalkInstances calls fn for every schema of root in an input position: the root, and the
// values of properties/<name>, patternProperties/<re>, dependentSchemas/<name>, the schema
// values of draft-07 dependencies/<name> (array values are property lists and are skipped),
// additionalProperties, additionalItems, items (a schema, or draft-07 tuple items/<i>),
// prefixItems/<i>, allOf|anyOf|oneOf/<i>, unevaluatedProperties, unevaluatedItems, then, else
// and contains. It never enters not, if, propertyNames or $defs/definitions bodies. s is the raw
// value, a map or a boolean; values of any other JSON type, and keywords whose value has the
// wrong shape, are skipped (judging malformed schemas is the caller's job).
//
// path is the use-site JSON pointer from root: a local "#" or "#/…" $ref is followed in place,
// so fn sees the holder and then the target at the same path, holder first, and the target's
// subschemas get paths under the holder, never under $defs. References resolve against the
// nearest enclosing schema with a non-fragment $id, else root, as in WalkSchema.
//
// Bounds: a target already on the current path (by its pointer in the document) is a cycle and
// is not entered again; a chain of more than MaxRefDepth references is ErrRefDepth; a reference
// that does not resolve, or resolves to a value that is not a schema (an object or a boolean), is
// ErrBadRef. Each followed target's compact size is charged before it
// is entered, both to this call (past MaxExpandedBytes is ErrExpandedTooLarge, checked first)
// and to b when b is not nil (more than b.Left is ErrBudget, and b.Left drops to 0). Anchor and
// remote references are returned in unfollowed with their use-site path, once per pair.
func WalkInstances(root any, b *Budget, fn func(path string, s any) error) (unfollowed []Unfollowed, err error) {
	w := instanceWalker{fn: fn, shared: b, onPath: map[string]bool{}, seen: map[Unfollowed]bool{}}
	err = w.visit(root, "", "", resource{node: root, ptr: ""}, 0)
	return w.unfollowed, err
}

type instanceWalker struct {
	fn         func(string, any) error
	shared     *Budget
	expanded   int
	onPath     map[string]bool // document pointers of the schemas on the current path
	unfollowed []Unfollowed
	seen       map[Unfollowed]bool
}

// visit walks node, found at use-site path and at document pointer doc.
func (w *instanceWalker) visit(node any, path, doc string, base resource, refs int) error {
	m, isMap := node.(map[string]any)
	if _, isBool := node.(bool); !isMap && !isBool {
		return nil
	}
	if err := w.fn(path, node); err != nil {
		return err
	}
	if !isMap {
		return nil
	}
	w.onPath[doc] = true
	defer delete(w.onPath, doc)

	if id, ok := m["$id"].(string); ok && id != "" && !strings.HasPrefix(id, "#") {
		base = resource{node: m, ptr: doc}
	}
	if ref, ok := m["$ref"].(string); ok {
		if err := w.follow(ref, path, base, refs); err != nil {
			return err
		}
	}
	for _, k := range sortedKeys(m) {
		v := m[k]
		tok := "/" + escapeToken(k)
		switch {
		case instanceMapKeywords[k]:
			sub, ok := v.(map[string]any)
			if !ok {
				continue
			}
			for _, name := range sortedKeys(sub) {
				t := tok + "/" + escapeToken(name)
				if err := w.visit(sub[name], path+t, doc+t, base, refs); err != nil {
					return err
				}
			}
		case instanceArrayKeywords[k] || instanceKeywords[k]:
			if arr, ok := v.([]any); ok {
				if !instanceArrayKeywords[k] {
					continue
				}
				for i, e := range arr {
					t := tok + "/" + strconv.Itoa(i)
					if err := w.visit(e, path+t, doc+t, base, refs); err != nil {
						return err
					}
				}
			} else if instanceKeywords[k] {
				if err := w.visit(v, path+tok, doc+tok, base, refs); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (w *instanceWalker) follow(ref, path string, base resource, refs int) error {
	if !strings.HasPrefix(ref, "#") || (len(ref) > 1 && ref[1] != '/') {
		u := Unfollowed{Path: path, Ref: ref}
		if !w.seen[u] {
			w.seen[u] = true
			w.unfollowed = append(w.unfollowed, u)
		}
		return nil
	}
	target, tptr, err := resolvePointer(base, ref[1:])
	if err != nil {
		return fmt.Errorf("%w: %q: %w", ErrBadRef, ref, err)
	}
	switch target.(type) {
	case map[string]any, bool:
	default:
		return fmt.Errorf("%w: %q: the target is not a schema", ErrBadRef, ref)
	}
	if w.onPath[tptr] {
		return nil // cycle
	}
	if refs+1 > MaxRefDepth {
		return fmt.Errorf("%w (more than %d) at %q", ErrRefDepth, MaxRefDepth, ref)
	}
	c, err := Compact(target)
	if err != nil {
		return err
	}
	size := len(c)
	w.expanded += size
	spent := false
	if w.shared != nil {
		if size > w.shared.Left {
			w.shared.Left, spent = 0, true
		} else {
			w.shared.Left -= size
		}
	}
	if w.expanded > MaxExpandedBytes {
		return fmt.Errorf("%w at %q", ErrExpandedTooLarge, ref)
	}
	if spent {
		return fmt.Errorf("%w at %q", ErrBudget, ref)
	}
	return w.visit(target, path, tptr, base, refs+1)
}
