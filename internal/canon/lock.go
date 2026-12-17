package canon

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode"
)

// Lockfile errors.
var (
	ErrUnknownKey    = errors.New("unknown top-level key")
	ErrSchemaVersion = errors.New("unsupported schemaVersion")
	// ErrNewerVersion is an ErrSchemaVersion from a later fastassert (a higher integer version):
	// the reader names the upgrade instead of an unknown key (cli#86).
	ErrNewerVersion   = errors.New("written by a newer fastassert")
	ErrDuplicateEntry = errors.New("duplicate entry")
	ErrUnknownRole    = errors.New("role not declared in roles")
	ErrShape          = errors.New("lockfile has the wrong shape")
)

// LockOrder is the fixed key order of fastassert.lock (R26, R29). Keys not listed are sorted.
var LockOrder = Order{
	Top: []string{"schemaVersion", "method", "server", "roles", "tools", "prompts", "resources", "evidence", "views"},
	Entries: map[string][]string{
		"tools":     {"role", "view", "name", "description", "inputSchema", "annotations"},
		"prompts":   {"role", "view", "name", "description"},
		"resources": {"role", "view", "name", "uri", "uriTemplate", "description"},
		"evidence":  {"role", "view", "ruleId", "kind", "key", "digest"},
		"views":     {"role", "name", "from", "via"},
	},
}

// CanonicalLock parses a lockfile and returns its canonical on-disk bytes: entry descriptions
// normalised (D3), root $schema/$id removed from each inputSchema (D2), a missing view set to
// "default", entries sorted by declared role order, view and key, and the R26 key order.
// Tool-name validation and the size caps belong to the surface package, not here.
func CanonicalLock(data []byte) ([]byte, error) {
	v, err := Parse(data)
	if err != nil {
		return nil, err
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: top level is not an object", ErrShape)
	}
	if err := Canonicalize(doc); err != nil {
		return nil, err
	}
	return Pretty(doc, LockOrder)
}

// Canonicalize validates a parsed lockfile-shaped document and puts it in canonical form, in place:
// entry descriptions normalised (D3), root $schema/$id removed from each inputSchema (D2), a
// missing view set to "default", and entries sorted by declared role order, view and key. The
// caller encodes the result with Pretty(doc, LockOrder). The surface package reuses it.
func Canonicalize(doc map[string]any) error {
	allowed := map[string]bool{}
	for _, k := range LockOrder.Top {
		allowed[k] = true
	}
	// The version first: a later fastassert may add keys, and its file must say "upgrade", not
	// "unknown key" (cli#86). A version-1 file with an unknown key stays a plain invalid.
	if sv, ok := doc["schemaVersion"].(float64); !ok || sv != 1 {
		if ok && sv > 1 && !math.IsInf(sv, 0) && sv == math.Trunc(sv) {
			return fmt.Errorf("%w: %w: version %v, this binary reads 1; upgrade fastassert (or, if fastassert did not write this file, delete it and run lock --update)", ErrSchemaVersion, ErrNewerVersion, sv)
		}
		return fmt.Errorf("%w: want 1", ErrSchemaVersion)
	}
	for _, k := range sortedKeys(doc) {
		if !allowed[k] {
			return fmt.Errorf("%w %q", ErrUnknownKey, k)
		}
	}
	if m, present := doc["method"]; present {
		if _, ok := m.(string); !ok {
			return fmt.Errorf("%w: method must be a string", ErrShape)
		}
	}
	if s, present := doc["server"]; present {
		if _, ok := s.(map[string]any); !ok {
			return fmt.Errorf("%w: server must be an object", ErrShape)
		}
	}
	roleIndex, err := lockRoles(doc["roles"])
	if err != nil {
		return err
	}
	for _, name := range []string{"tools", "prompts", "resources", "evidence", "views"} {
		entries, err := objectArray(doc, name)
		if err != nil {
			return err
		}
		switch name {
		case "views":
			err = sortViews(entries, roleIndex)
		case "evidence":
			err = sortEvidence(entries, roleIndex)
		default:
			err = sortEntries(name, entries, roleIndex)
		}
		if err != nil {
			return err
		}
		doc[name] = entries
	}
	return nil
}

// lockRoles checks roles is a non-empty list of unique strings and returns each role's index,
// which is the sort order of entries (R14: declared order, lowest to highest).
func lockRoles(v any) (map[string]int, error) {
	roles, ok := v.([]any)
	if !ok || len(roles) == 0 {
		return nil, fmt.Errorf("%w: roles must be a non-empty array", ErrShape)
	}
	idx := make(map[string]int, len(roles))
	for i, r := range roles {
		s, ok := r.(string)
		if !ok || s == "" {
			return nil, fmt.Errorf("%w: roles must be non-empty strings", ErrShape)
		}
		if _, dup := idx[s]; dup {
			return nil, fmt.Errorf("%w: role %q listed twice", ErrShape, s)
		}
		idx[s] = i
	}
	return idx, nil
}

// objectArray returns doc[name] as a slice of objects; a missing key is an empty array.
func objectArray(doc map[string]any, name string) ([]any, error) {
	v, present := doc[name]
	if !present {
		return []any{}, nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: %s must be an array", ErrShape, name)
	}
	for _, e := range arr {
		if _, ok := e.(map[string]any); !ok {
			return nil, fmt.Errorf("%w: every %s entry must be an object", ErrShape, name)
		}
	}
	return arr, nil
}

type entryKey struct {
	role      int
	view, key string
	display   string
}

func stringField(e map[string]any, field, array string) (string, bool, error) {
	v, present := e[field]
	if !present {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", false, fmt.Errorf("%w: %s %s must be a string", ErrShape, array, field)
	}
	return s, true, nil
}

func sortEntries(array string, entries []any, roleIndex map[string]int) error {
	keys := make([]entryKey, len(entries))
	for i, raw := range entries {
		e := raw.(map[string]any)
		role, ok, err := stringField(e, "role", array)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: %s entry without role", ErrShape, array)
		}
		ri, declared := roleIndex[role]
		if !declared {
			return fmt.Errorf("%w: %q", ErrUnknownRole, role)
		}
		view, ok, err := stringField(e, "view", array)
		if err != nil {
			return err
		}
		if !ok {
			view = "default"
			e["view"] = view
		} else if view == "" {
			return fmt.Errorf("%w: %s view must not be empty (omit it for the default view)", ErrShape, array)
		}
		name, hasName, err := stringField(e, "name", array)
		if err != nil {
			return err
		}
		key := name
		if array == "resources" {
			uri, hasURI, err := stringField(e, "uri", array)
			if err != nil {
				return err
			}
			tmpl, hasTmpl, err := stringField(e, "uriTemplate", array)
			if err != nil {
				return err
			}
			switch {
			case hasURI:
				key = uri
			case hasTmpl:
				key = tmpl
			default:
				return fmt.Errorf("%w: resource without uri or uriTemplate", ErrShape)
			}
		} else if !hasName {
			return fmt.Errorf("%w: %s entry without name", ErrShape, array)
		}
		if d, ok, err := stringField(e, "description", array); err != nil {
			return err
		} else if ok {
			e["description"] = NormalizeDescription(d)
		}
		if array == "tools" {
			if schema, ok := e["inputSchema"].(map[string]any); ok {
				delete(schema, "$schema")
				delete(schema, "$id")
			}
		}
		keys[i] = entryKey{role: ri, view: view, key: key,
			display: fmt.Sprintf("%s %q view %q key %q", array, role, view, key)}
	}
	return sortByKey(entries, keys, func(a, b entryKey) int {
		if a.role != b.role {
			return a.role - b.role
		}
		if c := cmpKey(a.view, b.view); c != 0 {
			return c
		}
		return cmpKey(a.key, b.key)
	})
}

// evidenceKey orders evidence items: role index, view, ruleId, kind, key, then digest, an absent
// digest before a present one. All six equal is a duplicate.
type evidenceKey struct {
	role               int
	view, ruleID, kind string
	key, digest        string
	hasDigest          bool
	display            string
}

func sortEvidence(items []any, roleIndex map[string]int) error {
	keys := make([]evidenceKey, len(items))
	for i, raw := range items {
		e := raw.(map[string]any)
		role, ok, err := stringField(e, "role", "evidence")
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: evidence item without role", ErrShape)
		}
		ri, declared := roleIndex[role]
		if !declared {
			return fmt.Errorf("%w: %q", ErrUnknownRole, role)
		}
		view, ok, err := stringField(e, "view", "evidence")
		if err != nil {
			return err
		}
		if !ok {
			view = "default"
			e["view"] = view
		} else if view == "" {
			return fmt.Errorf("%w: evidence view must not be empty (omit it for the default view)", ErrShape)
		}
		k := evidenceKey{role: ri, view: view}
		for _, f := range []struct {
			name string
			dst  *string
		}{{"ruleId", &k.ruleID}, {"kind", &k.kind}, {"key", &k.key}} {
			v, ok, err := stringField(e, f.name, "evidence")
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: evidence item without %s", ErrShape, f.name)
			}
			*f.dst = v
		}
		k.digest, k.hasDigest, err = stringField(e, "digest", "evidence")
		if err != nil {
			return err
		}
		k.display = fmt.Sprintf("evidence %q view %q rule %q kind %q key %q", role, view, k.ruleID, k.kind, k.key)
		keys[i] = k
	}
	cmp := func(a, b evidenceKey) int {
		if a.role != b.role {
			return a.role - b.role
		}
		for _, p := range [][2]string{{a.view, b.view}, {a.ruleID, b.ruleID}, {a.kind, b.kind}, {a.key, b.key}} {
			if c := cmpKey(p[0], p[1]); c != 0 {
				return c
			}
		}
		switch {
		case a.hasDigest != b.hasDigest:
			if !a.hasDigest {
				return -1
			}
			return 1
		case !a.hasDigest:
			return 0
		}
		return cmpKey(a.digest, b.digest)
	}
	idx := make([]int, len(items))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(i, j int) bool { return cmp(keys[idx[i]], keys[idx[j]]) < 0 })
	sorted := make([]any, len(items))
	for i, j := range idx {
		sorted[i] = items[j]
		if i > 0 && cmp(keys[idx[i-1]], keys[j]) == 0 {
			return fmt.Errorf("%w: %s", ErrDuplicateEntry, keys[j].display)
		}
	}
	copy(items, sorted)
	return nil
}

func sortViews(entries []any, roleIndex map[string]int) error {
	keys := make([]entryKey, len(entries))
	for i, raw := range entries {
		e := raw.(map[string]any)
		role, ok, err := stringField(e, "role", "views")
		if err != nil {
			return err
		}
		name, hasName, err := stringField(e, "name", "views")
		if err != nil {
			return err
		}
		if !ok || !hasName {
			return fmt.Errorf("%w: views entry needs role and name", ErrShape)
		}
		ri, declared := roleIndex[role]
		if !declared {
			return fmt.Errorf("%w: %q", ErrUnknownRole, role)
		}
		keys[i] = entryKey{role: ri, key: name, display: fmt.Sprintf("view %q of role %q", name, role)}
	}
	return sortByKey(entries, keys, func(a, b entryKey) int {
		if a.role != b.role {
			return a.role - b.role
		}
		return cmpKey(a.key, b.key)
	})
}

// sortByKey sorts entries by their keys and rejects two entries that cmp calls equal, so the
// sort order and the duplicate rule can never disagree.
func sortByKey(entries []any, keys []entryKey, cmp func(a, b entryKey) int) error {
	idx := make([]int, len(entries))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(i, j int) bool { return cmp(keys[idx[i]], keys[idx[j]]) < 0 })
	sorted := make([]any, len(entries))
	for i, j := range idx {
		sorted[i] = entries[j]
		if i > 0 && cmp(keys[idx[i-1]], keys[j]) == 0 {
			return fmt.Errorf("%w: %s", ErrDuplicateEntry, keys[j].display)
		}
	}
	copy(entries, sorted)
	return nil
}

func cmpKey(a, b string) int {
	switch {
	case a == b:
		return 0
	case lessKey(a, b):
		return -1
	default:
		return 1
	}
}

// NormalizeDescription applies D3 to an entry-level description: CRLF and a lone CR become LF,
// and trailing Unicode whitespace is trimmed once at the end of the whole string. Nothing else
// changes: zero-width and bidi characters stay, because the poisoning rules read this text.
func NormalizeDescription(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.TrimRightFunc(s, unicode.IsSpace)
}
