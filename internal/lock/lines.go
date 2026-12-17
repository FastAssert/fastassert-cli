package lock

import (
	"bytes"
	"slices"
	"sort"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// lineIndex records where the structure of a canonical lockfile sits (L4). Lines are 1-based
// and split on '\n' only. It is built by ordinal position: canonical output puts every
// top-level key at indent 2 and every element of a top-level array at indent 4 (`{` for an
// object, the quoted string for `roles`), and a string cannot hold a raw newline, so no
// description, name or key can move or fake one of those lines. The k-th element line of an
// array is the k-th element of the parsed model, and a count that disagrees is ErrInvalid.
type lineIndex struct {
	top     map[string]int32   // top-level key -> its line
	closing map[string]int32   // non-empty array -> the line of its `]`
	elems   map[string][]int32 // array -> the line of each element, in order
}

var indexedArrays = [...]string{"roles", "tools", "prompts", "resources", "evidence", "views"}

// buildIndex scans the canonical bytes raw of l and checks the result against l's model.
func buildIndex(raw []byte, l *Lock) (lineIndex, error) {
	ix := lineIndex{top: map[string]int32{}, closing: map[string]int32{}, elems: map[string][]int32{}}
	cur := ""
	line := int32(0)
	for pos := 0; pos < len(raw); {
		end := bytes.IndexByte(raw[pos:], '\n')
		if end < 0 {
			end = len(raw) - pos
		}
		ln := raw[pos : pos+end]
		pos += end + 1
		line++
		switch {
		case len(ln) > 3 && ln[0] == ' ' && ln[1] == ' ' && ln[2] == '"':
			q := bytes.IndexByte(ln[3:], '"')
			if q < 0 {
				continue
			}
			name := string(ln[3 : 3+q])
			rest := ln[3+q+1:]
			if !bytes.HasPrefix(rest, []byte(": ")) {
				continue
			}
			if _, dup := ix.top[name]; dup {
				return ix, invalidf("line index: key %q appears twice at the top level", name)
			}
			ix.top[name] = line
			val := rest[2:]
			cur = ""
			if slices.Contains(indexedArrays[:], name) && len(val) > 0 && val[0] == '[' && !bytes.HasPrefix(val, []byte("[]")) {
				cur = name
			}
		case cur != "" && (string(ln) == "  ]" || string(ln) == "  ],"):
			ix.closing[cur] = line
			cur = ""
		case cur != "" && len(ln) > 4 && string(ln[:4]) == "    " && (ln[4] == '{' || ln[4] == '"'):
			ix.elems[cur] = append(ix.elems[cur], line)
		}
	}
	want := map[string]int{"roles": len(l.Roles), "views": len(l.Views)}
	for _, f := range l.Files {
		want["tools"] += len(f.Tools)
		want["prompts"] += len(f.Prompts)
		want["resources"] += len(f.Resources)
		want["evidence"] += len(f.Evidence)
	}
	for _, k := range [...]string{"schemaVersion", "method"} {
		if ix.top[k] == 0 {
			return ix, invalidf("line index: no line for %q", k)
		}
	}
	for _, a := range indexedArrays {
		if ix.top[a] == 0 {
			return ix, invalidf("line index: no line for %q", a)
		}
		if got := len(ix.elems[a]); got != want[a] {
			return ix, invalidf("line index: %d lines for %d %s", got, want[a], a)
		}
		if want[a] > 0 && ix.closing[a] == 0 {
			return ix, invalidf("line index: %s is not closed", a)
		}
	}
	return ix, nil
}

// topLine is the line of the top-level key (`  "tools": [`), or 0 when it is absent or the
// lock has no index. Diff anchors changes with no element (method, server) here.
func (l *Lock) topLine(key string) int { return int(l.index.top[key]) }

// closeLine is the line of the `]` closing a non-empty top-level array, or 0. Diff anchors an
// addition here when no element sorts after it.
func (l *Lock) closeLine(array string) int { return int(l.index.closing[array]) }

// elemLine is the line of the i-th element of a top-level array, or 0.
func (l *Lock) elemLine(array string, i int) int {
	e := l.index.elems[array]
	if i < 0 || i >= len(e) {
		return 0
	}
	return int(e[i])
}

// RoleLine is the line of a role in the `roles` array, or 0 (also when l did not come from Read).
func (l *Lock) RoleLine(role string) int {
	for i, r := range l.Roles {
		if r == role {
			return l.elemLine("roles", i)
		}
	}
	return 0
}

// EntryKey is the comparison key of a tool, prompt or resource ("tools", "prompts" or
// "resources"), by canon's rule: the name, or for a resource the uri, else the uriTemplate; ""
// when the entry has none.
func EntryKey(kind string, e map[string]any) string {
	if kind == "resources" {
		if s, ok := e["uri"].(string); ok {
			return s
		}
		s, _ := e["uriTemplate"].(string)
		return s
	}
	s, _ := e["name"].(string)
	return s
}

func fileEntries(f *surface.File, kind string) []any {
	switch kind {
	case "tools":
		return f.Tools
	case "prompts":
		return f.Prompts
	case "resources":
		return f.Resources
	}
	return nil
}

// locate finds the file of (role, view) and the number of elements of this array that come
// before it in the lockfile; size gives an array's length in a file.
func (l *Lock) locate(role, view string, size func(*surface.File) int) (f *surface.File, before int) {
	for _, g := range l.Files {
		if g.Role == role && g.View == view {
			return g, before
		}
		before += size(g)
	}
	return nil, 0
}

// EntryLine returns the 1-based line of the `{` that opens the tool, prompt or resource of
// that role, view and key ("tools", "prompts" or "resources"; the key is the name, or for a
// resource the uri, else the uriTemplate), or 0 when there is none or l did not come from
// Read. It works on a Lock that Read produced, whose files are in canonical order.
func (l *Lock) EntryLine(kind, role, view, key string) int {
	return l.EntryLines(kind, role, view)(key)
}

// EntryLines is EntryLine for one (role, view) and kind: it finds the file once and returns a
// lookup from key to line, for a caller that locates many entries of one file.
func (l *Lock) EntryLines(kind, role, view string) func(key string) int {
	none := func(string) int { return 0 }
	if kind != "tools" && kind != "prompts" && kind != "resources" {
		return none
	}
	f, before := l.locate(role, view, func(g *surface.File) int { return len(fileEntries(g, kind)) })
	if f == nil {
		return none
	}
	entries := fileEntries(f, kind)
	return func(key string) int {
		i := sort.Search(len(entries), func(i int) bool {
			m, _ := entries[i].(map[string]any)
			return !canon.KeyLess(EntryKey(kind, m), key)
		})
		if i == len(entries) {
			return 0
		}
		if m, _ := entries[i].(map[string]any); EntryKey(kind, m) != key {
			return 0
		}
		return l.elemLine(kind, before+i)
	}
}

func evidenceCmp(a, b surface.Evidence) int {
	for _, p := range [...][2]string{{a.RuleID, b.RuleID}, {a.Kind, b.Kind}, {a.Key, b.Key}, {a.Digest, b.Digest}} {
		if c := canon.KeyCompare(p[0], p[1]); c != 0 {
			return c
		}
	}
	return 0
}

// EvidenceLine is the line of the `{` of an evidence item of that role and view, or 0 when there
// is none or l did not come from Read.
func (l *Lock) EvidenceLine(role, view string, e surface.Evidence) int {
	f, before := l.locate(role, view, func(g *surface.File) int { return len(g.Evidence) })
	if f == nil {
		return 0
	}
	i := sort.Search(len(f.Evidence), func(i int) bool { return evidenceCmp(f.Evidence[i], e) >= 0 })
	if i == len(f.Evidence) || evidenceCmp(f.Evidence[i], e) != 0 {
		return 0
	}
	return l.elemLine("evidence", before+i)
}

// RolesLine is the line of the top-level `roles` key, or 0 when there is none or l did not
// come from Read. MCP02.roles.role-removed anchors here.
func (l *Lock) RolesLine() int { return l.topLine("roles") }
