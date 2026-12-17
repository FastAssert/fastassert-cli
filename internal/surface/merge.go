package surface

import (
	"sort"
	"strings"

	"github.com/FastAssert/fastassert-cli/internal/canon"
)

// Set is the surface files of one test run, checked to belong together (S10, S12).
type Set struct {
	Method           Method
	RunID            string
	Server           *Server  // the one server seen, or nil when no file carried one
	ProtocolVersions []string // distinct protocolVersion values in canon key order
	Files            []*File  // in the order given to Merge
	// Roles is the declared role order, lowest to highest, when the set carries one: nil from
	// Merge (a run's files sort by name, so a run has no order), set by lock.Lock.Set. Diff
	// compares orders only when both sides have one.
	Roles []string
}

// Merge checks that files form one run and returns them as a Set. It refuses an empty list (a
// run with no surface file is a missing input, not an empty surface), a duplicate (role, view),
// more than one runId, method or server name, and roles or (role, view) pairs that differ only
// in letter case. A file without a server block is compatible with any. The tool cap is per
// (role, view) and was enforced by Decode, so it is not summed here.
func Merge(files []*File) (*Set, error) {
	if len(files) == 0 {
		return nil, invalidf("no surface files to merge")
	}
	s := &Set{Files: files}
	folded := map[string]string{} // lower-cased role+view -> the first spelling
	roles := map[string]string{}  // lower-cased role -> the first spelling
	versions := map[string]bool{}
	for i, f := range files {
		if f == nil {
			return nil, invalidf("surface file %d is nil", i)
		}
		pair := f.Role + "\x00" + f.View
		key := strings.ToLower(f.Role) + "\x00" + strings.ToLower(f.View)
		if folded[key] == pair {
			return nil, invalidf("role %q view %q appears in more than one file", f.Role, f.View)
		}
		if first, ok := roles[strings.ToLower(f.Role)]; ok && first != f.Role {
			return nil, invalidf("roles %q and %q differ only in letter case", first, f.Role)
		}
		roles[strings.ToLower(f.Role)] = f.Role
		if first, ok := folded[key]; ok {
			a, b := strings.Replace(first, "\x00", "@", 1), f.Role+"@"+f.View
			return nil, invalidf("role and view %q and %q differ only in letter case", a, b)
		}
		folded[key] = pair
		if i == 0 {
			s.Method, s.RunID = f.Method, f.RunID
		}
		if f.RunID != s.RunID {
			return nil, invalidf("files come from more than one run: %q and %q", s.RunID, f.RunID)
		}
		if f.Method != s.Method {
			return nil, invalidf("files use more than one method: %q and %q", string(s.Method), string(f.Method))
		}
		if f.Server == nil {
			continue
		}
		if s.Server == nil {
			srv := *f.Server
			s.Server = &srv
		} else if f.Server.Name != s.Server.Name {
			return nil, invalidf("files come from different servers: %q and %q", s.Server.Name, f.Server.Name)
		}
		versions[f.Server.ProtocolVersion] = true
	}
	for v := range versions {
		s.ProtocolVersions = append(s.ProtocolVersions, v)
	}
	sort.Slice(s.ProtocolVersions, func(i, j int) bool { return canon.KeyLess(s.ProtocolVersions[i], s.ProtocolVersions[j]) })
	return s, nil
}

// Entry is one tool, prompt or resource of one role and view, with its comparison key.
type Entry struct {
	Kind, Role, View, Key string
	Value                 map[string]any
}

// Entries lists every entry of every file, sorted by kind (tools, prompts, resources, in that
// fixed order), then by the role's position in Files (the first file that names it), then view
// and key in canon key order. Key is the name, or for resources the uri, else the uriTemplate.
// Role and view come from the file header, which Decode has checked against each entry (S1).
// Values are the decoded maps themselves, not copies.
func (s *Set) Entries() []Entry {
	rolePos := map[string]int{}
	for _, f := range s.Files {
		if _, ok := rolePos[f.Role]; !ok {
			rolePos[f.Role] = len(rolePos)
		}
	}
	var out []Entry
	for _, f := range s.Files {
		for _, arr := range []struct {
			kind    string
			entries []any
		}{{"tools", f.Tools}, {"prompts", f.Prompts}, {"resources", f.Resources}} {
			for _, raw := range arr.entries {
				m, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				key, _ := entryKeyOf(arr.kind, m) // Decode checked every key
				out = append(out, Entry{arr.kind, f.Role, f.View, key, m})
			}
		}
	}
	kindPos := map[string]int{"tools": 0, "prompts": 1, "resources": 2}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch {
		case a.Kind != b.Kind:
			return kindPos[a.Kind] < kindPos[b.Kind]
		case a.Role != b.Role:
			return rolePos[a.Role] < rolePos[b.Role]
		case a.View != b.View:
			return canon.KeyLess(a.View, b.View)
		}
		return canon.KeyLess(a.Key, b.Key)
	})
	return out
}
