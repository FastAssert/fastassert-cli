package lock

import (
	"bytes"
	"slices"
	"sort"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// Change is one difference between a lockfile and a surface (L5). Kind is one of tool-added,
// tool-removed, tool-changed, the same for prompt- and resource-, role-added, role-removed,
// roles-reordered, method-changed, server-changed, evidence-added and evidence-removed.
// Role, View and Key identify the entry (Key is the name, or for a resource the uri, else the
// uriTemplate; for evidence, the evidence key). Fields, set only for *-changed, names the
// top-level fields that differ, in lockfile order and then sorted: for display only, never for
// a decision. Old and New hold the whole entry maps of a *-changed; for evidence-removed Old, and for
// evidence-added New, holds the surface.Evidence value (ruleId, kind, key, digest).
// IsCosmetic derives from them alone. LockLine is the 1-based line of the lockfile passed to
// Diff that the change points at (0 with no lockfile).
type Change struct {
	Kind, Role, View, Key string
	Fields                []string
	Old, New              any
	LockLine              int
}

type entryKey3 struct{ kind, role, view, key string }

type evKey struct {
	role, view string
	e          surface.Evidence
}

type entryInfo struct {
	m    map[string]any
	line int
}

// position is where an element sits in the lockfile's canonical order, for the insertion
// point of an added element.
type position struct {
	role      int
	view, key string
	ev        surface.Evidence
	line      int
}

var kindNames = map[string]string{"tools": "tool", "prompts": "prompt", "resources": "resource"}
var kindRank = map[string]int{"tools": 3, "prompts": 4, "resources": 5}

// KindLabel is the singular label of an entry array: "tool" for "tools", "prompt" for
// "prompts", "resource" for "resources"; "" for anything else.
func KindLabel(kind string) string { return kindNames[kind] }

// withPair returns m itself when it names its role and view, else a copy that does, so that
// entries are compared like with like.
func withPair(m map[string]any, role, view string) map[string]any {
	_, hasRole := m["role"]
	_, hasView := m["view"]
	if hasRole && hasView {
		return m
	}
	c := make(map[string]any, len(m)+2)
	for k, v := range m {
		c[k] = v
	}
	if !hasRole {
		c["role"] = role
	}
	if !hasView {
		c["view"] = view
	}
	return c
}

func sameValue(a, b any) bool {
	ca, errA := canon.Compact(a)
	cb, errB := canon.Compact(b)
	return errA == nil && errB == nil && bytes.Equal(ca, cb)
}

// differingFields lists the top-level fields of two entries that differ: the lockfile order of
// that kind first, then the rest sorted.
func differingFields(kind string, a, b map[string]any) []string {
	var diff []string
	seen := make(map[string]bool, len(a)+len(b))
	for _, m := range [...]map[string]any{a, b} {
		for k := range m {
			if seen[k] {
				continue
			}
			seen[k] = true
			va, okA := a[k]
			vb, okB := b[k]
			if okA != okB || !sameValue(va, vb) {
				diff = append(diff, k)
			}
		}
	}
	order := canon.LockOrder.Entries[kind]
	rank := func(k string) int {
		if i := slices.Index(order, k); i >= 0 {
			return i
		}
		return len(order)
	}
	slices.SortFunc(diff, func(x, y string) int {
		if rx, ry := rank(x), rank(y); rx != ry {
			return rx - ry
		}
		return canon.KeyCompare(x, y)
	})
	return diff
}

// IsCosmetic reports whether c is a tool-changed that differs only in how the input schema is
// spelled (L13, P3): Old and New are both non-nil maps, they are equal once inputSchema is left
// out, and their inputSchema values are canon.SchemaEqual. It looks at Old and New alone, never
// at Fields, so a caller cannot mark a change cosmetic. Anything else is false.
func IsCosmetic(c Change) bool {
	if c.Kind != "tool-changed" {
		return false
	}
	old, ok1 := c.Old.(map[string]any)
	cur, ok2 := c.New.(map[string]any)
	if !ok1 || !ok2 || old == nil || cur == nil {
		return false
	}
	return sameValue(without(old, "inputSchema"), without(cur, "inputSchema")) && canon.SchemaEqual(old["inputSchema"], cur["inputSchema"])
}

// DiffOptions narrows a Diff. Scope nil compares every role of either side; a non-nil Scope
// only those roles (L15). TolerateMissingViews is the opt-in of the local per-role helper flow
// only: it skips a lockfile (role, view) that the set has no file for while the set has other
// files of that role, unless the set is complete (Set.Roles non-nil). Without it a lockfile
// (role, view) of a compared role with no file in the set is reported removed, scoped or not,
// so a run that omits a view cannot hide it. CI never sets it.
type DiffOptions struct {
	Scope                []string
	TolerateMissingViews bool
}

// Diff compares a lockfile with a surface and returns the changes, sorted: method, server,
// roles, tools, prompts, resources, evidence; then role (the lockfile's order, then roles new
// in the set, in file order), view and key. Lines point into l, which may be nil (no lockfile:
// everything is added, every line 0). l may come from Read, or be the lockfile of a base
// compared against head.Set().
//
// The method and server name are compared whatever the options; protocolVersions, run ID and
// producer never. An empty file in the set equals an absent (role, view). A nil set is an
// empty set.
func Diff(l *Lock, set *surface.Set, opt DiffOptions) []Change {
	if set == nil {
		set = &surface.Set{} // fail closed: no surface is an empty surface, not "no changes"
	}
	var scopeSet map[string]bool
	if opt.Scope != nil {
		scopeSet = setOf(opt.Scope)
	}
	inScope := func(r string) bool { return scopeSet == nil || scopeSet[r] }
	top := func(k string) int {
		if l == nil {
			return 0
		}
		return l.topLine(k)
	}

	// Role order: the lockfile's, then roles new in the set in file order.
	roleIdx := map[string]int{}
	addRole := func(r string) {
		if _, ok := roleIdx[r]; !ok {
			roleIdx[r] = len(roleIdx)
		}
	}
	if l != nil {
		for _, r := range l.Roles {
			addRole(r)
		}
		for _, f := range l.Files {
			addRole(f.Role)
		}
	}
	var setRoleOrder []string
	setRoles := map[string]bool{}
	setPairs := map[[2]string]bool{}
	for _, f := range set.Files {
		if !setRoles[f.Role] {
			setRoles[f.Role] = true
			setRoleOrder = append(setRoleOrder, f.Role)
		}
		setPairs[[2]string{f.Role, f.View}] = true
		addRole(f.Role)
	}
	complete := set.Roles != nil
	covered := func(role, view string) bool {
		return inScope(role) && (!opt.TolerateMissingViews || complete || setPairs[[2]string{role, view}] || !setRoles[role])
	}

	// Flatten both sides to maps.
	oldEntries := map[entryKey3]entryInfo{}
	oldEvidence := map[evKey]int{}
	var flat [3][]position
	var flatEv []position
	kinds := [...]string{"tools", "prompts", "resources"}
	if l != nil {
		var count [3]int
		evCount := 0
		for _, f := range l.Files {
			for ki, kind := range kinds {
				for _, raw := range fileEntries(f, kind) {
					m, ok := raw.(map[string]any)
					if !ok {
						continue
					}
					key := EntryKey(kind, m)
					line := l.elemLine(kind, count[ki])
					count[ki]++
					oldEntries[entryKey3{kind, f.Role, f.View, key}] = entryInfo{withPair(m, f.Role, f.View), line}
					flat[ki] = append(flat[ki], position{role: roleIdx[f.Role], view: f.View, key: key, line: line})
				}
			}
			for _, e := range f.Evidence {
				line := l.elemLine("evidence", evCount)
				evCount++
				oldEvidence[evKey{f.Role, f.View, e}] = line
				flatEv = append(flatEv, position{role: roleIdx[f.Role], view: f.View, ev: e, line: line})
			}
		}
	}
	// insertAt is the line an added element points at: the first element of list (the array's
	// elements in lockfile order) that sorts after it, else the array's `]`, else its key line.
	// keyCmp compares an element's key with the added one's.
	insertAt := func(array string, list []position, role, view string, keyCmp func(p position) int) int {
		if l == nil {
			return 0
		}
		ri := roleIdx[role]
		i := sort.Search(len(list), func(i int) bool {
			p := list[i]
			if p.role != ri {
				return p.role > ri
			}
			if c := canon.KeyCompare(p.view, view); c != 0 {
				return c > 0
			}
			return keyCmp(p) > 0
		})
		switch {
		case i < len(list):
			return list[i].line
		case len(list) > 0:
			return l.closeLine(array)
		}
		return top(array)
	}

	type ranked struct {
		Change
		rank, role int
		tie        string
	}
	var out []ranked
	emit := func(c Change, rank int, tie string) {
		ri := -1
		if c.Role != "" {
			ri = roleIdx[c.Role]
		}
		out = append(out, ranked{c, rank, ri, tie})
	}

	if l != nil {
		if l.Method != set.Method {
			emit(Change{Kind: "method-changed", LockLine: top("method")}, 0, "")
		}
		if (l.Server == nil) != (set.Server == nil) || (l.Server != nil && l.Server.Name != set.Server.Name) {
			line := top("server")
			if line == 0 {
				line = top("roles")
			}
			emit(Change{Kind: "server-changed", LockLine: line}, 1, "")
		}
	}

	// Roles.
	lockRoles := map[string]bool{}
	if l != nil {
		for _, r := range l.Roles {
			lockRoles[r] = true
			if inScope(r) && !setRoles[r] {
				emit(Change{Kind: "role-removed", Role: r, LockLine: l.RoleLine(r)}, 2, "")
			}
		}
		if set.Roles != nil {
			keep := func(order []string, other map[string]bool) []string {
				var o []string
				for _, r := range order {
					if other[r] && inScope(r) {
						o = append(o, r)
					}
				}
				return o
			}
			setSet := map[string]bool{}
			for _, r := range set.Roles {
				setSet[r] = true
			}
			if !slices.Equal(keep(l.Roles, setSet), keep(set.Roles, lockRoles)) {
				emit(Change{Kind: "roles-reordered", LockLine: top("roles")}, 2, "")
			}
		}
	}
	for _, r := range setRoleOrder {
		if inScope(r) && !lockRoles[r] {
			emit(Change{Kind: "role-added", Role: r, LockLine: top("roles")}, 2, "")
		}
	}

	// Entries.
	newEntries := map[entryKey3]map[string]any{}
	for _, f := range set.Files {
		for _, kind := range kinds {
			for _, raw := range fileEntries(f, kind) {
				m, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				newEntries[entryKey3{kind, f.Role, f.View, EntryKey(kind, m)}] = withPair(m, f.Role, f.View)
			}
		}
	}
	for k, o := range oldEntries {
		if !covered(k.role, k.view) {
			continue
		}
		c := Change{Role: k.role, View: k.view, Key: k.key, LockLine: o.line}
		n, ok := newEntries[k]
		switch {
		case !ok:
			c.Kind = kindNames[k.kind] + "-removed"
		case !sameValue(o.m, n):
			c.Kind = kindNames[k.kind] + "-changed"
			c.Fields, c.Old, c.New = differingFields(k.kind, o.m, n), o.m, n
		default:
			continue
		}
		emit(c, kindRank[k.kind], "")
	}
	for k := range newEntries {
		if !inScope(k.role) {
			continue
		}
		if _, ok := oldEntries[k]; ok {
			continue
		}
		ki := slices.Index(kinds[:], k.kind)
		emit(Change{Kind: kindNames[k.kind] + "-added", Role: k.role, View: k.view, Key: k.key,
			LockLine: insertAt(k.kind, flat[ki], k.role, k.view, func(p position) int { return canon.KeyCompare(p.key, k.key) })},
			kindRank[k.kind], "")
	}

	// Evidence.
	newEvidence := map[evKey]bool{}
	for _, f := range set.Files {
		for _, e := range f.Evidence {
			newEvidence[evKey{f.Role, f.View, e}] = true
		}
	}
	tie := func(e surface.Evidence) string { return e.RuleID + "\x00" + e.Kind + "\x00" + e.Digest }
	for k, line := range oldEvidence {
		if covered(k.role, k.view) && !newEvidence[k] {
			emit(Change{Kind: "evidence-removed", Role: k.role, View: k.view, Key: k.e.Key, Old: k.e, LockLine: line}, 6, tie(k.e))
		}
	}
	for k := range newEvidence {
		if _, ok := oldEvidence[k]; !ok && inScope(k.role) {
			emit(Change{Kind: "evidence-added", Role: k.role, View: k.view, Key: k.e.Key, New: k.e,
				LockLine: insertAt("evidence", flatEv, k.role, k.view, func(p position) int { return evidenceCmp(p.ev, k.e) })}, 6, tie(k.e))
		}
	}

	slices.SortFunc(out, func(a, b ranked) int {
		switch {
		case a.rank != b.rank:
			return a.rank - b.rank
		case a.role != b.role:
			return a.role - b.role
		}
		for _, p := range [...][2]string{{a.View, b.View}, {a.Key, b.Key}, {a.tie, b.tie}} {
			if c := canon.KeyCompare(p[0], p[1]); c != 0 {
				return c
			}
		}
		return canon.KeyCompare(a.Kind, b.Kind)
	})
	if len(out) == 0 {
		return nil
	}
	res := make([]Change, len(out))
	for i, r := range out {
		res[i] = r.Change
	}
	return res
}
