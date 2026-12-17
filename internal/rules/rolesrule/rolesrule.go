// Package rolesrule is the matcher of the roles family (MCP02.roles.*): rules about which role
// can see which tool, judged against the declared role order (R14, lowest first).
package rolesrule

import (
	"fmt"
	"slices"

	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
)

// The rule IDs this family runs.
const (
	DestructiveVisibleLow = "MCP02.roles.destructive-visible-low"
	GainedVisibility      = "MCP02.roles.gained-visibility"
	RoleRemoved           = "MCP02.roles.role-removed"
)

// Detail codes: the closed set a finding's Detail may hold. Never server text.
const (
	detailHint       = "destructive-hint"
	detailName       = "destructive-name"
	detailFromHigher = "from-higher-role"
	detailNewTool    = "new-tool"
)

// Check runs the family over in: destructive-visible-low and gained-visibility on the in-scope
// run files of roles below the top (one finding per tool pointer, see resolve), then
// role-removed for each role of the base lockfile that HEAD's lockfile lacks. With no trusted
// role order the two tool rules emit nothing (NoOrder says when that hides something). It errors
// only when a rule is missing from the pack (it is embedded, so a missing one is a broken binary).
func Check(in rules.Input, p rules.Pack) ([]report.Finding, error) {
	pk := map[string]rules.Rule{}
	for _, id := range []string{DestructiveVisibleLow, GainedVisibility, RoleRemoved} {
		r, ok := p[id]
		if !ok {
			return nil, fmt.Errorf("rule pack lacks %s", id)
		}
		pk[id] = r
	}
	var out []report.Finding
	if ord := order(in); len(ord) > 0 && in.Run != nil {
		m := &matcher{in: in, ord: ord, rank: map[string]int{}, names: map[string]bool{}}
		for i, r := range ord {
			m.rank[r] = i
		}
		for _, n := range pk[DestructiveVisibleLow].Params["names"] {
			m.names[n] = true
		}
		out = append(m.destructiveVisibleLow(pk[DestructiveVisibleLow]), m.gainedVisibility(pk[GainedVisibility])...)
		out = resolve(report.Override(out, in.Overrides()))
	}
	for _, r := range lock.RemovedRoles(in.Base, in.Lock, in.Scope) {
		out = append(out, report.FromRule(pk[RoleRemoved], report.Loc(in.Lock.RolesLine(), r), ""))
	}
	return out, nil
}

// order is the role order, lowest first, from a source the change cannot edit to its advantage:
// the effective config's roles (the base's in CI), else the base lockfile's; HEAD's lockfile
// only outside CI. nil when there is none.
func order(in rules.Input) []string {
	switch {
	case in.Config != nil && len(in.Config.Roles) > 0:
		return in.Config.Roles
	case in.Base != nil && len(in.Base.Roles) > 0:
		return in.Base.Roles
	case !in.CI && in.Lock != nil:
		return in.Lock.Roles
	}
	return nil
}

// NoOrder reports that the tool rules were skipped for want of a role order while the run has
// more than one role in scope (with one role, that role is the top and nothing is below it).
func NoOrder(in rules.Input) bool {
	if len(order(in)) > 0 || in.Run == nil {
		return false
	}
	var roles []string
	for _, f := range in.Run.Files {
		if inScope(in, f.Role) && !slices.Contains(roles, f.Role) {
			roles = append(roles, f.Role)
		}
	}
	return len(roles) > 1
}

func inScope(in rules.Input, role string) bool {
	return in.Scope == nil || slices.Contains(in.Scope, role)
}

type matcher struct {
	in    rules.Input
	ord   []string
	rank  map[string]int // role -> position in ord; an unlisted role has none (-1)
	names map[string]bool
}

func (m *matcher) rankOf(role string) int {
	if r, ok := m.rank[role]; ok {
		return r
	}
	return -1
}

// belowTop: every role except the last of the order, an unlisted one included.
func (m *matcher) belowTop(role string) bool { return role != m.ord[len(m.ord)-1] }

// toolName is the name of a run tool entry ("" when it is not an object with a string name).
func toolName(raw any) (map[string]any, string) {
	t, _ := raw.(map[string]any)
	name, _ := t["name"].(string)
	return t, name
}

// lines returns a lookup from tool name to its line in HEAD's lockfile for (role, view), else the
// role's line, else 0. It locates the file once.
func (m *matcher) lines(role, view string) func(name string) int {
	l := m.in.Lock
	if l == nil {
		return func(string) int { return 0 }
	}
	entry, roleLine := l.EntryLines("tools", role, view), l.RoleLine(role)
	return func(name string) int {
		if n := entry(name); n > 0 {
			return n
		}
		return roleLine
	}
}

// destructive reports why a tool is destructive: a literal destructiveHint true (detailHint), or
// a name token in names (detailName); "" when it is not.
func destructive(names map[string]bool, tool map[string]any, name string) string {
	if rules.Destructive(tool) {
		return detailHint
	}
	for _, t := range rules.Tokens(name) {
		if names[t] {
			return detailName
		}
	}
	return ""
}

// destructiveVisibleLow: every destructive tool of an in-scope run file of a role below the top.
// A hint keeps the rule's severity; a name alone is MEDIUM.
func (m *matcher) destructiveVisibleLow(r rules.Rule) []report.Finding {
	var out []report.Finding
	for _, f := range m.in.Run.Files {
		if !inScope(m.in, f.Role) || !m.belowTop(f.Role) {
			continue
		}
		var lines func(string) int
		for _, raw := range f.Tools {
			t, name := toolName(raw)
			detail := destructive(m.names, t, name)
			if detail == "" {
				continue
			}
			if lines == nil {
				lines = m.lines(f.Role, f.View)
			}
			fd := report.FromRule(r, report.Loc(lines(name), rules.Scoped(f.Role, f.View)+"/"+name), name)
			fd.Detail = detail
			if detail == detailName {
				fd.Severity = min(fd.Severity, rules.Medium)
			}
			out = append(out, fd)
		}
	}
	return out
}

type pair struct{ role, view string }

// gainedVisibility: a tool a role below the top can now see. With a base lockfile (CI, spec G1)
// the base supplies what changed: each tool of a run (role, view) missing from the base's (role,
// view), where a (role, view) the base lacks (a new view, a new role) holds nothing. Without one
// (local), each tool-added of in.Changes (against HEAD's lockfile) whose (role, view) HEAD's
// lockfile has; there a new role or view stays with the gate's role-added and tool-added. HIGH
// when a strictly higher role of the reference lockfile has the tool in any view, else MEDIUM.
func (m *matcher) gainedVisibility(r rules.Rule) []report.Finding {
	ref := m.in.Base
	if ref == nil {
		ref = m.in.Lock.Names() // nil when there is no lockfile
	}
	if ref == nil {
		return nil
	}
	held := map[pair]map[string]bool{} // (role, view) of ref -> its tool names
	highest := map[string]int{}        // tool name -> the highest rank of a ref role that has it
	for _, f := range ref.Files {
		names := map[string]bool{}
		rk := m.rankOf(f.Role)
		for _, name := range f.Tools {
			names[name] = true
			if h, ok := highest[name]; !ok || rk > h {
				highest[name] = rk
			}
		}
		held[pair{f.Role, f.View}] = names
	}
	find := func(role, view, name string, line int) report.Finding {
		fd := report.FromRule(r, report.Loc(line, rules.Scoped(role, view)+"/"+name), name)
		if h, ok := highest[name]; ok && h > m.rankOf(role) {
			fd.Detail = detailFromHigher
		} else {
			fd.Detail, fd.Severity = detailNewTool, min(fd.Severity, rules.Medium)
		}
		return fd
	}
	var out []report.Finding
	if m.in.Base != nil {
		for _, f := range m.in.Run.Files {
			had := held[pair{f.Role, f.View}] // nil for a new (role, view): every tool is gained
			if !inScope(m.in, f.Role) || !m.belowTop(f.Role) {
				continue
			}
			var lines func(string) int
			for _, raw := range f.Tools {
				if _, name := toolName(raw); !had[name] {
					if lines == nil {
						lines = m.lines(f.Role, f.View)
					}
					out = append(out, find(f.Role, f.View, name, lines(name)))
				}
			}
		}
		return out
	}
	for _, c := range m.in.Changes {
		if c.Kind != "tool-added" || !inScope(m.in, c.Role) || !m.belowTop(c.Role) {
			continue
		}
		if _, ok := held[pair{c.Role, c.View}]; ok {
			out = append(out, find(c.Role, c.View, c.Key, c.LockLine))
		}
	}
	return out
}

// resolve keeps one finding per pointer, in the order the pointers first appear: the higher
// severity wins, destructive-visible-low on a tie.
func resolve(fs []report.Finding) []report.Finding {
	best := map[string]int{} // pointer -> index into out
	var out []report.Finding
	for _, f := range fs {
		i, ok := best[f.Location.Pointer]
		switch {
		case !ok:
			best[f.Location.Pointer] = len(out)
			out = append(out, f)
		case f.Severity > out[i].Severity || (f.Severity == out[i].Severity && f.ID == DestructiveVisibleLow):
			out[i] = f
		}
	}
	return out
}
