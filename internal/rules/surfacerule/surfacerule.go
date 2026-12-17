// Package surfacerule is the matcher of the surface family (SURFACE.*): rules about whether the
// locked surface is the surface an agent can reach.
//
//   - SURFACE.progressive-discovery (R15): meta-tool names and shapes (search_tools,
//     list_all_capabilities, call_capability, ...), and dispatch-shaped inputs (a free-form tool
//     name beside an open arguments object), unless the config says the test builds every
//     toolset (discovery: all-enabled) or declares views. tools.listChanged cannot trigger it:
//     surface files store no capabilities.
//   - SURFACE.pagination-unbounded (R25): the run's evidence that a listing did not reach its
//     last page.
//   - SURFACE.refresh-needed (P3): a change the gate judged cosmetic.
package surfacerule

import (
	"fmt"
	"slices"
	"strings"

	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// The rule IDs this family runs.
const (
	ProgressiveDiscovery = "SURFACE.progressive-discovery"
	PaginationUnbounded  = surface.RulePaginationUnbounded
	RefreshNeeded        = "SURFACE.refresh-needed"
)

// Check runs the family's rules. Every rule must be in the pack (it is embedded, so a missing
// one is a broken binary).
func Check(in rules.Input, p rules.Pack) ([]report.Finding, error) {
	get := func(id string) (rules.Rule, error) {
		r, ok := p[id]
		if !ok {
			return rules.Rule{}, fmt.Errorf("rule pack lacks %s", id)
		}
		return r, nil
	}
	pd, err := get(ProgressiveDiscovery)
	if err != nil {
		return nil, err
	}
	pu, err := get(PaginationUnbounded)
	if err != nil {
		return nil, err
	}
	rn, err := get(RefreshNeeded)
	if err != nil {
		return nil, err
	}

	inScope := func(role string) bool { return in.Scope == nil || slices.Contains(in.Scope, role) }
	silenced := in.Config != nil && (in.Config.Discovery == "all-enabled" || len(in.Config.Views) > 0)
	var out []report.Finding
	if in.Run != nil {
		for _, f := range in.Run.Files {
			if !inScope(f.Role) {
				continue
			}
			if !silenced {
				for _, t := range f.Tools {
					m, _ := t.(map[string]any)
					name := lock.EntryKey("tools", m)
					if isMetaTool(pd, name) || isDispatcher(pd, m["inputSchema"]) {
						line := rules.LineOr(in.Lock, f.Role, func(l *lock.Lock) int { return l.EntryLine("tools", f.Role, f.View, name) })
						out = append(out, report.FromRule(pd, report.Loc(line, rules.Scoped(f.Role, f.View)+"/"+name), name))
					}
				}
			}
			for _, e := range f.Evidence {
				if e.RuleID != PaginationUnbounded {
					continue
				}
				line := rules.LineOr(in.Lock, f.Role, func(l *lock.Lock) int { return l.EvidenceLine(f.Role, f.View, e) })
				out = append(out, report.FromRule(pu, report.Loc(line, rules.Scoped(f.Role, f.View)+"#/"+e.Kind), ""))
			}
		}
	}
	for _, c := range in.Changes {
		if inScope(c.Role) && lock.IsCosmetic(c) {
			out = append(out, report.FromRule(rn, report.Loc(c.LockLine, rules.Scoped(c.Role, c.View)+"/"+c.Key), c.Key))
		}
	}
	return out, nil
}

// isMetaTool reports whether name is one of the rule's names, starts with one of its prefixes
// (both case-sensitive), or has a meta-tool shape (case- and separator-insensitive, shapeMatch).
func isMetaTool(r rules.Rule, name string) bool {
	if slices.Contains(r.Params["names"], name) {
		return true
	}
	if slices.ContainsFunc(r.Params["prefixes"], func(p string) bool { return strings.HasPrefix(name, p) }) {
		return true
	}
	return shapeMatch(r, words(name))
}

// shapeMatch reports whether some word ws[i] is a verb and the whole rest of the name,
// ws[i+1:] joined with "_", is one of that verb's objects: a discovery verb with a discovery
// object, or a dispatch verb with a dispatch object. A leading namespace is allowed
// (composio_search_tools); a trailing word is not (search_tools_v2, run_tool_tests).
func shapeMatch(r rules.Rule, ws []string) bool {
	c := strings.Join(ws, "_")
	off := 0
	for i, w := range ws {
		off += len(w) + 1 // start of ws[i+1] in c
		if i == len(ws)-1 {
			break
		}
		obj := c[off:]
		if slices.Contains(r.Params["discoveryVerbs"], w) && slices.Contains(r.Params["discoveryObjects"], obj) ||
			slices.Contains(r.Params["dispatchVerbs"], w) && slices.Contains(r.Params["dispatchObjects"], obj) {
			return true
		}
	}
	return false
}

// words splits a name into lower-case ASCII words. It splits on every ASCII byte that is not a
// letter ('_', '-', '.', digits, spaces), between a lower-case and an upper-case letter, and
// before the last letter of an upper-case run that a lower-case letter follows (MCPTool → mcp,
// tool). Bytes ≥ 0x80 stay inside a word. Empty words are dropped.
func words(name string) []string {
	isUpper := func(b byte) bool { return 'A' <= b && b <= 'Z' }
	isLower := func(b byte) bool { return 'a' <= b && b <= 'z' }
	var out []string
	var cur []byte
	flush := func() {
		if len(cur) > 0 {
			out = append(out, string(cur))
			cur = cur[:0]
		}
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		switch {
		case b >= 0x80 || isLower(b):
			cur = append(cur, b)
		case isUpper(b):
			if i > 0 && (isLower(name[i-1]) ||
				isUpper(name[i-1]) && i+1 < len(name) && isLower(name[i+1])) {
				flush()
			}
			cur = append(cur, b+('a'-'A'))
		default:
			flush()
		}
	}
	flush()
	return out
}

// canon is a name's canonical form: its words joined with "_".
func canon(name string) string { return strings.Join(words(name), "_") }

// maxPropName is the longest property name isDispatcher reads; longer ones are skipped before
// canon so a hostile name costs nothing.
const maxPropName = 64

// isDispatcher reports whether schema's top-level properties hold a free-form target (canonical
// name in dispatchTargets) and an open arguments object (canonical name in dispatchArgs).
// It reads one level, follows no $ref and never recurses.
func isDispatcher(r rules.Rule, schema any) bool {
	s, _ := schema.(map[string]any)
	props, _ := s["properties"].(map[string]any)
	target, args := false, false
	for k, v := range props {
		if len(k) > maxPropName {
			continue
		}
		c := canon(k)
		if !target && slices.Contains(r.Params["dispatchTargets"], c) && freeString(v) {
			target = true
		}
		if !args && slices.Contains(r.Params["dispatchArgs"], c) && openObject(v) {
			args = true
		}
		if target && args {
			return true
		}
	}
	return false
}

// freeString: a map with no enum, const, $ref or allOf, whose type is absent or includes
// "string". When anyOf or oneOf is present, each present one must also hold a branch that meets
// that test on its own; a branch holding anyOf or oneOf does not (branches are not searched
// further), and an anyOf or oneOf that is not a list is not met.
func freeString(s any) bool { return decide(s, "string", nil) }

// openObject: the same, with type absent or including "object", and additionalProperties and
// unevaluatedProperties not false.
func openObject(s any) bool {
	return decide(s, "object", func(m map[string]any) bool {
		return m["additionalProperties"] != false && m["unevaluatedProperties"] != false
	})
}

// decide applies the one-level test of freeString and openObject: s itself, then the branches
// of its anyOf and oneOf when present.
func decide(s any, typ string, extra func(map[string]any) bool) bool {
	m, ok := s.(map[string]any)
	if !ok || !flat(m, typ, extra) {
		return false
	}
	for _, kw := range []string{"anyOf", "oneOf"} {
		v, present := m[kw]
		if !present {
			continue
		}
		bs, _ := v.([]any)
		if !slices.ContainsFunc(bs, func(b any) bool {
			bm, ok := b.(map[string]any)
			return ok && !hasKey(bm, "anyOf", "oneOf") && flat(bm, typ, extra)
		}) {
			return false
		}
	}
	return true
}

// flat tests one schema object without looking into anyOf or oneOf.
func flat(m map[string]any, typ string, extra func(map[string]any) bool) bool {
	if hasKey(m, "enum", "const", "$ref", "allOf") {
		return false
	}
	if t, present := m["type"]; present && !hasType(t, typ) {
		return false
	}
	return extra == nil || extra(m)
}

func hasKey(m map[string]any, keys ...string) bool {
	return slices.ContainsFunc(keys, func(k string) bool { _, ok := m[k]; return ok })
}

// hasType reports whether a JSON Schema type value (a string or a list) names typ.
func hasType(t any, typ string) bool {
	switch t := t.(type) {
	case string:
		return t == typ
	case []any:
		return slices.Contains(t, any(typ))
	}
	return false
}
