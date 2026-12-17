package lock

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// gfile is the JSON-level model of one (role, view) surface file; mutations edit it and
// toSet builds the surface.Set from it.
type gfile struct {
	role, view string
	tools      []map[string]any
	prompts    []map[string]any
	resources  []map[string]any
	evidence   []surface.Evidence
}

type gspec struct {
	method surface.Method
	server string // "" = none
	roles  []string
	files  []*gfile
	n      int // counter for unique names
}

func (g *gspec) clone() *gspec {
	c := *g
	c.roles = slices.Clone(g.roles)
	c.files = make([]*gfile, len(g.files))
	for i, f := range g.files {
		nf := &gfile{role: f.role, view: f.view, evidence: slices.Clone(f.evidence)}
		for _, m := range f.tools {
			nf.tools = append(nf.tools, deepCopy(m).(map[string]any))
		}
		for _, m := range f.prompts {
			nf.prompts = append(nf.prompts, deepCopy(m).(map[string]any))
		}
		for _, m := range f.resources {
			nf.resources = append(nf.resources, deepCopy(m).(map[string]any))
		}
		c.files[i] = nf
	}
	return &c
}

func deepCopy(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = deepCopy(e)
		}
		return m
	case []any:
		s := make([]any, len(x))
		for i, e := range x {
			s[i] = deepCopy(e)
		}
		return s
	}
	return v
}

func (g *gspec) toSet() *surface.Set {
	s := &surface.Set{Method: g.method, RunID: "run1"}
	if g.server != "" {
		s.Server = &surface.Server{Name: g.server}
	}
	for _, f := range g.files {
		sf := &surface.File{Method: g.method, Role: f.role, View: f.view, RunID: "run1",
			Producer: surface.Producer{Name: "t", Version: "1"}, Evidence: slices.Clone(f.evidence)}
		for _, m := range f.tools {
			sf.Tools = append(sf.Tools, deepCopy(m))
		}
		for _, m := range f.prompts {
			sf.Prompts = append(sf.Prompts, deepCopy(m))
		}
		for _, m := range f.resources {
			sf.Resources = append(sf.Resources, deepCopy(m))
		}
		s.Files = append(s.Files, sf)
	}
	return s
}

func (g *gspec) fresh(prefix string) string {
	g.n++
	return prefix + strconv.Itoa(g.n)
}

func (g *gspec) newTool(r *rand.Rand) map[string]any {
	props := map[string]any{"a": map[string]any{"type": "string"}}
	if r.IntN(2) == 0 {
		props["b"] = map[string]any{"type": "integer", "minimum": float64(r.IntN(5))}
	}
	schema := map[string]any{"type": "object", "properties": props}
	if r.IntN(2) == 0 {
		props["c"] = map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "null"}}}
	}
	if _, ok := props["b"]; ok && r.IntN(2) == 0 {
		schema["required"] = []any{"a", "b"}
	}
	m := map[string]any{"name": g.fresh("t"), "description": g.fresh("does thing "), "inputSchema": schema}
	if r.IntN(3) == 0 {
		m["annotations"] = map[string]any{"readOnlyHint": true}
	}
	return m
}

func genSpec(r *rand.Rand) *gspec {
	g := &gspec{method: surface.MethodTest}
	if r.IntN(2) == 0 {
		g.server = "srv"
	}
	all := []string{"viewer", "editor", "admin"}
	g.roles = all[:2+r.IntN(2)]
	for _, role := range g.roles {
		views := []string{surface.DefaultView}
		if r.IntN(2) == 0 {
			views = append(views, "v2")
		}
		for _, view := range views {
			f := &gfile{role: role, view: view}
			for range 1 + r.IntN(3) {
				f.tools = append(f.tools, g.newTool(r))
			}
			for range r.IntN(2) {
				f.prompts = append(f.prompts, map[string]any{"name": g.fresh("p"), "description": "prompt"})
			}
			for range r.IntN(2) {
				f.resources = append(f.resources, map[string]any{"uri": g.fresh("file:///r"), "name": "res"})
			}
			if r.IntN(2) == 0 {
				f.evidence = append(f.evidence, surface.Evidence{RuleID: surface.RuleDescriptionTruncated, Kind: "tools",
					Key: f.tools[0]["name"].(string), Digest: fmt.Sprintf("sha256:%064x", r.Uint64())})
			}
			if r.IntN(3) == 0 {
				f.evidence = append(f.evidence, surface.Evidence{RuleID: surface.RulePaginationUnbounded, Kind: "tools"})
			}
			g.files = append(g.files, f)
		}
	}
	return g
}

// mutation edits g and says whether the result is only a cosmetic change (D6).
type mutation struct {
	name string
	pre  func(g *gspec) bool // nil: always applicable
	do   func(g *gspec, r *rand.Rand) (cosmetic bool)
}

func toolsWhere(g *gspec, pred func(map[string]any) bool) []map[string]any {
	var out []map[string]any
	for _, f := range g.files {
		for _, m := range f.tools {
			if pred(m) {
				out = append(out, m)
			}
		}
	}
	return out
}

func props(m map[string]any) map[string]any {
	return m["inputSchema"].(map[string]any)["properties"].(map[string]any)
}

func hasProp(name string) func(g *gspec) bool {
	return func(g *gspec) bool {
		return len(toolsWhere(g, func(m map[string]any) bool { _, ok := props(m)[name]; return ok })) > 0
	}
}

func withProp(g *gspec, r *rand.Rand, name string) map[string]any {
	ts := toolsWhere(g, func(m map[string]any) bool { _, ok := props(m)[name]; return ok })
	return ts[r.IntN(len(ts))]
}

func hasRequired(g *gspec) bool {
	return len(toolsWhere(g, func(m map[string]any) bool { _, ok := m["inputSchema"].(map[string]any)["required"]; return ok })) > 0
}

func hasEvidence(digest bool) func(g *gspec) bool {
	return func(g *gspec) bool {
		for _, f := range g.files {
			for _, e := range f.evidence {
				if !digest || e.Digest != "" {
					return true
				}
			}
		}
		return false
	}
}

func anyPrompt(g *gspec) bool {
	for _, f := range g.files {
		if len(f.prompts) > 0 {
			return true
		}
	}
	return false
}

func anyResource(g *gspec) bool {
	for _, f := range g.files {
		if len(f.resources) > 0 {
			return true
		}
	}
	return false
}

func pickFile(g *gspec, r *rand.Rand) *gfile { return g.files[r.IntN(len(g.files))] }

func pickTool(g *gspec, r *rand.Rand) map[string]any {
	f := pickFile(g, r)
	for len(f.tools) == 0 {
		f = pickFile(g, r)
	}
	return f.tools[r.IntN(len(f.tools))]
}

func firstEvidenceFile(g *gspec, r *rand.Rand) *gfile {
	var fs []*gfile
	for _, f := range g.files {
		if len(f.evidence) > 0 {
			fs = append(fs, f)
		}
	}
	if len(fs) == 0 {
		return nil
	}
	return fs[r.IntN(len(fs))]
}

var mutations = []mutation{
	{"add tool", nil, func(g *gspec, r *rand.Rand) bool {
		f := pickFile(g, r)
		f.tools = append(f.tools, g.newTool(r))
		return false
	}},
	{"add prompt", nil, func(g *gspec, r *rand.Rand) bool {
		f := pickFile(g, r)
		f.prompts = append(f.prompts, map[string]any{"name": g.fresh("p")})
		return false
	}},
	{"add resource", nil, func(g *gspec, r *rand.Rand) bool {
		f := pickFile(g, r)
		f.resources = append(f.resources, map[string]any{"uri": g.fresh("file:///r")})
		return false
	}},
	{"remove tool", nil, func(g *gspec, r *rand.Rand) bool {
		f := pickFile(g, r)
		for len(f.tools) == 0 {
			f = pickFile(g, r)
		}
		i := r.IntN(len(f.tools))
		f.tools = slices.Delete(f.tools, i, i+1)
		return false
	}},
	{"change description", nil, func(g *gspec, r *rand.Rand) bool {
		t := pickTool(g, r)
		t["description"] = t["description"].(string) + "x"
		return false
	}},
	{"drop description", nil, func(g *gspec, r *rand.Rand) bool {
		t := pickTool(g, r)
		delete(t, "description")
		return false
	}},
	{"nested schema keyword", nil, func(g *gspec, r *rand.Rand) bool {
		t := pickTool(g, r)
		a := t["inputSchema"].(map[string]any)["properties"].(map[string]any)["a"].(map[string]any)
		a["maxLength"] = float64(1 + r.IntN(100))
		return false
	}},
	{"nested type changed", nil, func(g *gspec, r *rand.Rand) bool {
		t := pickTool(g, r)
		t["inputSchema"].(map[string]any)["properties"].(map[string]any)["a"].(map[string]any)["type"] = "number"
		return false
	}},
	{"unknown top-level field", nil, func(g *gspec, r *rand.Rand) bool {
		pickTool(g, r)["x-extra"] = "v"
		return false
	}},
	{"cosmetic type array", nil, func(g *gspec, r *rand.Rand) bool {
		t := pickTool(g, r)
		t["inputSchema"].(map[string]any)["properties"].(map[string]any)["a"].(map[string]any)["type"] = []any{"string"}
		return true
	}},
	{"change method", nil, func(g *gspec, r *rand.Rand) bool {
		g.method = surface.MethodSpec
		return false
	}},
	{"change server name", nil, func(g *gspec, r *rand.Rand) bool {
		g.server += "-other"
		if g.server == "-other" {
			g.server = "other"
		}
		return false
	}},
	{"add evidence", nil, func(g *gspec, r *rand.Rand) bool {
		f := pickFile(g, r)
		f.evidence = append(f.evidence, surface.Evidence{RuleID: surface.RuleDescriptionTruncated, Kind: "tools", Key: g.fresh("ek"), Digest: fmt.Sprintf("sha256:%064x", 1)})
		return false
	}},
	{"change evidence digest", hasEvidence(true), func(g *gspec, r *rand.Rand) bool {
		for _, f := range g.files {
			for i, e := range f.evidence {
				if e.Digest != "" {
					f.evidence[i].Digest = fmt.Sprintf("sha256:%064x", r.Uint64()|1<<63)
					return false
				}
			}
		}
		return false
	}},
	{"change evidence key", hasEvidence(false), func(g *gspec, r *rand.Rand) bool {
		firstEvidenceFile(g, r).evidence[0].Key += "z"
		return false
	}},
	{"remove evidence", hasEvidence(false), func(g *gspec, r *rand.Rand) bool {
		f := firstEvidenceFile(g, r)
		f.evidence = f.evidence[1:]
		return false
	}},
	{"remove prompt", func(g *gspec) bool { return anyPrompt(g) }, func(g *gspec, r *rand.Rand) bool {
		for _, f := range g.files {
			if len(f.prompts) > 0 {
				f.prompts = f.prompts[1:]
				return false
			}
		}
		return false
	}},
	{"change prompt", func(g *gspec) bool { return anyPrompt(g) }, func(g *gspec, r *rand.Rand) bool {
		for _, f := range g.files {
			if len(f.prompts) > 0 {
				f.prompts[0]["description"] = "changed"
				return false
			}
		}
		return false
	}},
	{"remove resource", func(g *gspec) bool { return anyResource(g) }, func(g *gspec, r *rand.Rand) bool {
		for _, f := range g.files {
			if len(f.resources) > 0 {
				f.resources = f.resources[1:]
				return false
			}
		}
		return false
	}},
	{"change resource", func(g *gspec) bool { return anyResource(g) }, func(g *gspec, r *rand.Rand) bool {
		for _, f := range g.files {
			if len(f.resources) > 0 {
				f.resources[0]["name"] = "renamed"
				return false
			}
		}
		return false
	}},
	{"remove server", func(g *gspec) bool { return g.server != "" }, func(g *gspec, r *rand.Rand) bool {
		g.server = ""
		return false
	}},
	{"unknown field in schema property", nil, func(g *gspec, r *rand.Rand) bool {
		props(pickTool(g, r))["a"].(map[string]any)["x-note"] = "v"
		return false
	}},
	{"change annotations", nil, func(g *gspec, r *rand.Rand) bool {
		t := pickTool(g, r)
		if a, ok := t["annotations"].(map[string]any); ok {
			a["readOnlyHint"] = false
		} else {
			t["annotations"] = map[string]any{"destructiveHint": true}
		}
		return false
	}},
	{"change title", nil, func(g *gspec, r *rand.Rand) bool {
		pickTool(g, r)["title"] = g.fresh("title ")
		return false
	}},
	{"change outputSchema", nil, func(g *gspec, r *rand.Rand) bool {
		t := pickTool(g, r)
		t["outputSchema"] = map[string]any{"type": "object", "properties": map[string]any{"n": map[string]any{"type": "number"}}}
		return false
	}},
	{"cosmetic anyOf to type array", hasProp("c"), func(g *gspec, r *rand.Rand) bool {
		props(withProp(g, r, "c"))["c"] = map[string]any{"type": []any{"null", "string"}}
		return true
	}},
	{"cosmetic required reordered", hasRequired, func(g *gspec, r *rand.Rand) bool {
		for _, t := range toolsWhere(g, func(m map[string]any) bool { _, ok := m["inputSchema"].(map[string]any)["required"]; return ok }) {
			t["inputSchema"].(map[string]any)["required"] = []any{"b", "a"}
			return true
		}
		return true
	}},
	{"drop a file", nil, func(g *gspec, r *rand.Rand) bool {
		i := r.IntN(len(g.files))
		g.files = slices.Delete(g.files, i, i+1)
		return false
	}},
	{"drop a role", nil, func(g *gspec, r *rand.Rand) bool {
		role := g.roles[r.IntN(len(g.roles))]
		g.files = slices.DeleteFunc(g.files, func(f *gfile) bool { return f.role == role })
		g.roles = slices.DeleteFunc(g.roles, func(s string) bool { return s == role })
		return false
	}},
}

func propertySeeds(t *testing.T) []uint64 {
	seeds := []uint64{1, 2, 3, 42, 1337}
	if s := os.Getenv("FASTASSERT_SEED"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatalf("FASTASSERT_SEED: %v", err)
		}
		seeds = append(seeds, n)
	}
	return seeds
}

// TestGateAntiBypass accepts a run, then applies one random mutation: the gate must refuse
// (Review focus 1), except for the D6 cosmetic set, which only asks for a refresh.
func TestGateAntiBypass(t *testing.T) {
	for _, seed := range propertySeeds(t) {
		r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) //nolint:gosec // seeded test data, not security
		for round := range 60 {
			g := genSpec(r)
			set := g.toSet()
			up, _, err := Update(nil, set, g.roles)
			if err != nil {
				t.Fatalf("seed %d round %d: Update: %v", seed, round, err)
			}
			enc, err := Encode(up)
			if err != nil {
				t.Fatalf("seed %d round %d: Encode: %v", seed, round, err)
			}
			l, err := Read(enc)
			if err != nil {
				t.Fatalf("seed %d round %d: Read: %v", seed, round, err)
			}
			if ch := Diff(l, set, DiffOptions{}); len(ch) != 0 {
				t.Fatalf("seed %d round %d: accepted run differs from its own lockfile: %+v", seed, round, ch)
			}
			in := GateInput{CI: true, Lock: LockPresent, BaseHasLock: true}
			if got := Gate(in); got.Status != StatusMatch || got.Exit != 0 {
				t.Fatalf("seed %d round %d: no changes gave %+v", seed, round, got)
			}

			m := mutations[r.IntN(len(mutations))]
			for m.pre != nil && !m.pre(g) {
				m = mutations[r.IntN(len(mutations))]
			}
			g2 := g.clone()
			cosmetic := m.do(g2, r)
			changes := Diff(l, g2.toSet(), DiffOptions{})
			if len(changes) == 0 {
				t.Fatalf("seed %d round %d: mutation %q left Diff empty", seed, round, m.name)
			}
			in.Changes = changes
			got := Gate(in)
			if cosmetic {
				if got.Exit != 0 || got.Status != StatusRefreshNeeded {
					t.Fatalf("seed %d round %d: cosmetic mutation %q gave %+v (%+v)", seed, round, m.name, got, changes)
				}
				continue
			}
			if got.Exit == 0 {
				t.Fatalf("seed %d round %d: mutation %q passed the gate: %+v (%+v)", seed, round, m.name, got, changes)
			}
			// The same run scoped to the base's roles in CI (gate rule 0) must fail too.
			scoped := Diff(l, g2.toSet(), DiffOptions{Scope: slices.Clone(l.Roles)})
			sg := Gate(GateInput{CI: true, Lock: LockPresent, BaseHasLock: true, Scope: slices.Clone(l.Roles), BaseRoles: l.Roles, Changes: scoped})
			if sg.Exit == 0 {
				t.Fatalf("seed %d round %d: mutation %q passed the gate scoped to the base roles: %+v (%+v)", seed, round, m.name, sg, scoped)
			}
		}
	}
}
