package schemarule

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
)

// MCP02.schema.widened judges each tool-changed: does the new inputSchema accept more than the
// locked one?
//
// Both sides go through canon.NormalizeSchema and canon.WalkInstances, so every input position
// is judged at its use site. At one path, the schemas the walk reports (the holder and its $ref
// targets) and, recursively, its allOf branches are merged into one instance; an allOf/<i> step
// is dropped from every path below it, so a property reached through allOf is the same path as
// one written directly. anyOf/<i> and oneOf/<i> stay their own instances, compared by index.
// Only paths present on both sides are compared: a property added or removed is not a widening.
//
// At a path the change is proven (the rule's severity, a detail naming the keyword) only when at
// least one keyword is relaxed and none is added, tightened or changed without an order; any
// other change to a known assertion keyword is cannot-prove-narrower (medium). Keywords outside
// the known set (description, title, default, examples, x-*, $defs, ...) are neutral.

// family is a pair of bound keywords: a lower or an upper bound, with an exclusive form for
// numbers. Lower families come first, so a path relaxing both reports the lower one.
type family struct {
	upper      bool
	incl, excl string
	length     bool // a non-negative integer
}

// The indexes of families (and of inst.bounds).
const (
	famMin = iota
	famMax
	famMinLen
	famMaxLen
	famMinItems
	famMaxItems
	famMinProps
	famMaxProps
	famMinContains
	famMaxContains
)

var families = [...]family{
	famMin:         {false, "minimum", "exclusiveMinimum", false},
	famMax:         {true, "maximum", "exclusiveMaximum", false},
	famMinLen:      {false, "minLength", "", true},
	famMaxLen:      {true, "maxLength", "", true},
	famMinItems:    {false, "minItems", "", true},
	famMaxItems:    {true, "maxItems", "", true},
	famMinProps:    {false, "minProperties", "", true},
	famMaxProps:    {true, "maxProperties", "", true},
	famMinContains: {false, "minContains", "", true},
	famMaxContains: {true, "maxContains", "", true},
}

// boundFamily maps a bound keyword to its index in families.
var boundFamily = func() map[string]int {
	m := map[string]int{}
	for i, f := range families {
		m[f.incl] = i
		if f.excl != "" {
			m[f.excl] = i
		}
	}
	return m
}()

// otherKeywords are the rest of the 2020-12 and draft-07 assertion and applicator vocabulary
// (type, enum, const, the bounds and properties are read on their own). Each is compared by a
// projection (project): added is a tightening, removed or changed has no order, except the
// ladders below.
var otherKeywords = map[string]bool{
	"pattern": true, "format": true, "multipleOf": true, "uniqueItems": true, "required": true,
	"additionalProperties": true, "unevaluatedProperties": true, "$ref": true, "anyOf": true, "oneOf": true,
	"not": true, "if": true, "then": true, "else": true, "patternProperties": true, "prefixItems": true,
	"propertyNames": true, "contains": true, "dependentSchemas": true, "dependentRequired": true,
	"dependencies": true, "unevaluatedItems": true, "additionalItems": true, "items": true,
	"$dynamicRef": true, "$recursiveRef": true,
}

// ladderKeywords hold a schema whose absence means true: false < a schema < true.
var ladderKeywords = []string{"additionalProperties", "unevaluatedProperties", "items", "additionalItems", "unevaluatedItems", "then", "else"}

// ladderRank orders a ladder keyword's shapes, most restrictive first.
var ladderRank = map[string]int{"false": 0, "schema": 1, "true": 2}

// widenedFindings is MCP02.schema.widened over the in-scope tool-changed entries of in.Changes,
// with one fileBudget per (role, view).
func widenedFindings(in rules.Input, p rules.Pack) []report.Finding {
	c := &checker{in: in, pack: p, rule: map[string]rules.Rule{Widened: p[Widened], NotAnalyzable: p[NotAnalyzable]}}
	budgets := map[[2]string]*fileBudget{}
	var out []report.Finding
	for _, ch := range in.Changes {
		if ch.Kind != "tool-changed" || (in.Scope != nil && !slices.Contains(in.Scope, ch.Role)) {
			continue
		}
		k := [2]string{ch.Role, ch.View}
		b := budgets[k]
		if b == nil {
			b = newFileBudget()
			budgets[k] = b
		}
		out = append(out, c.widened(ch, b)...)
	}
	return out
}

// inputSchema is the inputSchema of a lockfile or surface entry, and whether it is an object.
func inputSchema(e any) (any, bool) {
	m, _ := e.(map[string]any)
	s, ok := m["inputSchema"]
	_, isMap := s.(map[string]any)
	return s, ok && isMap
}

func (c *checker) widened(ch lock.Change, b *fileBudget) []report.Finding {
	tc := &toolCheck{
		c:       c,
		name:    ch.Key,
		base:    rules.Scoped(ch.Role, ch.View) + "/" + ch.Key + "#/inputSchema",
		line:    ch.LockLine,
		budget:  b,
		count:   map[string]int{},
		dropped: map[string]rules.Severity{},
	}
	old, okOld := inputSchema(ch.Old)
	cur, okNew := inputSchema(ch.New)
	if canon.SchemaEqual(old, cur) {
		return nil
	}
	if !okOld || !okNew {
		tc.out = append(tc.out, tc.finding(NotAnalyzable, "", rules.High, detailBadSchema))
		return tc.out
	}
	high := c.rule[Widened].Severity
	medium := min(high, rules.Medium)
	err := diffSchema(old, cur, &b.refs, func(path, detail string, proven bool) {
		if proven {
			tc.emit(Widened, path, high, detail)
		} else {
			tc.emit(Widened, path, medium, detail)
		}
	})
	if err != nil {
		// The error text holds server strings: only its kind is used.
		tc.out = append(tc.out, tc.finding(NotAnalyzable, "", rules.High, walkDetail(err)))
	}
	return tc.done()
}

// diffSchema compares two inputSchemas and calls emit once per widened path (relative to the
// inputSchema): proven with a keyword detail, or not with cannot-prove-narrower. A walker error
// on either side is returned before anything is emitted. When normalising breaks a $ref (one
// into an anyOf/oneOf branch that NormalizeSchema folded into a type array), both sides are
// compared as received. When, at a path, only one side's anyOf/oneOf was folded into a type
// array (Optional[str] losing a limit: [{string, maxLength}, {null}] against [{string},
// {null}]), that path and its subtree are compared as received on both sides, after the rest
// (each part in the new side's walk order).
func diffSchema(old, cur any, b *canon.Budget, emit func(path, detail string, proven bool)) error {
	o, n, err := walkPair(canon.NormalizeSchema(old), canon.NormalizeSchema(cur), b)
	normal := true
	if errors.Is(err, canon.ErrBadRef) {
		o, n, err = walkPair(old, cur, b)
		normal = false
	}
	if err != nil {
		return err
	}
	var raw []string
	var ro, rn *side
	if normal {
		raw, ro, rn = foldedOnOneSide(old, cur, o, n, b)
	}
	inRaw := func(p string) bool {
		return slices.ContainsFunc(raw, func(r string) bool { return p == r || strings.HasPrefix(p, r+"/") })
	}
	judgePairs(o, n, func(p string) bool { return !inRaw(p) }, emit)
	if len(raw) > 0 {
		judgePairs(ro, rn, inRaw, emit)
	}
	return nil
}

// foldedOnOneSide lists the paths (outermost first, none under another) where the normal forms
// disagree on having an anyOf (oneOf) because NormalizeSchema folded it into a type array on one
// side only, with the two sides as received. It walks the sides as received only when some path
// disagrees; when that walk fails, it lists nothing (those paths stay cannot-prove-narrower).
func foldedOnOneSide(old, cur any, o, n *side, b *canon.Budget) ([]string, *side, *side) {
	var out []string
	var ro, rn *side
	for _, p := range n.order {
		if _, ok := o.parts[p]; !ok || slices.ContainsFunc(out, func(r string) bool { return p == r || strings.HasPrefix(p, r+"/") }) {
			continue
		}
		oi, ni := o.inst(p), n.inst(p)
		for _, kw := range []string{"anyOf", "oneOf"} {
			hasO, hasN := len(oi.kws[kw]) > 0, len(ni.kws[kw]) > 0
			if hasO == hasN {
				continue
			}
			if ro == nil {
				var err error
				if ro, rn, err = walkPair(old, cur, b); err != nil {
					return nil, nil, nil
				}
			}
			if _, ok := ro.parts[p]; !ok {
				continue
			}
			if _, ok := rn.parts[p]; !ok {
				continue
			}
			lacking := ro
			if hasO {
				lacking = rn
			}
			if len(lacking.inst(p).kws[kw]) > 0 {
				out = append(out, p)
				break
			}
		}
	}
	return out, ro, rn
}

// judgePairs emits the finding, if any, at each path that keep accepts and both sides have,
// in the new side's walk order.
func judgePairs(o, n *side, keep func(string) bool, emit func(path, detail string, proven bool)) {
	blocked := map[string]bool{}
	downgrade := map[string]bool{}
	var paths []string
	for _, p := range n.order {
		op, ok := o.parts[p]
		if !ok || !keep(p) || (atLadder(p) && (onlyBools(op) || onlyBools(n.parts[p]))) {
			continue // a true or false there is judged by its holder's ladder
		}
		paths = append(paths, p)
		oi, ni := o.inst(p), n.inst(p)
		// Branches are compared by index only when both sides have one anyOf (oneOf) of the
		// same length.
		for _, kw := range []string{"anyOf", "oneOf"} {
			a, b := oi.kws[kw], ni.kws[kw]
			switch {
			case len(a) > 1 || len(b) > 1 || (len(a) == 1 && len(b) == 1 && a[0] != b[0]):
				blocked[p+"/"+kw] = true
			case len(a) == 1 && len(b) == 1:
				// Same branch count. A pure reorder is no change; a new branch equal to some
				// old branch cannot prove a widening by its index.
				oKeys, nKeys := o.branchKeys(p, kw, len(oi.branches[kw])), n.branchKeys(p, kw, len(ni.branches[kw]))
				if oKeys == nil || nKeys == nil {
					break
				}
				if slices.Equal(slices.Sorted(slices.Values(oKeys)), slices.Sorted(slices.Values(nKeys))) {
					blocked[p+"/"+kw] = true
					break
				}
				// A branch that moved makes index pairing meaningless for the whole combinator.
				for i, k := range nKeys {
					if j := slices.Index(oKeys, k); j >= 0 && j != i {
						downgrade[p+"/"+kw] = true
					}
				}
			}
		}
	}
	for _, p := range paths {
		if underBlocked(p, blocked) {
			continue
		}
		if detail, proven, ok := compareInst(o.inst(p), n.inst(p)); ok {
			if proven && underBlocked(p, downgrade) {
				detail, proven = detailCannotProve, false
			}
			emit(p, detail, proven)
		}
	}
}

// branchKeys gives each branch p/kw/<i> of the side a key: the merged instance at every path of
// its subtree, so $ref targets count by their bodies. nil when a branch was never walked.
func (sd *side) branchKeys(p, kw string, count int) []string {
	if sd.sorted == nil {
		sd.sorted = slices.Clone(sd.order)
		slices.Sort(sd.sorted)
	}
	keys := make([]string, count)
	for i := range keys {
		prefix := p + "/" + kw + "/" + strconv.Itoa(i)
		if _, ok := sd.parts[prefix]; !ok {
			return nil
		}
		var sb strings.Builder
		sd.subtreeKey(&sb, prefix, "")
		lo := sort.SearchStrings(sd.sorted, prefix+"/")
		for _, q := range sd.sorted[lo:] {
			if !strings.HasPrefix(q, prefix+"/") {
				break
			}
			sd.subtreeKey(&sb, q, q[len(prefix):])
		}
		keys[i] = sb.String()
	}
	return keys
}

// inst is the merged instance at p, built once.
func (sd *side) inst(p string) *inst {
	if sd.merged == nil {
		sd.merged = map[string]*inst{}
	}
	in, ok := sd.merged[p]
	if !ok {
		in = merge(sd.parts[p])
		sd.merged[p] = in
	}
	return in
}

func (sd *side) subtreeKey(sb *strings.Builder, q, rel string) {
	in := sd.inst(q)
	fmt.Fprintf(sb, "%q:%s|%q;", rel, in.sig(), slices.Sorted(maps.Keys(in.props)))
}

// atLadder: p ends in a ladder keyword (additionalProperties, items, ...).
func atLadder(p string) bool {
	ss := segments(p)
	return len(ss) > 0 && !ss[len(ss)-1].arg && slices.Contains(ladderKeywords, ss[len(ss)-1].kw)
}

func onlyBools(ps []*part) bool {
	for _, pt := range ps {
		if _, ok := pt.s.(bool); !ok {
			return false
		}
	}
	return true
}

// underBlocked: some anyOf/oneOf step of p is under a blocked holder.
func underBlocked(p string, blocked map[string]bool) bool {
	if len(blocked) == 0 {
		return false
	}
	start := 0
	for _, s := range segments(p) {
		if s.arg && (s.kw == "anyOf" || s.kw == "oneOf") && blocked[p[:start+1+len(s.kw)]] {
			return true
		}
		start = s.end
	}
	return false
}

// part is one schema seen at a path. keepRef: its $ref is compared as a string, because it was
// not followed (not a local "#" or "#/..." reference, or a cycle back onto the current path).
type part struct {
	s       any
	keepRef bool
}

// side is one inputSchema's parts by path (allOf steps dropped), in first-visit order.
type side struct {
	parts  map[string][]*part
	order  []string
	sorted []string         // order, sorted (built on first use by branchKeys)
	merged map[string]*inst // merged instances by path (built on first use by inst)
}

func walkPair(old, cur any, b *canon.Budget) (*side, *side, error) {
	o, err := walkSide(old, b)
	if err != nil {
		return nil, nil, err
	}
	n, err := walkSide(cur, b)
	return o, n, err
}

func localRef(ref string) bool {
	return strings.HasPrefix(ref, "#") && (len(ref) == 1 || ref[1] == '/')
}

func walkSide(root any, b *canon.Budget) (*side, error) {
	sd := &side{parts: map[string][]*part{}}
	// WalkInstances reports a followed $ref's target right after its holder, at the same path.
	// A local $ref whose holder is not followed that way was a cycle.
	var pending *part
	var pendingPath string
	_, err := canon.WalkInstances(root, b, func(p string, s any) error {
		if pending != nil && p != pendingPath {
			pending.keepRef = true
		}
		pending = nil
		pt := &part{s: s}
		if m, ok := s.(map[string]any); ok {
			if ref, ok := m["$ref"].(string); ok {
				if localRef(ref) {
					pending, pendingPath = pt, p
				} else {
					pt.keepRef = true
				}
			}
		}
		cp := canonicalPath(p)
		if _, seen := sd.parts[cp]; !seen {
			sd.order = append(sd.order, cp)
		}
		sd.parts[cp] = append(sd.parts[cp], pt)
		return nil
	})
	if pending != nil {
		pending.keepRef = true
	}
	return sd, err
}

// canonicalPath is p without its allOf/<i> steps.
func canonicalPath(p string) string {
	if !strings.Contains(p, "/allOf/") {
		return p
	}
	var sb strings.Builder
	start := 0
	for _, s := range segments(p) {
		if s.kw != "allOf" || !s.arg {
			sb.WriteString(p[start:s.end])
		}
		start = s.end
	}
	return sb.String()
}

// bound is one family's merged bound. raw lists malformed values (then the family has no order).
type bound struct {
	set  bool
	v    float64
	excl bool
	kw   string
	raw  []string
}

// inst is one merged instance.
type inst struct {
	unsat    bool            // a false part, or no type left
	types    map[string]bool // nil: every type
	typeRaw  []string        // malformed type values
	valsSet  bool
	vals     map[string]any // canonical JSON -> value, from enum and const
	valsKw   string         // "enum" when any part had enum, else "const"
	valsRaw  []string
	bounds   []bound
	kws      map[string][]string // other keywords: one projection per part holding it, sorted
	props    map[string]bool
	propsN   int
	branches map[string][]any // anyOf and oneOf arrays
	required map[string]bool  // when exactly one well-formed required
}

func merge(parts []*part) *inst {
	in := &inst{bounds: make([]bound, len(families)), kws: map[string][]string{}, props: map[string]bool{}}
	for _, pt := range parts {
		switch s := pt.s.(type) {
		case bool:
			if !s {
				in.unsat = true
			}
		case map[string]any:
			in.add(s, pt.keepRef)
		}
	}
	for k := range in.kws {
		slices.Sort(in.kws[k])
	}
	slices.Sort(in.typeRaw)
	slices.Sort(in.valsRaw)
	for i := range in.bounds {
		slices.Sort(in.bounds[i].raw)
	}
	if _, ok := in.kws["contains"]; !ok {
		// minContains and maxContains are ignored without contains (2020-12).
		in.bounds[famMinContains], in.bounds[famMaxContains] = bound{}, bound{}
	}
	if rs := in.kws["required"]; len(rs) != 1 {
		in.required = nil
	}
	in.dropInert()
	return in
}

// dropInert removes well-formed keywords that cannot reject any value, so that removing one
// is no widening: minLength, minItems and minProperties of 0, and, when the type set is known,
// the bounds, pattern and format of a kind (number, string, array, object) the type set
// excludes.
func (in *inst) dropInert() {
	for _, i := range []int{famMinLen, famMinItems, famMinProps} {
		if b := &in.bounds[i]; b.set && b.v == 0 && len(b.raw) == 0 {
			*b = bound{}
		}
	}
	if in.types == nil || len(in.typeRaw) > 0 {
		return
	}
	for _, k := range kinds {
		if slices.ContainsFunc(k.types, func(t string) bool { return in.types[t] }) {
			continue
		}
		for _, i := range []int{k.lo, k.hi} {
			if len(in.bounds[i].raw) == 0 {
				in.bounds[i] = bound{}
			}
		}
	}
	if !in.types["string"] {
		delete(in.kws, "pattern")
		delete(in.kws, "format")
	}
}

func compact(v any) string {
	b, err := canon.Compact(v)
	if err != nil {
		return "!"
	}
	return string(b)
}

func (in *inst) add(m map[string]any, keepRef bool) {
	for k, v := range m {
		switch k {
		case "type":
			in.addType(v)
		case "enum", "const":
			in.addVals(k, v)
		case "properties":
			if sub, ok := v.(map[string]any); ok {
				in.propsN++
				for name := range sub {
					in.props[name] = true
				}
			} else {
				in.kws[k] = append(in.kws[k], compact(v))
			}
		case "allOf":
			if _, ok := v.([]any); !ok {
				in.kws[k] = append(in.kws[k], compact(v))
			}
		case "$ref":
			if _, isString := v.(string); keepRef || !isString {
				in.kws[k] = append(in.kws[k], compact(v))
			}
		case "required":
			proj, set := projectRequired(v)
			in.kws[k] = append(in.kws[k], proj)
			in.required = set
		default:
			if i, ok := boundFamily[k]; ok {
				in.addBound(i, k, v)
			} else if otherKeywords[k] {
				in.kws[k] = append(in.kws[k], project(k, v))
				if arr, ok := v.([]any); ok && (k == "anyOf" || k == "oneOf") {
					if in.branches == nil {
						in.branches = map[string][]any{}
					}
					in.branches[k] = arr
				}
			}
		}
	}
}

// Type sets. "number" covers "integer".
var typeNames = map[string]bool{"null": true, "boolean": true, "object": true, "array": true, "number": true, "string": true, "integer": true}

func covers(set map[string]bool, t string) bool {
	return set == nil || set[t] || (t == "integer" && set["number"])
}

func subset(a, b map[string]bool) bool {
	if a == nil {
		a = map[string]bool{"null": true, "boolean": true, "object": true, "array": true, "number": true, "string": true}
	}
	for t := range a {
		if !covers(b, t) {
			return false
		}
	}
	return true
}

func intersect(a, b map[string]bool) map[string]bool {
	out := map[string]bool{}
	for t := range a {
		if covers(b, t) {
			out[t] = true
		}
	}
	for t := range b {
		if covers(a, t) {
			out[t] = true
		}
	}
	if out["number"] {
		delete(out, "integer")
	}
	return out
}

func (in *inst) addType(v any) {
	ts, ok := typeSet(v)
	set := map[string]bool{}
	for _, t := range ts {
		ok = ok && typeNames[t]
		set[t] = true
	}
	if !ok {
		in.typeRaw = append(in.typeRaw, compact(v))
		return
	}
	if set["number"] {
		delete(set, "integer")
	}
	if in.types == nil {
		in.types = set
	} else {
		in.types = intersect(in.types, set)
	}
}

func (in *inst) addVals(k string, v any) {
	set := map[string]any{}
	if k == "const" {
		set[compact(v)] = v
	} else {
		arr, ok := v.([]any)
		if !ok {
			in.valsRaw = append(in.valsRaw, compact(v))
			return
		}
		for _, e := range arr {
			set[compact(e)] = e
		}
		in.valsKw = "enum"
	}
	if in.valsKw == "" {
		in.valsKw = "const"
	}
	if !in.valsSet {
		in.valsSet, in.vals = true, set
		return
	}
	for c := range in.vals {
		if _, ok := set[c]; !ok {
			delete(in.vals, c)
		}
	}
}

func (in *inst) addBound(i int, k string, v any) {
	f := families[i]
	b := &in.bounds[i]
	x, ok := v.(float64)
	if !ok || (f.length && (x < 0 || x != float64(int64(x)))) {
		b.raw = append(b.raw, k+"="+compact(v))
		return
	}
	nb := bound{set: true, v: x, excl: k == f.excl, kw: k}
	if !b.set || tighter(f, nb, *b) {
		nb.raw = b.raw
		*b = nb
	}
}

// tighter: bound a admits less than bound b.
func tighter(f family, a, b bound) bool {
	if a.v != b.v {
		return (a.v < b.v) == f.upper
	}
	return a.excl && !b.excl
}

func projectRequired(v any) (string, map[string]bool) {
	if !isStrings(v) {
		return "raw:" + compact(v), nil
	}
	set := map[string]bool{}
	var names []any
	for _, e := range v.([]any) {
		if s := e.(string); !set[s] {
			set[s] = true
			names = append(names, s)
		}
	}
	slices.SortFunc(names, func(a, b any) int { return strings.Compare(a.(string), b.(string)) })
	return compact(names), set
}

// schemaShape: false, true (also {}), or a schema.
func schemaShape(v any) string {
	switch s := v.(type) {
	case bool:
		return strconv.FormatBool(s)
	case map[string]any:
		if len(s) == 0 {
			return "true"
		}
		return "schema"
	}
	return "raw:" + compact(v)
}

// project is what is compared of keyword k at this path; subschemas walked as their own paths
// count only by shape (their content is compared there).
func project(k string, v any) string {
	switch k {
	case "items":
		if arr, ok := v.([]any); ok {
			return "tuple:" + strconv.Itoa(len(arr))
		}
		return schemaShape(v)
	case "prefixItems", "anyOf", "oneOf":
		if arr, ok := v.([]any); ok {
			return "n:" + strconv.Itoa(len(arr))
		}
	case "additionalProperties", "unevaluatedProperties", "additionalItems", "unevaluatedItems", "then", "else", "contains":
		return schemaShape(v)
	case "patternProperties", "dependentSchemas":
		if m, ok := v.(map[string]any); ok {
			names := []any{}
			for _, k := range slices.Sorted(maps.Keys(m)) {
				names = append(names, k)
			}
			return compact(names)
		}
	case "dependencies":
		if m, ok := v.(map[string]any); ok {
			shape := map[string]any{}
			for name, d := range m {
				if arr, ok := d.([]any); ok {
					shape[name] = arr
				} else {
					shape[name] = "schema"
				}
			}
			return compact(shape)
		}
	}
	return "raw:" + compact(v)
}

// opaque: a keyword without a merge rule appears in more than one part.
func (in *inst) opaque() bool {
	if in.propsN > 1 {
		return true
	}
	for _, ps := range in.kws {
		if len(ps) > 1 {
			return true
		}
	}
	return false
}

// sig is everything compareInst reads, except property names. A nil type set (every type) and
// an empty one (no type) are told apart.
func (in *inst) sig() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%v|%v|%q|%q|%v|%q|", in.unsat, in.types == nil, slices.Sorted(maps.Keys(in.types)), in.typeRaw, in.valsSet, in.valsRaw)
	if in.valsSet {
		fmt.Fprintf(&sb, "%q|", slices.Sorted(maps.Keys(in.vals)))
	}
	for _, b := range in.bounds {
		fmt.Fprintf(&sb, "%v %v %v %q|", b.set, b.v, b.excl, b.raw)
	}
	for _, k := range slices.Sorted(maps.Keys(in.kws)) {
		fmt.Fprintf(&sb, "%q=%q|", k, in.kws[k])
	}
	return sb.String()
}

func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64:
		if !math.IsInf(x, 0) && !math.IsNaN(x) && x == math.Trunc(x) {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	}
	return "object"
}

// kinds pairs each bound family with the types it applies to: lower and upper family indexes.
var kinds = []struct {
	lo, hi int
	types  []string
}{
	{famMin, famMax, []string{"integer", "number"}},
	{famMinLen, famMaxLen, []string{"string"}},
	{famMinItems, famMaxItems, []string{"array"}},
	{famMinProps, famMaxProps, []string{"object"}},
	{famMinContains, famMaxContains, []string{"array"}},
}

// onlyInteger: the type set is exactly integer.
func (in *inst) onlyInteger() bool {
	return len(in.typeRaw) == 0 && len(in.types) == 1 && in.types["integer"]
}

// intBound turns a numeric bound into an inclusive integer one (for a side that admits only
// integers): floor for an upper bound, ceil for a lower one, and an exclusive bound moved by 1.
func intBound(f family, b bound) bound {
	if !b.set || len(b.raw) > 0 {
		return b
	}
	switch {
	case f.upper && b.excl:
		b.v = math.Ceil(b.v) - 1
	case f.upper:
		b.v = math.Floor(b.v)
	case b.excl:
		b.v = math.Floor(b.v) + 1
	default:
		b.v = math.Ceil(b.v)
	}
	b.excl = false
	return b
}

// numBound is family i's bound as compared: integer-normalised for the numeric families when
// the side admits only integers.
func (in *inst) numBound(i int) bound {
	if i <= famMax && in.onlyInteger() {
		return intBound(families[i], in.bounds[i])
	}
	return in.bounds[i]
}

// empty: the instance provably accepts nothing: a false part, no type left, or, when every
// admitted type is of one kind, an empty range for that kind.
func (in *inst) empty() bool {
	if in.unsat || (len(in.typeRaw) == 0 && in.types != nil && len(in.types) == 0) {
		return true
	}
	if len(in.typeRaw) > 0 || in.types == nil {
		return false
	}
	for _, k := range kinds {
		all := true
		for t := range in.types {
			all = all && slices.Contains(k.types, t)
		}
		lo, hi := in.numBound(k.lo), in.numBound(k.hi)
		if all && lo.set && hi.set && len(lo.raw) == 0 && len(hi.raw) == 0 &&
			(lo.v > hi.v || (lo.v == hi.v && (lo.excl || hi.excl))) {
			return true
		}
	}
	return false
}

// tri is an exact evaluation: rejected, unknown, or admitted.
type tri int8

const (
	triNo tri = iota
	triUnknown
	triYes
)

// Why a value was rejected: these, or a family index.
const (
	whyUnsat = -3
	whyVals  = -2
	whyType  = -1
)

// keywordKind is the JSON type a keyword constrains ("" for every type).
var keywordKind = map[string]string{
	"pattern": "string", "format": "string",
	"multipleOf": "number",
	"items":      "array", "prefixItems": "array", "additionalItems": "array", "unevaluatedItems": "array",
	"contains": "array", "uniqueItems": "array",
	"required": "object", "additionalProperties": "object", "unevaluatedProperties": "object",
	"patternProperties": "object", "propertyNames": "object", "dependentSchemas": "object",
	"dependentRequired": "object", "dependencies": "object", "properties": "object",
}

func applies(kind, jt string) bool {
	return kind == "" || kind == jt || (kind == "number" && jt == "integer")
}

// admits evaluates the instance on v. It is triYes only when every assertion that applies to v
// is evaluated exactly (type, enum/const, numeric bounds, lengths in code points, item and
// property counts); any other applicable keyword makes it triUnknown. triNo names the first
// assertion that rejects v.
func (in *inst) admits(v any) (tri, int) {
	if in.unsat {
		return triNo, whyUnsat
	}
	res := triYes
	jt := jsonType(v)
	switch {
	case len(in.valsRaw) > 0:
		res = triUnknown
	case in.valsSet:
		if _, ok := in.vals[compact(v)]; !ok {
			return triNo, whyVals
		}
	}
	if len(in.typeRaw) > 0 {
		res = triUnknown
	} else if !covers(in.types, jt) {
		return triNo, whyType
	}
	for i, f := range families {
		b := in.numBound(i)
		if !b.set && len(b.raw) == 0 {
			continue
		}
		var x float64
		switch {
		case (i == famMin || i == famMax) && (jt == "integer" || jt == "number"):
			x = v.(float64)
		case (i == famMinLen || i == famMaxLen) && jt == "string":
			x = float64(utf8.RuneCountInString(v.(string)))
		case (i == famMinItems || i == famMaxItems) && jt == "array":
			x = float64(len(v.([]any)))
		case (i == famMinProps || i == famMaxProps) && jt == "object":
			x = float64(len(v.(map[string]any)))
		case (i == famMinContains || i == famMaxContains) && jt == "array":
			res = triUnknown // minContains/maxContains depend on contains
			continue
		default:
			continue
		}
		if len(b.raw) > 0 {
			res = triUnknown
			continue
		}
		if !within(f, b, x) {
			return triNo, i
		}
	}
	for k := range in.kws {
		if applies(keywordKind[k], jt) {
			res = triUnknown
		}
	}
	if in.propsN > 0 && jt == "object" {
		res = triUnknown
	}
	return res, 0
}

func within(f family, b bound, x float64) bool {
	if f.upper {
		return x < b.v || (x == b.v && !b.excl)
	}
	return x > b.v || (x == b.v && !b.excl)
}

// maxWitnesses caps the values tried per type when the new side has no value set, and
// maxWitnessLen the length (in code points) a string witness must start at: past it, no
// string witness is built, so the path is cannot-prove-narrower instead of costing up to
// maxWitnesses strings of 64 Ki code points each.
const (
	maxWitnesses  = 64
	maxWitnessLen = 256
)

// witnesses are values the instance may admit, when it has no value set: a few of each type
// it allows, inside its length and numeric bounds. admits decides; these are only guesses.
func (in *inst) witnesses(k int) []any {
	k = min(k, maxWitnesses)
	types := slices.Sorted(maps.Keys(in.types))
	if in.types == nil || len(in.typeRaw) > 0 {
		types = []string{"array", "boolean", "null", "number", "object", "string"}
	}
	var out []any
	for _, t := range types {
		switch t {
		case "null":
			out = append(out, nil)
		case "boolean":
			out = append(out, false, true)
		case "object":
			out = append(out, map[string]any{})
		case "array":
			out = append(out, []any{})
		case "string":
			lo, hi := 0.0, math.Inf(1)
			if b := in.bounds[famMinLen]; b.set {
				lo = math.Max(0, math.Ceil(b.v))
			}
			if b := in.bounds[famMaxLen]; b.set {
				hi = b.v
			}
			if lo > maxWitnessLen {
				break // out of the switch: no string witnesses
			}
			for n := lo; n < lo+float64(k) && n <= hi; n++ {
				out = append(out, strings.Repeat("x", int(n)), strings.Repeat("y", int(n)))
			}
		case "integer", "number":
			start := 0.0
			lo, hi := in.numBound(famMin), in.numBound(famMax)
			switch {
			case lo.set:
				start = math.Floor(lo.v) + 1
				if !lo.excl {
					start = math.Ceil(lo.v)
				}
			case hi.set:
				start = math.Floor(hi.v) - float64(k)
			}
			for j := 0; j < k; j++ {
				out = append(out, start+float64(j))
			}
			if t == "number" {
				out = append(out, start+0.5)
			}
		}
	}
	return out
}

// outside guesses values just outside the instance's value set: the largest number + 1, the
// smallest - 1, and a string longer than every string in it. admits still decides.
func (in *inst) outside() []any {
	if !in.valsSet || len(in.valsRaw) > 0 {
		return nil
	}
	var out []any
	lo, hi, longest, nums := math.Inf(1), math.Inf(-1), -1, false
	for _, v := range in.vals {
		switch x := v.(type) {
		case float64:
			lo, hi, nums = math.Min(lo, x), math.Max(hi, x), true
		case string:
			longest = max(longest, utf8.RuneCountInString(x))
		}
	}
	if nums {
		out = append(out, hi+1, lo-1)
	}
	if longest < maxWitnessLen {
		out = append(out, strings.Repeat("x", longest+1))
	}
	return out
}

// compareByValue judges a path where either side has a well-formed enum or const. Proven means
// some value is provably admitted by the new side and provably rejected by the old one. The
// values tried are the new side's value set (then every value it admits is tried), else
// witnesses (then failing to find one proves nothing).
func compareByValue(o, n *inst) (detail string, proven, ok bool) {
	nSet := n.valsSet && len(n.valsRaw) == 0
	var cands []any
	if nSet {
		for _, c := range slices.Sorted(maps.Keys(n.vals)) {
			cands = append(cands, n.vals[c])
		}
	} else {
		cands = append(n.witnesses(len(o.vals)+2), o.outside()...)
	}
	uncertain := !nSet
	for _, v := range cands {
		an, _ := n.admits(v)
		if an == triNo {
			continue
		}
		ao, why := o.admits(v)
		if an == triYes && ao == triNo {
			return whyDetail(why, o, n, nSet), true, true
		}
		if ao != triYes {
			uncertain = true
		}
	}
	if uncertain {
		return detailCannotProve, false, true
	}
	return "", false, false
}

func whyDetail(why int, o, n *inst, nSet bool) string {
	switch why {
	case whyUnsat, whyType:
		return detailTypeGrew
	case whyVals:
		switch {
		case nSet:
			return detailEnumGrew
		case o.valsKw == "const":
			return detailConstRemoved
		}
		return detailEnumRemoved
	}
	if n.bounds[why].set {
		return o.bounds[why].kw + "-relaxed"
	}
	return o.bounds[why].kw + "-removed"
}

// outcome collects the keyword comparisons at one path.
type outcome struct {
	relaxed          []string
	tight, unordered bool
}

// order records a comparison: a is the old side's admitting set, b the new one's.
func (v *outcome) order(oldInNew, newInOld bool, detail string) {
	switch {
	case oldInNew && newInOld:
	case oldInNew:
		v.relaxed = append(v.relaxed, detail)
	case newInOld:
		v.tight = true
	default:
		v.unordered = true
	}
}

// compareInst returns the finding at a path, if any: the first relaxed keyword when the change
// is proven, else cannot-prove-narrower.
func compareInst(o, n *inst) (detail string, proven, ok bool) {
	if o.sig() == n.sig() {
		return "", false, false
	}
	switch oe, ne := o.empty(), n.empty(); {
	case ne:
		return "", false, false
	case oe && !n.opaque():
		return detailTypeGrew, true, true
	}
	if o.opaque() || n.opaque() {
		return detailCannotProve, false, true
	}
	if (o.valsSet && len(o.valsRaw) == 0) || (n.valsSet && len(n.valsRaw) == 0) {
		return compareByValue(o, n)
	}
	var v outcome
	compareValues(o, n, &v)
	for i, f := range families {
		compareBound(f, o.numBoundFor(i, n), n.numBoundFor(i, o), &v)
	}
	compareOther(o, n, &v)
	switch {
	case len(v.relaxed) > 0 && !v.tight && !v.unordered:
		return v.relaxed[0], true, true
	case len(v.relaxed) > 0 || v.unordered:
		return detailCannotProve, false, true
	}
	return "", false, false
}

// numBoundFor is family i's bound for comparing against other: integer-normalised only when
// both sides admit only integers.
func (in *inst) numBoundFor(i int, other *inst) bound {
	if i <= famMax && in.onlyInteger() && other.onlyInteger() {
		return intBound(families[i], in.bounds[i])
	}
	return in.bounds[i]
}

// compareValues compares type, and enum or const when one is malformed (well-formed value sets
// are judged by compareByValue).
func compareValues(o, n *inst, v *outcome) {
	typeBad := len(o.typeRaw) > 0 || len(n.typeRaw) > 0
	if typeBad && !slices.Equal(o.typeRaw, n.typeRaw) {
		v.unordered = true
	}
	if !slices.Equal(o.valsRaw, n.valsRaw) {
		v.unordered = true
	}
	if !typeBad {
		v.order(subset(o.types, n.types), subset(n.types, o.types), detailTypeGrew)
	}
}

func compareBound(f family, o, n bound, v *outcome) {
	switch {
	case len(o.raw) > 0 || len(n.raw) > 0:
		if o.set != n.set || o.v != n.v || o.excl != n.excl || !slices.Equal(o.raw, n.raw) {
			v.unordered = true
		}
	case o.set && !n.set:
		v.relaxed = append(v.relaxed, o.kw+"-removed")
	case n.set && !o.set:
		v.tight = true
	case o.set:
		switch {
		case tighter(f, o, n):
			v.relaxed = append(v.relaxed, o.kw+"-relaxed")
		case tighter(f, n, o):
			v.tight = true
		}
	}
}

func compareOther(o, n *inst, v *outcome) {
	one := func(in *inst, k string) (string, bool) {
		if ps := in.kws[k]; len(ps) == 1 {
			return ps[0], true
		}
		return "", false
	}
	done := map[string]bool{}
	for _, k := range []string{"pattern", "format"} {
		done[k] = true
		ov, oHas := one(o, k)
		nv, nHas := one(n, k)
		switch {
		case oHas && !nHas:
			v.relaxed = append(v.relaxed, k+"-removed")
		case nHas && !oHas:
			v.tight = true
		case oHas && ov != nv:
			v.unordered = true
		}
	}
	done["required"] = true
	ov, oHas := one(o, "required")
	nv, nHas := one(n, "required")
	switch {
	case (oHas && o.required == nil) || (nHas && n.required == nil):
		if ov != nv || oHas != nHas {
			v.unordered = true
		}
	default:
		for name := range o.required {
			if !n.required[name] && n.props[name] {
				v.relaxed = append(v.relaxed, detailRequiredDropped)
				break
			}
		}
		for name := range n.required {
			if !o.required[name] {
				v.tight = true
				break
			}
		}
	}
	for _, k := range ladderKeywords {
		done[k] = true
		ov, oHas := one(o, k)
		nv, nHas := one(n, k)
		if !oHas {
			ov = "true"
		}
		if !nHas {
			nv = "true"
		}
		or, oOK := ladderRank[ov]
		nr, nOK := ladderRank[nv]
		switch {
		case ov == nv:
		case !oOK || !nOK || (or == 1 && nr == 2):
			v.unordered = true
		case nr < or:
			v.tight = true
		case k == "additionalProperties":
			v.relaxed = append(v.relaxed, detailAPOpened)
		case k == "unevaluatedProperties":
			v.relaxed = append(v.relaxed, detailUPOpened)
		default:
			v.unordered = true // false opened, with no detail of its own
		}
	}
	keys := map[string]bool{}
	for k := range o.kws {
		keys[k] = true
	}
	for k := range n.kws {
		keys[k] = true
	}
	for k := range keys {
		if done[k] {
			continue
		}
		ov, oHas := one(o, k)
		nv, nHas := one(n, k)
		switch {
		case !oHas && nHas:
			v.tight = true
		case oHas != nHas || ov != nv:
			v.unordered = true
		}
	}
}
