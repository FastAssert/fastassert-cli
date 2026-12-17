package schemarule

import (
	"cmp"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// The static rules judge each input position of a tool's inputSchema once, at its use site.
//
// canon.WalkInstances reports every schema at an input position, with $ref targets at the
// holder's path. The schemas seen at one path, plus (recursively) those at its allOf/<i> paths,
// are the conjunction parts of one instance; the paths under anyOf/<i> and oneOf/<i> are its
// branches. The then, else, dependentSchemas/<name> and dependencies/<name> paths are conditional:
// folded into the instance, but not parts of it (see collect). Folded paths are never judged on
// their own, and a not-analyzable finding inside one is reported at the instance.
//
// The walk is over the schema as received, not canon.NormalizeSchema output: normalising folds
// anyOf [{type: T}, ...] into a type array, which would break a local $ref into one of those
// branches. The rules below read type as a string or an array and treat anyOf/oneOf branches
// natively, so they give the same answer as on the normal form.

// vNone is "no pattern, enum or const says anything" (only inside this file).
const vNone verdict = -1

type patternKey struct {
	cls class
	p   string
}

// checker holds what one Check shares across files and tools.
type checker struct {
	in       rules.Input
	pack     rules.Pack
	rule     map[string]rules.Rule
	patterns *patternBudget
	cache    map[patternKey]verdict
	// credits and creditCache serve creditPattern, apart from the path and url analysis, so
	// patterns on other strings cannot spend a path's budget (cli#83, T3).
	credits     *patternBudget
	creditCache map[string]verdict
	off         map[string]bool // rules an override turns off: emit skips them (cli#117)
}

func (c *checker) pattern(cls class, p string) verdict {
	k := patternKey{cls, p}
	if v, ok := c.cache[k]; ok {
		return v
	}
	var v verdict
	if cls == classPath {
		v = pathPattern(p, c.patterns)
	} else {
		v = urlPattern(p, c.patterns)
	}
	c.cache[k] = v
	return v
}

func (c *checker) credit(p string) verdict {
	if v, ok := c.creditCache[p]; ok {
		return v
	}
	v := creditPattern(p, c.credits)
	c.creditCache[p] = v
	return v
}

// fileBudget is what one (role, view) shares across its tools: the $ref expansion budget (in
// bytes, spent only by canon.WalkInstances) and the findings it may still keep.
type fileBudget struct {
	refs         canon.Budget
	findingsLeft int
}

func newFileBudget() *fileBudget {
	return &fileBudget{refs: canon.Budget{Left: walkBudgetSize}, findingsLeft: maxFindings}
}

// file runs the static rules on one (role, view) file, with its own budgets.
func (c *checker) file(f *surface.File) []report.Finding {
	b := newFileBudget()
	var out []report.Finding
	for _, t := range f.Tools {
		if m, ok := t.(map[string]any); ok {
			out = append(out, c.tool(f.Role, f.View, m, b)...)
		}
	}
	return out
}

// toolCheck is the state of one tool's static check.
type toolCheck struct {
	c           *checker
	name, base  string
	toolTokens  []string // rules.Tokens(name), for image context (cli#21)
	line        int
	destructive bool
	visits      map[string][]any
	order       []string
	instances   map[string]*instance
	inDoc       map[string]bool    // pinnedInDocument by holder path (cli#21)
	num         map[*instance]bool // acceptsNumber (cli#21)
	budget      *fileBudget
	count       map[string]int
	dropped     map[string]rules.Severity // rule -> highest severity dropped by the cap
	out         []report.Finding
}

// Bounds on what is emitted, so a small schema cannot amplify into a huge report.
const (
	maxPerTool  = 64     // findings of one rule per tool; the rest become one findings-capped
	maxFindings = 32_768 // findings per (role, view): about 32 MiB of report at 1 KiB each
)

func (tc *toolCheck) finding(id, path string, sev rules.Severity, detail string) report.Finding {
	r := tc.c.rule[id]
	f := report.FromRule(r, report.Loc(tc.line, tc.base+path), tc.name)
	f.Severity = sev
	f.Detail = detail
	if fix, ok := r.Fixes[detail]; ok { // a fix line for this detail (cli#83)
		f.Fix = fix
	}
	return f
}

// emit records a finding and takes one from the (role, view) finding allowance. When the tool
// already has maxPerTool findings of that rule, or the allowance is spent, the finding is only
// counted for that rule's findings-capped finding, at the highest severity dropped: a large
// but honest server keeps its severities. Findings never spend the $ref budget, so only $ref
// expansion (canon.ErrBudget) gives check-budget.
func (tc *toolCheck) emit(id, path string, sev rules.Severity, detail string) {
	if tc.c.off[id] {
		return
	}
	if tc.count[id] >= maxPerTool || tc.budget.findingsLeft <= 0 {
		if d, ok := tc.dropped[id]; !ok || sev > d {
			tc.dropped[id] = sev
		}
		return
	}
	tc.budget.findingsLeft--
	tc.count[id]++
	tc.out = append(tc.out, tc.finding(id, path, sev, detail))
}

// done adds one findings-capped finding at the tool root per rule that dropped findings (at
// most six per tool, not charged).
func (tc *toolCheck) done() []report.Finding {
	for _, id := range []string{Widened, NotAnalyzable, PathUnbounded, URLUnbounded, UnconstrainedString, AdditionalProperties} {
		if sev, ok := tc.dropped[id]; ok {
			tc.out = append(tc.out, tc.finding(id, "", sev, detailFindingsCapped))
		}
	}
	return tc.out
}

func (c *checker) tool(role, view string, m map[string]any, b *fileBudget) []report.Finding {
	name := lock.EntryKey("tools", m)
	tc := &toolCheck{
		c:           c,
		name:        name,
		toolTokens:  rules.Tokens(name),
		base:        rules.Scoped(role, view) + "/" + name + "#/inputSchema",
		line:        rules.LineOr(c.in.Lock, role, func(l *lock.Lock) int { return l.EntryLine("tools", role, view, name) }),
		destructive: rules.Destructive(m),
		visits:      map[string][]any{},
		instances:   map[string]*instance{},
		inDoc:       map[string]bool{},
		num:         map[*instance]bool{},
		budget:      b,
		count:       map[string]int{},
		dropped:     map[string]rules.Severity{},
	}
	schema, ok := m["inputSchema"]
	if !ok {
		return nil
	}
	if _, ok := schema.(map[string]any); !ok {
		tc.emit(NotAnalyzable, "", rules.High, detailBadSchema)
		return tc.done()
	}
	unfollowed, err := canon.WalkInstances(schema, &b.refs, func(p string, s any) error {
		if _, seen := tc.visits[p]; !seen {
			tc.order = append(tc.order, p)
		}
		tc.visits[p] = append(tc.visits[p], s)
		return nil
	})
	if err != nil {
		// The error text holds server strings: only its kind is used.
		// Not charged (one per tool), so a walker error keeps its own detail.
		tc.out = append(tc.out, tc.finding(NotAnalyzable, "", rules.High, walkDetail(err)))
	}
	for _, u := range unfollowed {
		tc.emit(NotAnalyzable, foldRoot(u.Path), rules.High, detailRefUnfollowed)
	}
	for _, p := range tc.order {
		for _, s := range tc.visits[p] {
			for _, is := range malformed(s) {
				tc.emit(NotAnalyzable, foldRoot(p+is.rel), rules.High, is.detail)
			}
		}
	}
	// After a walker error the tool keeps only its not-analyzable findings: an instance may
	// lack parts the walk never reached, and a bomb would otherwise emit one finding per path.
	if err == nil {
		for _, p := range tc.order {
			if foldRoot(p) == p {
				tc.judge(p)
			}
		}
	}
	return tc.done()
}

func walkDetail(err error) string {
	switch {
	case errors.Is(err, canon.ErrBudget):
		return detailCheckBudget
	case errors.Is(err, canon.ErrExpandedTooLarge):
		return detailExpanded
	case errors.Is(err, canon.ErrRefDepth):
		return detailRefDepth
	}
	return detailBadRef
}

// judge applies the static rules to the instance at p.
func (tc *toolCheck) judge(p string) {
	in := tc.instance(p)
	if tc.isObject(in) && !tc.isClosed(in) {
		tc.emit(AdditionalProperties, p, rules.Info, "")
	}
	if !tc.stringAt(p, in) {
		return
	}
	name := nameAt(p)
	ctx := tc.toolTokens
	if lastToken(name) == "image" {
		ctx = append(slices.Clip(tc.toolTokens), parentNames(p)...) // parents only matter for image (cli#21)
	}
	cls := classify(name, ctx, tc.c.pack)
	// An in-document address (a scene node, cli#21, B23) is not a file path: object_path, or a
	// bare path beside a required kind that pins an inDocument string. It is judged as a string.
	if cls == classPath && (qualifiedInDocument(name, tc.c.pack) || tc.handleAddress(p, name)) {
		cls = classNone
	}
	// A path or command that also takes a number is an identifier (an alias or an integer id,
	// cli#21, B23): a file path or a shell command is never a number.
	if (cls == classPath || cls == classExec) && tc.acceptsNumber(in) {
		cls = classNone
	}
	// A HIGH or MEDIUM keeps its severity reason; an INFO names why a pattern was not credited
	// (cli#83, T4). On a destructive tool a free-text note field is INFO, any other string
	// MEDIUM (cli#99, Addendum B); only an exec-like name stays HIGH.
	if ok, why := tc.constrained(in, cls); !ok {
		switch {
		case cls == classExec:
			tc.emit(UnconstrainedString, p, rules.High, detailExecName)
		case tc.destructive && isNote(name, tc.c.pack):
			tc.emit(UnconstrainedString, p, rules.Info, cmp.Or(why, detailNoteField))
		case tc.destructive:
			tc.emit(UnconstrainedString, p, rules.Medium, detailDestructiveTool)
		default:
			tc.emit(UnconstrainedString, p, rules.Info, why)
		}
	}
	if cls != classPath && cls != classURL {
		return
	}
	// url-unbounded is MEDIUM (cli#99): the surface cannot tell a URL the server fetches from
	// one it only stores. For the same reason a filename is MEDIUM [file-name] whatever made it
	// unbounded by no pattern or an admitted ".." (cli#21). Other paths and not-analyzable stay HIGH.
	id, sev := PathUnbounded, rules.High
	if cls == classURL {
		id, sev = URLUnbounded, rules.Medium
	}
	v := tc.bounded(in, cls)
	// A pattern that admits a separator declares a path, so vNoPrefix keeps HIGH.
	if cls == classPath && isFileName(name) && (v == vNone || v == vDotDot) {
		tc.emit(id, p, rules.Medium, detailFileName)
		return
	}
	switch v {
	case vBounded:
	case vNone:
		tc.emit(id, p, sev, detailNoPattern)
	case vNoPrefix:
		if cls == classURL {
			tc.emit(id, p, sev, detailNoHost)
		} else {
			tc.emit(id, p, sev, detailNoPrefix)
		}
	case vDotDot:
		tc.emit(id, p, sev, detailDotDot)
	case vBudget:
		tc.emit(NotAnalyzable, p, rules.High, detailCheckBudget)
	case vRepeat:
		tc.emit(NotAnalyzable, p, rules.High, detailRepeatLimit)
	default:
		tc.emit(NotAnalyzable, p, rules.High, detailUnanalysable)
	}
}

// handleAddress: name is a bare path or paths (one token), and the object holding it pins its
// kind as an in-document thing (cli#21, B23).
func (tc *toolCheck) handleAddress(p, name string) bool {
	ts := rules.Tokens(name)
	if len(ts) != 1 || strip(ts[0]) != "path" {
		return false
	}
	holder, ok := holderOf(p)
	return ok && tc.pinnedInDocument(holder)
}

// holderOf is the path of the object holding the property named by p's last properties/<name>
// step (the step nameAt reads): p cut before that step.
func holderOf(p string) (string, bool) {
	ss := segments(p)
	for i := len(ss) - 1; i >= 0; i-- {
		if ss[i].kw == "properties" && ss[i].arg {
			start := 0
			if i > 0 {
				start = ss[i-1].end
			}
			return p[:start], true
		}
	}
	return "", false
}

// maxPinned bounds a kind value compared against inDocument: no list word is near it, so a huge
// const is rejected by its length, never folded or compared (Review focus 5).
const maxPinned = 64

// pinnedInDocument: the object at holder lists "kind" in required (some part), and its kind
// property pins one string (a const, or an enum of one string) that equals an inDocument entry,
// case folded. A part that pins any other value, or a value of another type, rejects it. A kind
// in another allOf part of the holder is not seen (the path stays HIGH). Memoised per holder.
func (tc *toolCheck) pinnedInDocument(holder string) bool {
	if v, ok := tc.inDoc[holder]; ok {
		return v
	}
	v := tc.requires(holder, "kind") && tc.pinsInDocument(holder+"/properties/kind")
	tc.inDoc[holder] = v
	return v
}

func (tc *toolCheck) requires(holder, name string) bool {
	for _, s := range tc.instance(holder).parts {
		if m, ok := s.(map[string]any); ok {
			if req, ok := m["required"].([]any); ok && slices.Contains(req, any(name)) {
				return true
			}
		}
	}
	return false
}

func (tc *toolCheck) pinsInDocument(p string) bool {
	words := tc.c.pack[PathUnbounded].Params["inDocument"]
	matched := false
	for _, s := range tc.instance(p).parts {
		m, ok := s.(map[string]any)
		if !ok {
			continue
		}
		vals := []any{}
		if c, ok := m["const"]; ok {
			vals = append(vals, c)
		}
		if e, ok := m["enum"]; ok {
			arr, ok := e.([]any)
			if !ok || len(arr) != 1 {
				return false
			}
			vals = append(vals, arr[0])
		}
		for _, v := range vals {
			str, ok := v.(string)
			if !ok || len(str) > maxPinned || !slices.ContainsFunc(words, func(w string) bool { return strings.EqualFold(str, w) }) {
				return false
			}
			matched = true
		}
	}
	return matched
}

// instance is one input position: its conjunction parts and its anyOf/oneOf groups, each a
// list of branch paths.
type instance struct {
	parts  []any
	groups [][]string
}

func (tc *toolCheck) instance(p string) *instance {
	if in, ok := tc.instances[p]; ok {
		return in
	}
	in := &instance{}
	tc.collect(p, in, map[string]bool{})
	tc.instances[p] = in
	return in
}

// collect gathers the instance at p: its parts, those at its allOf/<i> paths (recursively),
// and its anyOf/oneOf groups. then, else, dependentSchemas and dependencies hold subschemas that
// apply only under a condition (or only to objects holding a property): foldRoot still folds
// their paths into the instance, but their parts are not collected, so none counts for what
// the instance accepts, constrains or bounds. A part with if, then and else, the only part at
// p to hold then or else, adds {then, else} as a branch group instead: every value satisfies
// one of the two.
func (tc *toolCheck) collect(p string, in *instance, seen map[string]bool) {
	if seen[p] {
		return
	}
	seen[p] = true
	parts := tc.visits[p]
	in.parts = append(in.parts, parts...)
	conditionals, ifThenElse := 0, false
	for _, s := range parts {
		m, ok := s.(map[string]any)
		if !ok {
			continue
		}
		if arr, ok := m["allOf"].([]any); ok {
			for i := range arr {
				tc.collect(p+"/allOf/"+strconv.Itoa(i), in, seen)
			}
		}
		_, hasThen := m["then"]
		_, hasElse := m["else"]
		if hasThen || hasElse {
			_, hasIf := m["if"]
			conditionals++
			ifThenElse = hasIf && hasThen && hasElse && isSchema(m["then"]) && isSchema(m["else"])
		}
	}
	if conditionals == 1 && ifThenElse {
		in.groups = append(in.groups, []string{p + "/then", p + "/else"})
	}
	for _, kw := range []string{"anyOf", "oneOf"} {
		n := -1
		for _, s := range parts {
			if m, ok := s.(map[string]any); ok {
				if arr, ok := m[kw].([]any); ok {
					n = max(n, len(arr))
				}
			}
		}
		if n < 0 {
			continue
		}
		g := make([]string, n)
		for i := range g {
			g[i] = p + "/" + kw + "/" + strconv.Itoa(i)
		}
		in.groups = append(in.groups, g)
	}
}

// typeSet reads type as a string or a non-empty array of strings.
func typeSet(v any) ([]string, bool) {
	switch t := v.(type) {
	case string:
		return []string{t}, true
	case []any:
		if len(t) == 0 {
			return nil, false
		}
		out := make([]string, len(t))
		for i, e := range t {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out[i] = s
		}
		return out, true
	}
	return nil, false
}

// hasType reports whether part m names type t (false when m has no or a malformed type).
func hasType(m map[string]any, t string) bool {
	ts, ok := typeSet(m["type"])
	return ok && slices.Contains(ts, t)
}

// allowsString: a part allows strings unless it is false, {not: {}} or {not: true} (which
// accept nothing; zod-to-json-schema emits them), or has a well-formed type without "string".
// A malformed type is reported as not-analyzable and is read as allowing.
func allowsString(s any) bool {
	switch v := s.(type) {
	case bool:
		return v
	case map[string]any:
		switch n := v["not"].(type) {
		case bool:
			if n {
				return false
			}
		case map[string]any:
			if len(n) == 0 {
				return false
			}
		}
		t, has := v["type"]
		if !has {
			return true
		}
		ts, ok := typeSet(t)
		return !ok || slices.Contains(ts, "string")
	}
	return true
}

func (tc *toolCheck) acceptsString(in *instance) bool {
	for _, s := range in.parts {
		if !allowsString(s) {
			return false
		}
	}
	for _, g := range in.groups {
		if !slices.ContainsFunc(g, func(b string) bool { return tc.acceptsString(tc.instance(b)) }) {
			return false
		}
	}
	return true
}

// allowsNumber: a part allows a number unless it is false, {not: {}} or {not: true}; has a type
// (well-formed or not) without integer or number; has a const that is not a number; or has an
// enum with no number. Unlike allowsString, a malformed type or enum reads as not allowing: this
// test only ever moves a string out of the path and exec classes, so doubt keeps it in.
func allowsNumber(s any) bool {
	m, ok := s.(map[string]any)
	if !ok {
		return s == true
	}
	// not, if/then/else and bounds are not evaluated: a not, a then or else that refuses a number,
	// or bounds no number meets read as refusing (the safe side).
	if _, has := m["not"]; has {
		return false
	}
	if _, has := m["if"]; has {
		for _, k := range []string{"then", "else"} {
			if sub, has := m[k]; has && !allowsNumber(sub) {
				return false
			}
		}
	}
	if emptyRange(m) {
		return false
	}
	if _, has := m["type"]; has && !hasNumberType(m) {
		return false
	}
	if c, has := m["const"]; has {
		if _, num := c.(float64); !num {
			return false
		}
	}
	if e, has := m["enum"]; has {
		arr, ok := e.([]any)
		if !ok || !slices.ContainsFunc(arr, func(v any) bool { _, num := v.(float64); return num }) {
			return false
		}
	}
	return true
}

// emptyRange: well-formed numeric bounds that no number meets (minimum above maximum, or an
// exclusive bound meeting the other).
func emptyRange(m map[string]any) bool {
	lo, loOK := m["minimum"].(float64)
	xlo, xloOK := m["exclusiveMinimum"].(float64)
	hi, hiOK := m["maximum"].(float64)
	xhi, xhiOK := m["exclusiveMaximum"].(float64)
	return (loOK && hiOK && lo > hi) || (loOK && xhiOK && lo >= xhi) ||
		(xloOK && hiOK && xlo >= hi) || (xloOK && xhiOK && xlo >= xhi)
}

// hasNumberType: s is a map whose well-formed type names integer or number.
func hasNumberType(s any) bool {
	m, ok := s.(map[string]any)
	return ok && (hasType(m, "integer") || hasType(m, "number"))
}

// acceptsNumber is acceptsString for numbers, plus explicitness: every part allows a number,
// every branch group has a branch whose instance accepts one, and some part, or an accepting
// branch, names integer or number. Memoised per instance.
func (tc *toolCheck) acceptsNumber(in *instance) bool {
	if v, ok := tc.num[in]; ok {
		return v
	}
	tc.num[in] = false // a cycle (none is expected: branch paths only grow) reads as no
	v := tc.acceptsNumberOnce(in)
	tc.num[in] = v
	return v
}

func (tc *toolCheck) acceptsNumberOnce(in *instance) bool {
	explicit := false
	for _, s := range in.parts {
		if !allowsNumber(s) {
			return false
		}
		explicit = explicit || hasNumberType(s)
	}
	for _, g := range in.groups {
		found := false
		for _, b := range g {
			if tc.acceptsNumber(tc.instance(b)) {
				found, explicit = true, true // an accepting branch is explicit by construction
				break
			}
		}
		if !found {
			return false
		}
	}
	return explicit
}

// explicit: some part says type string, or a string-accepting branch does.
func (tc *toolCheck) explicit(in *instance) bool {
	for _, s := range in.parts {
		if m, ok := s.(map[string]any); ok && hasType(m, "string") {
			return true
		}
	}
	for _, g := range in.groups {
		for _, b := range g {
			bi := tc.instance(b)
			if tc.acceptsString(bi) && tc.explicit(bi) {
				return true
			}
		}
	}
	return false
}

// notBare are keywords that make a typeless schema mean something other than "any string":
// a type or value restriction, a negation, or a keyword of objects, arrays or numbers.
var notBare = []string{
	"type", "enum", "const", "not",
	"properties", "patternProperties", "additionalProperties", "required", "minProperties", "maxProperties",
	"propertyNames", "dependentRequired", "dependentSchemas", "dependencies", "unevaluatedProperties",
	"items", "prefixItems", "additionalItems", "contains", "minItems", "maxItems", "uniqueItems",
	"unevaluatedItems", "minContains", "maxContains",
	"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
}

// bare: no branches and no part restricts the type (true, or a map with none of notBare).
func bare(in *instance) bool {
	if len(in.groups) > 0 {
		return false
	}
	for _, s := range in.parts {
		if m, ok := s.(map[string]any); ok {
			for _, k := range notBare {
				if _, has := m[k]; has {
					return false
				}
			}
		}
	}
	return true
}

// stringAt: the instance at p accepts strings, and says so (type string), or is a bare schema
// at a value position (properties/<name>, patternProperties/<re>, items, items/<i>,
// prefixItems/<i>). A bare additionalProperties: {} or true is not a string input.
func (tc *toolCheck) stringAt(p string, in *instance) bool {
	return tc.acceptsString(in) && (tc.explicit(in) || (valuePosition(p) && bare(in)))
}

// patternDetail is the detail of a pattern creditPattern did not credit.
var patternDetail = map[verdict]string{vRepeat: detailRepeatLimit, vUnanalysable: detailUnanalysable, vBudget: detailCheckBudget}

// hasConstraint: enum, const, pattern, maxLength or format, each well-formed. A pattern on a
// path or url counts here and is judged by bounded; on any other string it counts only when Go
// can read it, so a broken pattern cannot silence a HIGH (cli#83, A5). why is the detail of the
// first pattern not credited ("" when none).
func (tc *toolCheck) hasConstraint(m map[string]any, cls class) (ok bool, why string) {
	if _, ok := m["enum"].([]any); ok {
		return true, ""
	}
	if _, ok := m["const"]; ok {
		return true, ""
	}
	if _, ok := m["format"].(string); ok {
		return true, ""
	}
	if isLength(m["maxLength"]) {
		return true, ""
	}
	if p, ok := m["pattern"].(string); ok {
		if cls == classPath || cls == classURL {
			return true, ""
		}
		if v := tc.c.credit(p); v != vBounded {
			return false, patternDetail[v]
		}
		return true, ""
	}
	return false, ""
}

// constrained: some part has a constraint, or every string-accepting branch of a group is
// constrained. why is the first reason a pattern was not credited.
func (tc *toolCheck) constrained(in *instance, cls class) (ok bool, why string) {
	for _, s := range in.parts {
		if m, isMap := s.(map[string]any); isMap {
			c, w := tc.hasConstraint(m, cls)
			if c {
				return true, ""
			}
			why = cmp.Or(why, w)
		}
	}
	for _, g := range in.groups {
		some, all := false, true
		for _, b := range g {
			bi := tc.instance(b)
			if !tc.acceptsString(bi) {
				continue
			}
			some = true
			c, w := tc.constrained(bi, cls)
			all = all && c
			if !c {
				why = cmp.Or(why, w)
			}
		}
		if some && all {
			return true, ""
		}
	}
	return false, why
}

// badness orders verdicts for a union of branches: the first unbounded branch decides.
var badness = map[verdict]int{vNone: 5, vNoPrefix: 4, vDotDot: 3, vBudget: 2, vUnanalysable: 1, vRepeat: 1, vBounded: 0}

// bounded is the instance's verdict for a path or url class. enum or const anywhere in the
// conjunction bounds it. Otherwise each pattern of a part and each anyOf/oneOf group gives a
// verdict: a group is as bad as its worst string-accepting branch, and the conjunction is
// bounded when any one verdict is. Several different unbounded verdicts in one conjunction
// cannot be combined (the intersection of the patterns is not analysed): pattern-unanalysable,
// or check-budget when one of them is.
func (tc *toolCheck) bounded(in *instance, cls class) verdict {
	for _, s := range in.parts {
		if m, ok := s.(map[string]any); ok {
			_, isEnum := m["enum"].([]any)
			_, isConst := m["const"]
			if isEnum || isConst {
				return vBounded
			}
		}
	}
	var vs []verdict
	for _, s := range in.parts {
		if m, ok := s.(map[string]any); ok {
			if p, ok := m["pattern"].(string); ok {
				vs = append(vs, tc.c.pattern(cls, p))
			}
		}
	}
	for _, g := range in.groups {
		worst, some := vBounded, false
		for _, b := range g {
			bi := tc.instance(b)
			if !tc.acceptsString(bi) {
				continue
			}
			some = true
			if v := tc.bounded(bi, cls); badness[v] > badness[worst] {
				worst = v
			}
		}
		if some {
			vs = append(vs, worst)
		}
	}
	vs = slices.DeleteFunc(vs, func(v verdict) bool { return v == vNone })
	switch {
	case len(vs) == 0:
		return vNone
	case slices.Contains(vs, vBounded):
		return vBounded
	case !slices.ContainsFunc(vs, func(v verdict) bool { return v != vs[0] }):
		return vs[0]
	case slices.Contains(vs, vBudget):
		return vBudget
	}
	return vUnanalysable
}

// isObject: a part has type object or properties, or an anyOf/oneOf group is a type union
// (every branch exactly {type: T}) that includes object, as canon.NormalizeSchema would fold it.
func (tc *toolCheck) isObject(in *instance) bool {
	for _, s := range in.parts {
		if m, ok := s.(map[string]any); ok {
			if _, has := m["properties"]; has || hasType(m, "object") {
				return true
			}
		}
	}
	for _, g := range in.groups {
		union, object := len(g) > 0, false
		for _, b := range g {
			vs := tc.visits[b]
			m, ok := map[string]any(nil), len(vs) == 1
			if ok {
				m, ok = vs[0].(map[string]any)
			}
			if !ok || len(m) != 1 {
				union = false
				break
			}
			if _, ok := typeSet(m["type"]); !ok {
				union = false
				break
			}
			object = object || hasType(m, "object")
		}
		if union && object {
			return true
		}
	}
	return false
}

func (tc *toolCheck) isClosed(in *instance) bool {
	for _, s := range in.parts {
		if m, ok := s.(map[string]any); ok && (m["additionalProperties"] == false || m["unevaluatedProperties"] == false) {
			return true
		}
	}
	return false
}

// issue is a malformed keyword: rel is the path below the schema to report at.
type issue struct{ rel, detail string }

var (
	schemaMaps    = []string{"properties", "patternProperties", "dependentSchemas"}
	schemaArrays  = []string{"allOf", "anyOf", "oneOf", "prefixItems"}
	schemaSingles = []string{"additionalProperties", "additionalItems", "unevaluatedProperties", "unevaluatedItems",
		"then", "else", "if", "not", "contains", "propertyNames"}
)

func isSchema(v any) bool {
	switch v.(type) {
	case map[string]any, bool:
		return true
	}
	return false
}

// isLength is a non-negative integer.
func isLength(v any) bool {
	f, ok := v.(float64)
	return ok && f >= 0 && f == float64(int64(f))
}

func isStrings(v any) bool {
	arr, ok := v.([]any)
	if !ok {
		return false
	}
	for _, e := range arr {
		if _, ok := e.(string); !ok {
			return false
		}
	}
	return true
}

// malformed lists the keywords of s with the wrong JSON shape (A8). None of them counts as a
// constraint, and the walker skips them, so each is reported instead of silently dropped.
func malformed(s any) []issue {
	m, ok := s.(map[string]any)
	if !ok {
		return nil
	}
	var out []issue
	bad := func(rel string) { out = append(out, issue{rel, detailBadSchema}) }
	if t, has := m["type"]; has {
		if _, ok := typeSet(t); !ok {
			out = append(out, issue{"", detailBadType})
		}
	}
	for _, kw := range schemaMaps {
		v, has := m[kw]
		if !has {
			continue
		}
		sub, ok := v.(map[string]any)
		if !ok {
			bad("")
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(sub)) {
			if !isSchema(sub[name]) {
				bad("/" + kw + "/" + escapeToken(name))
			}
		}
	}
	if v, has := m["dependencies"]; has {
		if sub, ok := v.(map[string]any); !ok {
			bad("")
		} else {
			for _, name := range slices.Sorted(maps.Keys(sub)) {
				if !isSchema(sub[name]) && !isStrings(sub[name]) {
					bad("")
				}
			}
		}
	}
	for _, kw := range []string{"$defs", "definitions"} {
		if v, has := m[kw]; has {
			if _, ok := v.(map[string]any); !ok {
				bad("")
			}
		}
	}
	if v, has := m["items"]; has {
		if arr, ok := v.([]any); ok {
			for i, e := range arr {
				if !isSchema(e) {
					bad("/items/" + strconv.Itoa(i))
				}
			}
		} else if !isSchema(v) {
			bad("")
		}
	}
	for _, kw := range schemaArrays {
		v, has := m[kw]
		if !has {
			continue
		}
		arr, ok := v.([]any)
		if !ok || (len(arr) == 0 && kw != "prefixItems") {
			bad("")
			continue
		}
		for i, e := range arr {
			if !isSchema(e) {
				bad("/" + kw + "/" + strconv.Itoa(i))
			}
		}
	}
	for _, kw := range schemaSingles {
		if v, has := m[kw]; has && !isSchema(v) {
			bad("")
		}
	}
	if v, has := m["required"]; has && !isStrings(v) {
		bad("")
	}
	if v, has := m["enum"]; has {
		if _, ok := v.([]any); !ok {
			bad("")
		}
	}
	for _, kw := range []string{"pattern", "format", "$ref"} {
		if v, has := m[kw]; has {
			if _, ok := v.(string); !ok {
				bad("")
			}
		}
	}
	if v, has := m["maxLength"]; has && !isLength(v) {
		bad("")
	}
	return out
}

func escapeToken(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

// seg is one keyword of a use-site path and its argument; end is the byte offset in the path
// just after it.
type seg struct {
	kw  string
	arg bool
	end int
}

// segments reads a use-site path as keyword/argument pairs (the one parser of paths): properties,
// patternProperties, dependentSchemas and dependencies take a name; allOf, anyOf, oneOf,
// prefixItems and a draft-07 tuple items take an index; every other keyword takes none.
func segments(p string) []seg {
	if p == "" || p[0] != '/' {
		return nil
	}
	toks := strings.Split(p[1:], "/")
	var out []seg
	off := 0
	for i := 0; i < len(toks); {
		s := seg{kw: toks[i]}
		off += 1 + len(toks[i])
		i++
		takes := false
		switch s.kw {
		case "properties", "patternProperties", "dependentSchemas", "dependencies", "allOf", "anyOf", "oneOf", "prefixItems":
			takes = i < len(toks)
		case "items":
			takes = i < len(toks) && isIndex(toks[i])
		}
		if takes {
			off += 1 + len(toks[i])
			i++
			s.arg = true
		}
		s.end = off
		out = append(out, s)
	}
	return out
}

var foldKeywords = map[string]bool{"allOf": true, "anyOf": true, "oneOf": true, "then": true, "else": true, "dependentSchemas": true, "dependencies": true}

// foldRoot is the path of the instance that a visit at p belongs to: p without its trailing
// conjunction and branch steps.
func foldRoot(p string) string {
	ss := segments(p)
	n := len(ss)
	for n > 0 && foldKeywords[ss[n-1].kw] {
		n--
	}
	if n == 0 {
		return ""
	}
	return p[:ss[n-1].end]
}

// valuePosition: p ends in properties/<name>, patternProperties/<re>, items, items/<i> or
// prefixItems/<i>.
func valuePosition(p string) bool {
	ss := segments(p)
	if len(ss) == 0 {
		return false
	}
	last := ss[len(ss)-1]
	switch last.kw {
	case "properties", "patternProperties", "prefixItems":
		return last.arg
	case "items":
		return true
	}
	return false
}
