package report

import (
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/FastAssert/fastassert-cli/internal/encode"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/secrets"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// Style is how a line's lead is painted when colour is on.
type Style uint8

// The styles. Each lead in the closed set has exactly one (leads); a rule ID of the embedded
// pack is Bold (packID).
const (
	Plain Style = iota
	Bold
	BoldRed
	Red
	Yellow
	Blue
	Dim
	BoldGreen
	Green
)

// sgrOn is each style's SGR sequence; the reset is sgrOff.
var sgrOn = [...]string{Bold: "\x1b[1m", BoldRed: "\x1b[1;31m", Red: "\x1b[31m", Yellow: "\x1b[33m", Blue: "\x1b[34m",
	Dim: "\x1b[2m", BoldGreen: "\x1b[1;32m", Green: "\x1b[32m"}

const sgrOff = "\x1b[0m"

// leadAt is a closed-set lead's one indent and one style.
type leadAt struct {
	indent string
	style  Style
}

// leads is the closed set of leads that may be painted, each with the one indent it is printed
// at and its one style (B19, cli#109). A lead, indent or style outside it prints plain, so server
// text can never be painted, even if passed as a lead. Each lead is our own fixed text: the
// verdict, the gate and config lines, the failing-changes heading, the severity headings, the
// info fold and the summary at column 0, and the fix lines at four spaces.
var leads = map[string]leadAt{
	"PASS": {"", BoldGreen}, "FAIL": {"", BoldRed}, "ERROR": {"", BoldRed},
	"GATE.config-loosened high": {"", Red}, "config info": {"", Dim}, "changes": {"", Bold},
	"CRITICAL": {"", BoldRed}, "HIGH": {"", Red}, "MEDIUM": {"", Yellow}, "LOW": {"", Blue},
	"INFO": {"", Dim}, "info": {"", Dim},
	"fix:": {"    ", Green}, "findings": {"", Bold},
}

// ruleIndent is the one indent at which a pack rule ID is painted: "  <ID>: <message>".
const ruleIndent = "  "

var (
	packOnce sync.Once
	packIDs  map[string]bool
)

// packID reports whether id is a rule ID of the embedded pack, which a rule line paints bold.
// The set is built once from rules.Core(); if the pack does not load it is empty, so rule IDs
// print plain (fail closed).
func packID(id string) bool {
	packOnce.Do(func() {
		packIDs = map[string]bool{}
		pack, err := rules.Core()
		if err != nil {
			return
		}
		for k := range pack {
			packIDs[k] = true
		}
	})
	return packIDs[id]
}

// Printer writes text output lines. Every line is encode.Text(secrets.Redact(indent+lead+body)),
// as writeOne prints (A8); with Color, SGR is added after encoding, only around a lead from the
// closed set at its own indent with its own style (or a pack rule ID in Bold at two spaces), and
// only when the encoded line starts with the indent and that lead. The plain output is the
// coloured output with the SGR pairs removed. Printer never colours stderr: the stderr labels
// follow cli#109 D1 and D3 and are painted by cmd/fastassert, not by Printer.
//
// With a Spacer, the output is a run of sections, one blank line between them (B19, cli#109):
// Section opens a new one. Copies of a Printer share its Spacer. With none, Section does nothing
// and no blank line is printed.
type Printer struct {
	W      io.Writer
	Color  bool
	Spacer *Spacer
}

// Spacer tracks the section breaks of one output stream: a blank line is printed before the
// first line or block after Section, and only when something was printed before it, so the
// output never has a leading, doubled or trailing blank line.
type Spacer struct{ printed, pending bool }

// Section starts a new section: the next line or block printed is preceded by one blank line
// when anything was printed before it.
func (p Printer) Section() {
	if p.Spacer != nil {
		p.Spacer.pending = true
	}
}

// gap prints the blank line a pending section break owes, and records that a line follows.
func (p Printer) gap() {
	s := p.Spacer
	if s == nil {
		return
	}
	if s.pending && s.printed {
		_, _ = io.WriteString(p.W, "\n")
	}
	s.printed, s.pending = true, false
}

// Block writes b, lines already redacted and encoded by their writer (audit's write summary),
// as Line would space it; an empty b prints nothing and settles no section break.
func (p Printer) Block(b []byte) {
	if len(b) == 0 {
		return
	}
	p.gap()
	_, _ = p.W.Write(b)
}

// Line prints lead+body as one line, painting lead when colour is on and the rules above allow.
func (p Printer) Line(lead string, s Style, body string) { p.Indented("", lead, s, body) }

// Indented prints indent+lead+body as one line. With colour on, lead is painted when it is in
// the closed set (leads) with this indent and style s, or s is Bold, indent is two spaces and lead
// a pack rule ID (packID), and the encoded line starts with indent+lead followed by ':', a space
// or its end.
func (p Printer) Indented(indent, lead string, s Style, body string) {
	p.write(leads, indent, lead, s, body)
}

// write is Indented with the closed set passed in (a test seam: tests add a lead to a copy, never
// to leads itself).
func (p Printer) write(set map[string]leadAt, indent, lead string, s Style, body string) {
	out := encode.Text(secrets.Redact(indent + lead + body))
	own, ok := set[lead]
	closed := ok && own.indent == indent && own.style == s
	// packID loads the embedded packs, so it is asked only when the line may be painted.
	rule := p.Color && s == Bold && indent == ruleIndent && packID(lead)
	// HasPrefix is defensive: no current secret pattern or encoding changes a closed-set lead.
	if p.Color && lead != "" && s != Plain && (closed || rule) && strings.HasPrefix(out, indent+lead) {
		n := len(indent) + len(lead)
		if len(out) == n || out[n] == ':' || out[n] == ' ' {
			out = indent + sgrOn[s] + lead + sgrOff + out[n:]
		}
	}
	p.gap()
	_, _ = io.WriteString(p.W, out+"\n")
}

// SeverityStyle is the style of a severity's section heading; Plain for an unknown severity.
func SeverityStyle(s rules.Severity) Style {
	switch s {
	case rules.Critical:
		return BoldRed
	case rules.High:
		return Red
	case rules.Medium:
		return Yellow
	case rules.Low:
		return Blue
	case rules.Info:
		return Dim
	}
	return Plain
}

// Display bounds: a name longer than maxKey bytes is quoted (never cut), a collapsed location
// shows at most maxNames parameter names, a changed entry at most maxFields field names, and a
// change block at most maxChangeLines change lines without --all.
const (
	maxKey         = 128
	maxNames       = 8
	maxFields      = 8
	maxChangeLines = 20
)

// displayKey prints a server name bare when it cannot be mistaken for our own text, else
// strconv.QuoteToASCII of it: when it is empty, longer than maxKey bytes, starts with "fix:" or
// "and " (our fix and cut lines), ends with ':' (a bare one breaks a YAML suppression location),
// or holds a space, '.', ')', '[', ']', '"', a control byte or any non-ASCII byte (so '›' and
// invalid UTF-8 too). The pointer escapes ~0, ~1 and %XX stay bare, as does a ':' inside the
// name. Callers redact s first (secrets.Redact).
func displayKey(s string) string {
	if s == "" || len(s) > maxKey || strings.HasPrefix(s, "fix:") || strings.HasPrefix(s, "and ") ||
		strings.HasSuffix(s, ":") {
		return strconv.QuoteToASCII(s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f || strings.IndexByte(` .)[]"`, c) >= 0 {
			return strconv.QuoteToASCII(s)
		}
	}
	return s
}

// displayScope prints a scope (role[@view], redacted first) as displayKey prints a name: it splits
// once on '@' and shows the role and the view each through displayKey, so a ValidID role@view
// stays bare.
func displayScope(s string) string {
	role, view, ok := strings.Cut(s, "@")
	if !ok {
		return displayKey(role)
	}
	return displayKey(role) + "@" + displayKey(view)
}

// locParts is a finding pointer read for display: scope is its head (role[@view]); entry
// reports whether it names a tool, prompt or resource; loc is the entry, collapsed to
// "<entry> › <names>" along an inputSchema properties chain, or for a location with no entry the
// scope itself ("r", "r › *"); full reports that the pointer must print too.
type locParts struct {
	scope, loc  string
	entry, full bool
}

// parseLoc reads a pointer redacted first, in one pass. Shapes: role[@view], role/*, role#…,
// role/<tool>, role/tools/<key>, role/prompts/<key>, role/resources/<key>, each entry with an
// optional #… tail.
func parseLoc(pointer string) locParts {
	p := secrets.Redact(pointer)
	head, tail, hasTail := strings.Cut(p, "#")
	rawScope, rest, hasEntry := strings.Cut(head, "/")
	scope := displayScope(rawScope)
	switch {
	case !hasEntry:
		return locParts{scope: scope, loc: scope, full: hasTail}
	case rest == "*":
		return locParts{scope: scope, loc: scope + " › *", full: hasTail}
	}
	lp := locParts{scope: scope, entry: true, full: hasTail}
	switch kind, key, ok := strings.Cut(rest, "/"); {
	case !ok:
		lp.loc = displayKey(rest)
	case kind == "tools":
		lp.loc = displayKey(key)
	case kind == "prompts":
		lp.loc = "prompt " + displayKey(key)
	case kind == "resources":
		lp.loc = "resource " + displayKey(key)
	default: // no rule writes this shape; show it whole
		lp.loc, lp.full = displayKey(rest), true
	}
	if hasTail {
		if names, ok := collapse(tail); ok {
			lp.full = false
			if names != "" {
				lp.loc += " › " + names
			}
		}
	}
	return lp
}

// collapse reads a tail that is exactly /inputSchema(/properties/<name>)* and returns its names
// joined with '.', at most maxNames of them and then '…'; ok is false for any other tail. It is
// linear in the tail and keeps only the names it shows.
func collapse(tail string) (string, bool) {
	rest, ok := strings.CutPrefix(tail, "/inputSchema")
	if !ok {
		return "", false
	}
	var b strings.Builder
	n := 0
	for rest != "" {
		if rest, ok = strings.CutPrefix(rest, "/properties/"); !ok {
			return "", false
		}
		name := rest
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			name = rest[:i]
		}
		rest = rest[len(name):]
		switch {
		case n < maxNames:
			if n > 0 {
				b.WriteByte('.')
			}
			b.WriteString(displayKey(name))
		case n == maxNames:
			b.WriteString(".…")
		}
		n++
	}
	return b.String(), true
}

// multiScope reports whether the findings' locations with an entry span more than one scope;
// pass the whole finding set, before folding. A location with no entry (role[@view], role/*,
// role#…) never counts. It reads the raw head, not parseLoc: redacting every pointer of every
// folded finding only to compare heads cost seconds on a large surface. The answer equals
// parseLoc's except when two different secret-shaped roles redact to the same marker; then the
// prefix is shown, which is harmless (lock refuses such roles). TestMultiScopeMatchesParseLoc pins it.
func multiScope(fs []Finding) bool {
	first, seen := "", false
	for _, f := range fs {
		head, _, _ := strings.Cut(f.Location.Pointer, "#")
		scope, rest, hasEntry := strings.Cut(head, "/")
		if !hasEntry || rest == "*" {
			continue
		}
		if !seen {
			first, seen = scope, true
		} else if scope != first {
			return true
		}
	}
	return false
}

// findingLoc is f's <loc>, with the scope prefix "<role>[@view] › " on a location with an entry
// when multi is set, the view is not the default, or the rule is MCP02.roles.*; and whether its
// pointer must print.
func findingLoc(f Finding, multi bool) (string, bool) {
	lp := parseLoc(f.Location.Pointer)
	if lp.entry && (multi || strings.Contains(lp.scope, "@") || strings.HasPrefix(f.ID, "MCP02.roles.")) {
		return lp.scope + " › " + lp.loc, lp.full
	}
	return lp.loc, lp.full
}

// locationLines renders one rule group (after the cut), in order, as location lines:
// "    <loc>[  [<detail>]]  <file>[:<line>][  <ptr>][  [suppressed]][  [overridden]]". The pointer prints, once,
// with all, for a tail that does not collapse, or when two findings of the group render the
// same <loc> (item 10); it is redacted and quoted as displayKey would quote it. multi is
// multiScope of the whole finding set.
func locationLines(group []Finding, multi, all bool) []string {
	locs := make([]string, len(group))
	fulls := make([]bool, len(group))
	seen := make(map[string]int, len(group))
	for i, f := range group {
		locs[i], fulls[i] = findingLoc(f, multi)
		seen[locs[i]]++
	}
	out := make([]string, len(group))
	for i, f := range group {
		var b strings.Builder
		b.WriteString("    " + locs[i])
		if f.Detail != "" {
			b.WriteString("  [" + f.Detail + "]")
		}
		b.WriteString("  " + f.Location.File)
		if f.Location.Line > 0 {
			b.WriteString(":" + strconv.Itoa(f.Location.Line))
		}
		if all || fulls[i] || seen[locs[i]] > 1 {
			b.WriteString("  " + displayKey(secrets.Redact(f.Location.Pointer)))
		}
		if f.Suppressed {
			b.WriteString("  [suppressed]")
		}
		if f.Overridden {
			b.WriteString("  [overridden]")
		}
		out[i] = b.String()
	}
	return out
}

// shownKey is a server name as a change line prints it: redacted, then displayKey.
func shownKey(s string) string { return displayKey(secrets.Redact(s)) }

// changeBucket orders a scope's lines: changed, added, removed, evidence added, evidence
// removed. -1 is a change with no entry (role, roles, method, server).
func changeBucket(kind string) int {
	switch kind {
	case "evidence-added":
		return 3
	case "evidence-removed":
		return 4
	}
	label, verb, _ := strings.Cut(kind, "-")
	if label != "tool" && label != "prompt" && label != "resource" {
		return -1
	}
	switch verb {
	case "changed":
		return 0
	case "added":
		return 1
	case "removed":
		return 2
	}
	return -1
}

// evidenceOf is the surface.Evidence an evidence change holds (Old for removed, New for added).
func evidenceOf(c lock.Change) (surface.Evidence, bool) {
	for _, v := range []any{c.Old, c.New} {
		if ev, ok := v.(surface.Evidence); ok {
			return ev, true
		}
	}
	return surface.Evidence{}, false
}

// changeLine is the text of one change line, without its tag. An evidence change with no key
// (SURFACE.pagination-unbounded) names its listing kind and the rule instead.
func changeLine(c lock.Change) string {
	entry := shownKey(c.Key)
	if b := changeBucket(c.Kind); (b == 3 || b == 4) && c.Key == "" {
		if ev, ok := evidenceOf(c); ok && ev.RuleID == surface.RulePaginationUnbounded {
			entry = shownKey(ev.Kind) + " (pagination-unbounded)"
		}
	}
	if label, _, _ := strings.Cut(c.Kind, "-"); label == "prompt" || label == "resource" {
		entry = label + " " + entry
	}
	switch changeBucket(c.Kind) {
	case 0:
		s := "    changed " + entry
		if len(c.Fields) > 0 {
			fs := make([]string, 0, min(len(c.Fields), maxFields))
			for _, f := range c.Fields[:min(len(c.Fields), maxFields)] {
				fs = append(fs, shownKey(f))
			}
			s += ": " + strings.Join(fs, ", ")
			if n := len(c.Fields) - maxFields; n > 0 {
				s += ", +" + strconv.Itoa(n) + " more"
			}
		}
		return s
	case 1:
		return "    added " + entry
	case 2:
		return "    removed " + entry
	case 3:
		return "    evidence added " + entry
	case 4:
		return "    evidence removed " + entry
	}
	switch c.Kind {
	case "role-added":
		return "  role added " + shownKey(c.Role)
	case "role-removed":
		return "  role removed " + shownKey(c.Role)
	case "roles-reordered":
		return "  roles reordered"
	case "method-changed":
		return "  method changed"
	case "server-changed":
		return "  server changed"
	}
	return "  " + shownKey(c.Kind)
}

// WriteChanges prints the changes a verdict names (named indexes cs) as one block: nothing for
// none; else a new section (p.Section): the heading ("changes: <n> fail the gate" when failing, else
// "changes not failing: <n>; fastassert lock --update refreshes them"), the changes with no
// entry in their order, then one group per scope (role[@view]) in order of first appearance: a
// header counting the scope's changes, then its changed, added, removed, evidence added and
// evidence removed lines. A named class (cosmetic, volatile) tags its line. Scopes, keys and
// field names are redacted, then displayKey'd (a scope by displayScope, before grouping). Without
// all, at most maxChangeLines change lines print, then "and <n> more changes"; a scope with no
// line left gets no header.
//
// In the failing block, a change lock.WhitespaceOnly labels is tagged "(whitespace only)" and
// counted in the heading; it prints after the scope's other changed lines, and the cap goes to
// untagged lines first, then to tagged ones with what is left, so no real change is hidden
// behind a whitespace-only one (B24, cli#126).
func WriteChanges(p Printer, cs []lock.Change, named []lock.NamedChange, failing bool, all bool) {
	type item struct {
		c      lock.Change
		class  string
		tagged bool
	}
	type group struct {
		scope   string
		buckets [5][]item
	}
	var ws []bool
	if failing {
		ws = lock.WhitespaceOnly(cs)
	}
	var bare []item
	var groups []*group
	byScope := map[string]*group{}
	total, tagged := 0, 0
	for _, n := range named {
		if n.Index < 0 || n.Index >= len(cs) {
			continue
		}
		it := item{c: cs[n.Index], class: n.Class, tagged: ws != nil && n.Class == "" && ws[n.Index]}
		total++
		if it.tagged {
			tagged++
		}
		b := changeBucket(it.c.Kind)
		if b < 0 {
			bare = append(bare, it)
			continue
		}
		// Grouped by the scope as it prints, redacted first, so two scopes that redact alike
		// share one header.
		s := displayScope(secrets.Redact(rules.Scoped(it.c.Role, it.c.View)))
		g := byScope[s]
		if g == nil {
			g = &group{scope: s}
			byScope[s] = g
			groups = append(groups, g)
		}
		g.buckets[b] = append(g.buckets[b], it)
	}
	if total == 0 {
		return
	}
	for _, g := range groups { // a scope's whitespace-only lines after its other changed lines
		slices.SortStableFunc(g.buckets[0], func(a, b item) int { return cmpBool(a.tagged, b.tagged) })
	}
	// Allot the cap: untagged items in print order first, then tagged ones.
	allotted := map[*item]bool{}
	for _, wantTagged := range []bool{false, true} {
		visit := func(it *item) {
			if it.tagged == wantTagged && (all || len(allotted) < maxChangeLines) {
				allotted[it] = true
			}
		}
		for i := range bare {
			visit(&bare[i])
		}
		for _, g := range groups {
			for b := range g.buckets {
				for i := range g.buckets[b] {
					visit(&g.buckets[b][i])
				}
			}
		}
	}
	p.Section()
	if failing {
		head := ": " + strconv.Itoa(total) + " fail the gate"
		if tagged > 0 {
			head += " (" + strconv.Itoa(tagged) + " whitespace only)"
		}
		p.Line("changes", Bold, head)
	} else {
		p.Line("", Plain, "changes not failing: "+strconv.Itoa(total)+"; fastassert lock --update refreshes them")
	}
	emit := func(it item) {
		s := changeLine(it.c)
		switch {
		case it.class != "":
			s += " (" + it.class + ")"
		case it.tagged:
			s += " (whitespace only)"
		}
		p.Line("", Plain, s)
	}
	for i := range bare {
		if allotted[&bare[i]] {
			emit(bare[i])
		}
	}
	for _, g := range groups {
		shown := false
		for b := range g.buckets {
			for i := range g.buckets[b] {
				shown = shown || allotted[&g.buckets[b][i]]
			}
		}
		if !shown {
			continue
		}
		var parts []string
		for i, word := range [...]string{"changed", "added", "removed"} {
			if n := len(g.buckets[i]); n > 0 {
				parts = append(parts, strconv.Itoa(n)+" "+word)
			}
		}
		if n := len(g.buckets[3]) + len(g.buckets[4]); n > 0 {
			parts = append(parts, strconv.Itoa(n)+" evidence")
		}
		p.Line("", Plain, "  "+g.scope+": "+strings.Join(parts, ", "))
		for b := range g.buckets {
			for i := range g.buckets[b] {
				if allotted[&g.buckets[b][i]] {
					emit(g.buckets[b][i])
				}
			}
		}
	}
	if len(allotted) < total {
		p.Line("", Plain, "  and "+strconv.Itoa(total-len(allotted))+" more changes; --all lists them")
	}
}

// cmpBool orders false before true.
func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}
