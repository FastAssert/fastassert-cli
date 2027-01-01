package poisonrule

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/report"
	"github.com/FastAssert/fastassert-cli/internal/rules"
	"github.com/FastAssert/fastassert-cli/internal/secrets"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// The rule IDs this package runs.
const (
	HiddenUnicode        = "MCP03.poison.hidden-unicode"
	HiddenMarkup         = "MCP03.poison.hidden-markup"
	EncodedRun           = "MCP03.poison.encoded-run"
	SensitivePath        = "MCP03.poison.sensitive-path"
	ToolNameInvalid      = surface.RuleToolNameInvalid
	DescriptionTruncated = surface.RuleDescriptionTruncated
	// KnownToken is the secrets family's one rule (cli#19). It reads the marker redaction leaves,
	// in the strings this package already walks.
	KnownToken = "MCP01.secrets.known-token" //nolint:gosec // G101: a rule ID, not a credential
)

// textRules are the rules read from strings, in the order a capped entry reports them.
var textRules = []string{KnownToken, HiddenUnicode, HiddenMarkup, SensitivePath, EncodedRun}

// Bounds on what is emitted, as in the schema family: a small surface cannot amplify into a huge
// report, and a capped rule keeps its highest severity.
const (
	maxPerEntry  = 64
	maxFindings  = 32_768
	detailCapped = "findings-capped"
)

// escKey escapes an entry key for the location: % first, then ~, then / and #, so a resource URI
// holding / or # gives one unambiguous location that the config accepts.
func escKey(k string) string { return keyEscaper.Replace(k) }

// escToken escapes one RFC 6901 reference token.
func escToken(k string) string { return tokenEscaper.Replace(k) }

// Built once (cli#46): a Replacer per call cost an allocation per string of the surface.
var (
	keyEscaper   = strings.NewReplacer("%", "%25", "~", "~0", "/", "~1", "#", "%23")
	tokenEscaper = strings.NewReplacer("~", "~0", "/", "~1")
)

// entryBase is the location of an entry: role[@view]/<key> for a tool (as the schema family),
// role[@view]/<kind>/<key> for prompts and resources.
func entryBase(role, view, kind, key string) string {
	if kind == "tools" {
		return rules.Scoped(role, view) + "/" + escKey(key)
	}
	return rules.Scoped(role, view) + "/" + kind + "/" + escKey(key)
}

// Check runs the family's rules over every string of every entry in the run (R21: descriptions
// at every depth, titles, defaults, examples, enums, $defs, annotations, prompt arguments) and
// over the run's evidence. Hidden Unicode is also read in object keys. The entry copies of role
// and view are identity and are not read. Rules are not resolved against each other: they are
// different facts about one string, and suppressions apply after Check.
//
// Output is bounded per (role, view): every finding, including findings-capped and evidence
// findings, draws from one allowance of maxFindings, and a long pointer draws one unit per KiB,
// so the findings of a 32 MiB surface hold a bounded amount of memory. Past the allowance each
// rule gives one findings-capped finding at role[@view]/*, at the highest severity dropped.
func Check(in rules.Input, p rules.Pack) ([]report.Finding, error) {
	rs := map[string]rules.Rule{}
	for _, id := range allRules {
		r, ok := p[id]
		if !ok {
			return nil, fmt.Errorf("rule pack lacks %s", id)
		}
		rs[id] = r
	}
	if in.Run == nil {
		return nil, nil
	}
	paths := rs[SensitivePath].Params["paths"]
	var out []report.Finding
	off := in.Off()
	for _, f := range in.Run.Files {
		if f == nil || in.Scope != nil && !slices.Contains(in.Scope, f.Role) {
			continue
		}
		fc := &fileCheck{rs: rs, off: off, left: maxFindings, dropped: map[string]rules.Severity{}}
		for _, k := range [...]struct {
			kind    string
			entries []any
		}{{"tools", f.Tools}, {"prompts", f.Prompts}, {"resources", f.Resources}} {
			entryLine := func(string) int { return 0 }
			if in.Lock != nil {
				entryLine = in.Lock.EntryLines(k.kind, f.Role, f.View)
			}
			for _, raw := range k.entries {
				m, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				key := lock.EntryKey(k.kind, m)
				ec := &entryCheck{file: fc, paths: paths, base: entryBase(f.Role, f.View, k.kind, key),
					line:  rules.LineOr(in.Lock, f.Role, func(*lock.Lock) int { return entryLine(key) }),
					count: map[string]int{}, dropped: map[string]rules.Severity{}}
				if k.kind == "tools" {
					ec.tool = key
				}
				ec.walk(m, true)
				ec.done()
				out = append(out, ec.out...)
			}
		}
		seen := map[string]bool{} // Build's and redaction's records for one cut give one finding
		for _, e := range f.Evidence {
			if e.RuleID != ToolNameInvalid && e.RuleID != DescriptionTruncated || seen[e.RuleID+"\x00"+e.Kind+"\x00"+e.Key] {
				continue
			}
			seen[e.RuleID+"\x00"+e.Kind+"\x00"+e.Key] = true
			if !fc.charge(e.RuleID, rs[e.RuleID].Severity, 1) {
				continue
			}
			line := rules.LineOr(in.Lock, f.Role, func(l *lock.Lock) int { return l.EvidenceLine(f.Role, f.View, e) })
			if e.RuleID == ToolNameInvalid {
				ptr := rules.Scoped(f.Role, f.View) + "/" + e.Kind + "/" + escKey(e.Key)
				out = append(out, report.FromRule(rs[ToolNameInvalid], report.Loc(line, ptr), ""))
				continue
			}
			tool := ""
			if e.Kind == "tools" {
				tool = e.Key
			}
			ptr := entryBase(f.Role, f.View, e.Kind, e.Key) + "#/description"
			out = append(out, report.FromRule(rs[DescriptionTruncated], report.Loc(line, ptr), tool))
		}
		for _, id := range allRules {
			if sev, ok := fc.dropped[id]; ok {
				line := rules.LineOr(in.Lock, f.Role, func(*lock.Lock) int { return 0 }) // the role's line
				f := report.FromRule(rs[id], report.Loc(line, rules.Scoped(f.Role, f.View)+"/*"), "")
				f.Severity, f.Detail = sev, detailCapped
				out = append(out, f)
			}
		}
	}
	return out, nil
}

// allRules is every rule this package runs, in report order for capped findings.
var allRules = []string{KnownToken, HiddenUnicode, HiddenMarkup, SensitivePath, EncodedRun, ToolNameInvalid, DescriptionTruncated}

// fileCheck is the (role, view) allowance shared by every entry and the evidence of one file.
type fileCheck struct {
	rs      map[string]rules.Rule
	off     map[string]bool // rules an override turns off: emit skips them (cli#117)
	left    int
	dropped map[string]rules.Severity // rule -> highest severity dropped once the allowance ran out
}

// charge takes cost units of the allowance, or records the drop.
func (fc *fileCheck) charge(id string, sev rules.Severity, cost int) bool {
	if fc.left < cost {
		if d, ok := fc.dropped[id]; !ok || sev > d {
			fc.dropped[id] = sev
		}
		return false
	}
	fc.left -= cost
	return true
}

type entryCheck struct {
	file       *fileCheck
	paths      []string
	base, tool string
	line       int
	path       []string                  // escaped RFC 6901 tokens of the current position; joined only on emit
	pathLen    int                       // bytes of "/" + token over path
	count      map[string]int            // findings per rule in this entry
	dropped    map[string]rules.Severity // rule -> highest severity dropped by the entry cap
	out        []report.Finding
}

func (ec *entryCheck) push(tok string) {
	tok = escToken(tok)
	ec.path = append(ec.path, tok)
	ec.pathLen += 1 + len(tok)
}

func (ec *entryCheck) pop() {
	ec.pathLen -= 1 + len(ec.path[len(ec.path)-1])
	ec.path = ec.path[:len(ec.path)-1]
}

// walk reads every string value, and every object key for hidden Unicode. Keys are visited in
// sorted order so the capped set is deterministic. A key and its string value share a pointer:
// for hidden Unicode the more serious of the two is reported once.
func (ec *entryCheck) walk(v any, top bool) {
	switch t := v.(type) {
	case string:
		if d, sev, ok := hiddenUnicode(t); ok {
			ec.emit(HiddenUnicode, sev, d)
		}
		ec.text(t)
	case []any:
		for i, e := range t {
			switch e.(type) {
			case string, []any, map[string]any:
			default:
				continue // numbers, booleans and null hold no text
			}
			ec.push(strconv.Itoa(i))
			ec.walk(e, false)
			ec.pop()
		}
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if top && (k == "role" || k == "view") {
				continue
			}
			ec.push(k)
			kd, ksev, kok := hiddenUnicode(k)
			if str, isStr := t[k].(string); isStr {
				vd, vsev, vok := hiddenUnicode(str)
				if vok && (!kok || vsev > ksev) {
					kd, ksev, kok = vd, vsev, true
				}
				if kok {
					ec.emit(HiddenUnicode, ksev, kd)
				}
				ec.text(str)
			} else {
				if kok {
					ec.emit(HiddenUnicode, ksev, kd)
				}
				ec.walk(t[k], false)
			}
			ec.pop()
		}
	}
}

// text runs the rules other than hidden Unicode on one string value.
func (ec *entryCheck) text(s string) {
	if secrets.HoldsMarker(s) {
		ec.emit(KnownToken, ec.file.rs[KnownToken].Severity, "")
	}
	if d, ok := hiddenMarkup(s); ok {
		ec.emit(HiddenMarkup, ec.file.rs[HiddenMarkup].Severity, d)
	}
	if sensitivePath(s, ec.paths) {
		ec.emit(SensitivePath, ec.file.rs[SensitivePath].Severity, "")
	}
	if ec.svgIcon(s) {
		return
	}
	if d, ok := encodedRun(s); ok {
		ec.emit(EncodedRun, ec.file.rs[EncodedRun].Severity, d)
	}
}

// svgIcon reports that s is one of the entry's own icons (icons/<n>/src) as a base64 SVG data URI
// and nothing else. SVG is text, so its base64 always decodes to text (cli#21); the SVG itself is
// not read (SCHEMA.md).
func (ec *entryCheck) svgIcon(s string) bool {
	return len(ec.path) == 3 && ec.path[0] == "icons" && ec.path[2] == "src" && svgDataURI.MatchString(s)
}

var svgDataURI = regexp.MustCompile(`^data:image/svg\+xml;base64,[A-Za-z0-9+/]*={0,2}$`)

// emit records a finding at the current pointer within the entry cap and the file allowance.
// The pointer string is built only for a finding that is kept.
func (ec *entryCheck) emit(id string, sev rules.Severity, detail string) {
	if ec.file.off[id] {
		return
	}
	if ec.count[id] >= maxPerEntry {
		if d, ok := ec.dropped[id]; !ok || sev > d {
			ec.dropped[id] = sev
		}
		return
	}
	if !ec.file.charge(id, sev, 1+(len(ec.base)+ec.pathLen)/1024) {
		return
	}
	ec.count[id]++
	ptr := ec.base + "#"
	if len(ec.path) > 0 {
		ptr += "/" + strings.Join(ec.path, "/")
	}
	f := report.FromRule(ec.file.rs[id], report.Loc(ec.line, ptr), ec.tool)
	f.Severity, f.Detail = sev, detail
	ec.out = append(ec.out, f)
}

// done adds one findings-capped finding at the entry per rule the entry cap dropped; it draws
// from the file allowance like any finding.
func (ec *entryCheck) done() {
	for _, id := range textRules {
		sev, ok := ec.dropped[id]
		if !ok || !ec.file.charge(id, sev, 1) {
			continue
		}
		f := report.FromRule(ec.file.rs[id], report.Loc(ec.line, ec.base), ec.tool)
		f.Severity, f.Detail = sev, detailCapped
		ec.out = append(ec.out, f)
	}
}
