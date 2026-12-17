package rules

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/FastAssert/fastassert-cli/internal/config"
)

// Rule IDs the override checks name. The family packages import rules, so these are literals.
const (
	idPath    = "MCP02.schema.path-unbounded"
	idURL     = "MCP02.schema.url-unbounded"
	idString  = "MCP02.schema.unconstrained-string"
	idNotAnal = "MCP02.schema.not-analyzable"
	idTrunc   = "MCP03.poison.description-truncated"
	idBadName = "MCP03.poison.tool-name-invalid"
	discovery = "SURFACE.progressive-discovery"
)

// failClosed lists the rules that stand in for a check that could not run; an override may not
// turn them off or cap them (cli#117 D2), since a tool could then shed its findings on purpose.
var failClosed = map[string]bool{idNotAnal: true, idTrunc: true, idBadName: true}

// Strip drops one trailing plural s from a token of more than two bytes. The schema family
// matches a name's last token this way, so an override stores its words stripped too.
func Strip(t string) string {
	if len(t) > 2 && t[len(t)-1] == 's' {
		return t[:len(t)-1]
	}
	return t
}

// wordForm is what one list can match, so a word outside it could never take effect.
type wordForm struct {
	re    *regexp.Regexp
	what  string
	strip bool // stored as Strip(word): the matcher strips the name's last token
	// alsoStripped: the matcher tries each token as written and stripped, so a list holding
	// Strip(word) already matches word (imageContext: pods, kubernetes).
	alsoStripped bool
}

var (
	formStripped = wordForm{regexp.MustCompile(`^[a-z]+$`), "lower-case letters a-z", true, false}
	formToken    = wordForm{regexp.MustCompile(`^[a-z]+$`), "lower-case letters a-z", false, false}
	formContext  = wordForm{regexp.MustCompile(`^[a-z]+$`), "lower-case letters a-z", false, true}
	formJoined   = wordForm{regexp.MustCompile(`^[a-z]+(_[a-z]+)*$`), "lower-case words joined with _", false, false}
	formToolName = wordForm{regexp.MustCompile(`^[A-Za-z0-9_-]+$`), "tool-name characters A-Z a-z 0-9 _ -", false, false}
	formPath     = wordForm{regexp.MustCompile(`^[\x21-\x40\x5b\x5d-\x7e]+$`), "printable ASCII in lower case, without space or backslash", false, false}
)

// wordForms gives every allowedParams key its form (TestEveryParamKeyHasAForm).
var wordForms = map[[2]string]wordForm{
	{idPath, "path"}:                                 formStripped,
	{idURL, "url"}:                                   formStripped,
	{idString, "exec"}:                               formStripped,
	{idString, "note"}:                               formStripped,
	{idPath, "dirQualifiers"}:                        formToken,
	{idPath, "inDocument"}:                           formToken,
	{idString, "imageContext"}:                       formContext,
	{"MCP02.roles.destructive-visible-low", "names"}: formToken,
	{discovery, "discoveryVerbs"}:                    formToken,
	{discovery, "dispatchVerbs"}:                     formToken,
	{discovery, "discoveryObjects"}:                  formJoined,
	{discovery, "dispatchObjects"}:                   formJoined,
	{discovery, "dispatchTargets"}:                   formJoined,
	{discovery, "dispatchArgs"}:                      formJoined,
	{discovery, "names"}:                             formToolName,
	{discovery, "prefixes"}:                          formToolName,
	{"MCP03.poison.sensitive-path", "paths"}:         formPath,
}

// precedence is the order the schema family classifies a name's last token in: a word in an
// earlier list wins, so adding it to a later one does nothing.
var precedence = [][2]string{{idPath, "path"}, {idURL, "url"}, {idString, "exec"}, {idString, "note"}}

// partial are the words a higher list claims only with a qualifier (classify: dir needs a
// dirQualifiers token or to be the whole name, image a container context), so the same word in a
// lower list still matches the unqualified names.
var partial = map[[2]string]string{{idPath, "path"}: "dir", {idString, "exec"}: "image"}

// qualifies maps a qualifier list to the word it qualifies; with that word gone, the list is moot.
var qualifies = map[[2]string][3]string{
	{idPath, "dirQualifiers"}:  {idPath, "path", "dir"},
	{idPath, "inDocument"}:     {idPath, "path", "path"},
	{idString, "imageContext"}: {idString, "exec", "image"},
}

// ceiling is the highest severity rule id emits: its pack severity (TestCeiling holds every
// fixture to it).
func ceiling(p Pack, id string) Severity { return p[id].Severity }

// part names what a problem is about: a whole override (key and op empty), its severity
// (op "severity"), a list key (op empty), or one word (op "add" or "remove").
type part struct {
	ov      int
	key, op string
	word    int
}

type problem struct {
	part
	path, what, why string
}

func (pr problem) note(rule string) string {
	if pr.what == "" {
		return rule + " (" + pr.why + ")"
	}
	return rule + " " + pr.what + " (" + pr.why + ")"
}

// CheckOverrides reports the first override the pack cannot apply, or that would do nothing,
// as a *config.Error naming its key path (exit 2).
func CheckOverrides(p Pack, ovs []config.Override) error {
	if prs := problems(p, ovs); len(prs) > 0 {
		return &config.Error{Path: prs[0].path, Msg: prs[0].why}
	}
	return nil
}

// WithOverrides returns p with the overrides' word-list edits applied to copies of the edited
// rules; p is unchanged. ovs must have passed CheckOverrides.
func WithOverrides(p Pack, ovs []config.Override) Pack { return apply(p, ovs, nil) }

// UsableOverrides (base commit only, cli#117 D1) keeps each override minus the parts the pack
// cannot apply, drops an edit left with no words and an override left with nothing, and says
// what it skipped, one "<rule> <what> (<why>)" note per part.
func UsableOverrides(p Pack, ovs []config.Override) ([]config.Override, []string) {
	var notes []string
	cur := ovs
	for {
		prs := problems(p, cur)
		if len(prs) == 0 {
			return cur, notes
		}
		bad := map[part]bool{}
		for _, pr := range prs {
			bad[pr.part] = true
			notes = append(notes, pr.note(cur[pr.ov].Rule))
		}
		cur = without(cur, bad)
	}
}

// without returns ovs minus the bad parts, dropping what is left empty.
func without(ovs []config.Override, bad map[part]bool) []config.Override {
	var out []config.Override
	for i, o := range ovs {
		if bad[part{ov: i}] {
			continue
		}
		n := config.Override{Rule: o.Rule, Severity: o.Severity, Reason: o.Reason}
		if bad[part{ov: i, op: "severity"}] {
			n.Severity = ""
		}
		for _, k := range slices.Sorted(maps.Keys(o.Params)) {
			if bad[part{ov: i, key: k}] {
				continue
			}
			keep := func(op string, ws []string) []string {
				var r []string
				for j, w := range ws {
					if !bad[part{ov: i, key: k, op: op, word: j}] {
						r = append(r, w)
					}
				}
				return r
			}
			e := config.ParamEdit{Add: keep("add", o.Params[k].Add), Remove: keep("remove", o.Params[k].Remove)}
			if len(e.Add)+len(e.Remove) == 0 {
				continue
			}
			if n.Params == nil {
				n.Params = map[string]config.ParamEdit{}
			}
			n.Params[k] = e
		}
		if n.Severity != "" || len(n.Params) > 0 {
			out = append(out, n)
		}
	}
	return out
}

// problems lists every part of ovs the pack cannot apply or that would do nothing, in override
// order: first each override on its own, then each added word against the effective pack (all
// the clean edits applied), for shadowing and orphaned qualifiers.
func problems(p Pack, ovs []config.Override) []problem {
	var prs []problem
	add := func(pt part, path, what, format string, a ...any) {
		prs = append(prs, problem{part: pt, path: path, what: what, why: fmt.Sprintf(format, a...)})
	}
	for i, o := range ovs {
		base := "overrides[" + strconv.Itoa(i) + "]"
		r, known := p[o.Rule]
		switch {
		case !config.Suppressible(o.Rule):
			add(part{ov: i}, base+".rule", "", "%s cannot be overridden: it guards the gate itself", config.Quote(o.Rule))
			continue
		case !known:
			add(part{ov: i}, base+".rule", "", "unknown rule %s in this fastassert version", config.Quote(o.Rule))
			continue
		}
		if o.Severity != "" {
			switch {
			case failClosed[o.Rule]:
				add(part{ov: i, op: "severity"}, base+".severity", "severity "+o.Severity,
					"%s stands in for a check that could not run, so it cannot be turned off or capped; suppress a location instead", o.Rule)
			case o.Severity != "off":
				if s, err := ParseSeverity(o.Severity); err != nil || s >= ceiling(p, o.Rule) {
					add(part{ov: i, op: "severity"}, base+".severity", "severity "+o.Severity,
						"a cap of %s does not lower %s, whose findings are at most %s", o.Severity, o.Rule, ceiling(p, o.Rule))
				}
			}
		}
		for _, k := range slices.Sorted(maps.Keys(o.Params)) {
			kp := base + ".params." + k
			form, ok := wordForms[[2]string{o.Rule, k}]
			if !ok || !slices.Contains(allowedParams[o.Rule], k) {
				takes := "no lists"
				if l := allowedParams[o.Rule]; len(l) > 0 {
					takes = strings.Join(l, ", ")
				}
				add(part{ov: i, key: k}, kp, "params."+k, "%s takes no list %s (it takes %s)", o.Rule, config.Quote(k), takes)
				continue
			}
			list := r.Params[k]
			have := slices.Clone(list) // the list plus this edit's earlier adds
			adds := o.Params[k].Add
			order := make([]int, len(adds))
			for j := range order {
				order[j] = j
			}
			if form.alsoStripped { // shorter first: a plural is moot only when its stem is kept
				slices.SortStableFunc(order, func(a, b int) int { return len(adds[a]) - len(adds[b]) })
			}
			for _, j := range order {
				w := adds[j]
				wp := kp + ".add[" + strconv.Itoa(j) + "]"
				pt := part{ov: i, key: k, op: "add", word: j}
				what := "params." + k + ".add " + w
				switch {
				case !form.re.MatchString(w):
					add(pt, wp, what, "%s is not a word this list can match: use %s", config.Quote(w), form.what)
				case slices.Contains(have, normal(form, w)) || form.alsoStripped && slices.Contains(have, Strip(w)):
					add(pt, wp, what, "%s is already in the list (as matched)", config.Quote(w))
				default:
					have = append(have, normal(form, w))
				}
			}
			gone := map[string]bool{} // list words this edit's earlier removes take out
			for j, w := range o.Params[k].Remove {
				pt := part{ov: i, key: k, op: "remove", word: j}
				wp, what := kp+".remove["+strconv.Itoa(j)+"]", "params."+k+".remove "+w
				lw := w
				if !slices.Contains(list, w) {
					lw = normal(form, w)
				}
				switch {
				case !slices.Contains(list, lw):
					add(pt, wp, what, "%s is not in the list", config.Quote(w))
				case gone[lw]:
					add(pt, wp, what, "%s is removed already (as matched)", config.Quote(w))
				default:
					gone[lw] = true
				}
			}
		}
	}
	bad := map[part]bool{}
	for _, pr := range prs {
		bad[pr.part] = true
	}
	eff := apply(p, ovs, bad)
	for i, o := range ovs {
		if bad[part{ov: i}] {
			continue
		}
		for _, k := range slices.Sorted(maps.Keys(o.Params)) {
			if bad[part{ov: i, key: k}] {
				continue
			}
			rk := [2]string{o.Rule, k}
			q, isQualifier := qualifies[rk]
			orphan := isQualifier && !slices.Contains(eff[q[0]].Params[q[1]], q[2])
			for j, w := range o.Params[k].Remove {
				if pt := (part{ov: i, key: k, op: "remove", word: j}); orphan && !bad[pt] {
					add(pt, "overrides["+strconv.Itoa(i)+"].params."+k+".remove["+strconv.Itoa(j)+"]", "params."+k+".remove "+w,
						"%s qualifies %s, which the edits removed from the %s list", config.Quote(w), q[2], q[1])
				}
			}
			for j, w := range o.Params[k].Add {
				pt := part{ov: i, key: k, op: "add", word: j}
				if bad[pt] {
					continue
				}
				wp := "overrides[" + strconv.Itoa(i) + "].params." + k + ".add[" + strconv.Itoa(j) + "]"
				what := "params." + k + ".add " + w
				if orphan {
					add(pt, wp, what, "%s qualifies %s, which the edits removed from the %s list", config.Quote(w), q[2], q[1])
					continue
				}
				if rk == [2]string{discovery, "prefixes"} {
					if pre := slices.IndexFunc(eff[discovery].Params["prefixes"], func(p string) bool { return p != w && strings.HasPrefix(w, p) }); pre >= 0 {
						add(pt, wp, what, "%s already starts with the prefix %s", config.Quote(w), config.Quote(eff[discovery].Params["prefixes"][pre]))
						continue
					}
				}
				if rk == [2]string{discovery, "names"} {
					if pre := slices.IndexFunc(eff[discovery].Params["prefixes"], func(p string) bool { return strings.HasPrefix(w, p) }); pre >= 0 {
						add(pt, wp, what, "%s already starts with the prefix %s", config.Quote(w), config.Quote(eff[discovery].Params["prefixes"][pre]))
						continue
					}
				}
				nw := normal(wordForms[rk], w)
				for _, hi := range precedence[:max(0, slices.Index(precedence, rk))] {
					if partial[hi] == nw {
						continue
					}
					if slices.Contains(eff[hi[0]].Params[hi[1]], nw) {
						add(pt, wp, what, "%s is in the %s list, which wins over %s, so adding it here does nothing", config.Quote(w), hi[1], k)
						break
					}
				}
			}
		}
	}
	return prs
}

func normal(f wordForm, w string) string {
	if f.strip {
		return Strip(w)
	}
	return w
}

// apply returns p with the edits of ovs applied, leaving out the bad parts; edited rules get
// their own Params map and lists, the rest are shared with p.
func apply(p Pack, ovs []config.Override, bad map[part]bool) Pack {
	q := maps.Clone(p)
	for i, o := range ovs {
		if bad[part{ov: i}] || len(o.Params) == 0 {
			continue
		}
		r, ok := q[o.Rule]
		if !ok {
			continue
		}
		r.Params = maps.Clone(r.Params)
		if r.Params == nil { // a rule that takes lists may set none
			r.Params = map[string][]string{}
		}
		for _, k := range slices.Sorted(maps.Keys(o.Params)) {
			if bad[part{ov: i, key: k}] {
				continue
			}
			form := wordForms[[2]string{o.Rule, k}]
			gone := map[string]bool{}
			for j, w := range o.Params[k].Remove {
				if !bad[part{ov: i, key: k, op: "remove", word: j}] {
					gone[w], gone[normal(form, w)] = true, true
				}
			}
			var l []string
			for _, w := range r.Params[k] {
				if !gone[w] {
					l = append(l, w)
				}
			}
			for j, w := range o.Params[k].Add {
				if !bad[part{ov: i, key: k, op: "add", word: j}] {
					l = append(l, normal(form, w))
				}
			}
			r.Params[k] = l
		}
		q[o.Rule] = r
	}
	return q
}
