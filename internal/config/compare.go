package config

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
)

// Change is one difference between the base and head configs. It is a contract: the gate hashes
// it, so it carries no JSON tags and its fields never change meaning.
//
// Key is the config key (views.<role> and ci.roleEnv.<role> carry the role). A list add or
// remove is one Change per item with Item set and Old or New holding the item. A scalar change
// has an empty Item. Suppressions use Item = "rule location" and Old/New = the expiry date, or
// "reason changed". ci.roleEnv values appear only as "sha256:<hex>" digests, never in clear.
type Change struct {
	Key, Item, Old, New string
	Loosens             bool
}

// Compare lists every difference between base and head and marks whether it loosens the CI gate.
// A nil side means the defaults. Every difference loosens except the closed list of tightenings
// below, so a key added in a later schema fails closed. The result is sorted by Key, Item, Old,
// New and is empty when the configs are equal.
func Compare(base, head *Config) []Change {
	if base == nil {
		base = defaultConfig()
	}
	if head == nil {
		head = defaultConfig()
	}
	var out []Change

	out = scalar(out, "server", base.Server, head.Server, nil)
	out = scalar(out, "start", base.Start, head.Start, nil)
	out = scalar(out, "ci.build", base.CI.Build, head.CI.Build, nil)
	// Discovery: only going from set to unset tightens (the rule it silences fires again).
	out = scalar(out, "discovery", base.Discovery, head.Discovery, func(o, n string) bool { return n == "" && o != "" })
	out = scalar(out, "ci.failOn", base.CI.FailOn, head.CI.FailOn, lowerRank(failOnRank))
	out = scalar(out, "ci.sarif", base.CI.SARIF, head.CI.SARIF, higherRank(sarifRank))
	out = scalar(out, "ci.requireVerified", strconv.FormatBool(base.CI.RequireVerified),
		strconv.FormatBool(head.CI.RequireVerified), func(o, n string) bool { return o == "false" && n == "true" })

	out = roles(out, base.Roles, head.Roles)
	out = views(out, base.Views, head.Views)
	out = roleEnv(out, base.CI.RoleEnv, head.CI.RoleEnv)

	// Adding to the allow-lists loosens; removing tightens.
	out = items(out, "env", base.Env, head.Env, true, false)
	out = items(out, "ignoreTools", base.IgnoreTools, head.IgnoreTools, true, false)
	out = items(out, "volatileTools", base.VolatileTools, head.VolatileTools, true, false)
	// ci.paths is the reverse: more paths is a wider gate.
	out = items(out, "ci.paths", base.CI.Paths, head.CI.Paths, false, true)
	// Removing the last approver turns strict mode off (P4), so then every removal loosens.
	lastGone := len(base.Approvers) > 0 && len(head.Approvers) == 0
	out = items(out, "approvers", base.Approvers, head.Approvers, true, lastGone)

	out = suppressions(out, base.Suppressions, head.Suppressions)
	out = overrides(out, base.Overrides, head.Overrides)

	slices.SortFunc(out, func(a, b Change) int {
		return cmp.Or(cmp.Compare(a.Key, b.Key), cmp.Compare(a.Item, b.Item),
			cmp.Compare(a.Old, b.Old), cmp.Compare(a.New, b.New))
	})
	return out
}

var (
	failOnRank = rank("info", "low", "medium", "high", "critical")
	sarifRank  = rank("never", "auto", "always")
)

func rank(order ...string) map[string]int {
	m := make(map[string]int, len(order))
	for i, s := range order {
		m[s] = i
	}
	return m
}

// lowerRank reports a tightening when the new value ranks strictly lower; unknown values never do.
func lowerRank(r map[string]int) func(o, n string) bool {
	return func(o, n string) bool {
		ro, ok1 := r[o]
		rn, ok2 := r[n]
		return ok1 && ok2 && rn < ro
	}
}

func higherRank(r map[string]int) func(o, n string) bool {
	return func(o, n string) bool {
		ro, ok1 := r[o]
		rn, ok2 := r[n]
		return ok1 && ok2 && rn > ro
	}
}

// scalar adds a Change when the value differs. tightens (may be nil) names the safe moves.
func scalar(out []Change, key, old, new string, tightens func(o, n string) bool) []Change {
	if old == new {
		return out
	}
	return append(out, Change{Key: key, Old: old, New: new, Loosens: tightens == nil || !tightens(old, new)})
}

// items adds one Change per added or removed item.
func items(out []Change, key string, base, head []string, addLoosens, removeLoosens bool) []Change {
	inBase := toSet(base)
	inHead := toSet(head)
	for _, s := range head {
		if !inBase[s] {
			out = append(out, Change{Key: key, Item: s, New: s, Loosens: addLoosens})
		}
	}
	for _, s := range base {
		if !inHead[s] {
			out = append(out, Change{Key: key, Item: s, Old: s, Loosens: removeLoosens})
		}
	}
	return out
}

func toSet(l []string) map[string]bool {
	m := make(map[string]bool, len(l))
	for _, s := range l {
		m[s] = true
	}
	return m
}

// roles: role order is privilege rank (R14). Adds are tightening; a change in the relative order
// of the roles both sides share is one loosening reorder Change; removing a role always loosens.
func roles(out []Change, base, head []string) []Change {
	if !slices.Equal(onlyIn(base, head), onlyIn(head, base)) {
		out = append(out, Change{Key: "roles", Old: strings.Join(base, ","), New: strings.Join(head, ","), Loosens: true})
	}
	return items(out, "roles", base, head, false, true)
}

// onlyIn returns the items of l that also appear in other, in l's order. Two role lists keep
// their relative order exactly when this is equal both ways.
func onlyIn(l, other []string) []string {
	in := toSet(other)
	var r []string
	for _, s := range l {
		if in[s] {
			r = append(r, s)
		}
	}
	return r
}

// views: adding a view to a base that already declares views tightens; removing one loosens.
// The first views entry silences SURFACE.progressive-discovery (R15), so it loosens.
func views(out []Change, base, head map[string][]string) []Change {
	declared := len(base) > 0
	if !declared && len(head) > 0 {
		out = append(out, Change{Key: "views", New: "declared", Loosens: true})
	}
	for role, hv := range head {
		out = items(out, "views."+role, base[role], hv, !declared, true)
	}
	for role, bv := range base {
		if _, ok := head[role]; !ok {
			out = items(out, "views."+role, bv, nil, false, true)
		}
	}
	return out
}

// roleEnv: any change loosens. Only digests of the values are recorded, never the values (H3).
func roleEnv(out []Change, base, head map[string]map[string]string) []Change {
	for role, hv := range head {
		out = envChanges(out, role, base[role], hv)
	}
	for role, bv := range base {
		if _, ok := head[role]; !ok {
			out = envChanges(out, role, bv, nil)
		}
	}
	return out
}

func envChanges(out []Change, role string, base, head map[string]string) []Change {
	key := "ci.roleEnv." + role
	for name, hv := range head {
		bv, ok := base[name]
		if ok && bv == hv {
			continue
		}
		c := Change{Key: key, Item: name, New: digest(hv), Loosens: true}
		if ok {
			c.Old = digest(bv)
		}
		out = append(out, c)
	}
	for name, bv := range base {
		if _, ok := head[name]; !ok {
			out = append(out, Change{Key: key, Item: name, Old: digest(bv), Loosens: true})
		}
	}
	return out
}

func digest(v string) string {
	h := sha256.Sum256([]byte(v))
	return "sha256:" + hex.EncodeToString(h[:])
}

// suppressions are keyed by (rule, location). Adding one loosens, removing one tightens, any
// change of expiry loosens, and a reason-only change is neutral.
func suppressions(out []Change, base, head []Suppression) []Change {
	const day = "2006-01-02"
	key := func(s Suppression) string { return s.Rule + " " + s.Location }
	inBase := make(map[string]Suppression, len(base))
	for _, s := range base {
		inBase[key(s)] = s
	}
	inHead := make(map[string]bool, len(head))
	for _, h := range head {
		k := key(h)
		inHead[k] = true
		b, ok := inBase[k]
		switch {
		case !ok:
			out = append(out, Change{Key: "suppressions", Item: k, New: h.Expires.Format(day), Loosens: true})
		case !b.Expires.Equal(h.Expires):
			out = append(out, Change{Key: "suppressions", Item: k, Old: b.Expires.Format(day), New: h.Expires.Format(day), Loosens: true})
		case b.Reason != h.Reason:
			out = append(out, Change{Key: "suppressions", Item: k, New: "reason changed"})
		}
	}
	for _, b := range base {
		if k := key(b); !inHead[k] {
			out = append(out, Change{Key: "suppressions", Item: k, Old: b.Expires.Format(day)})
		}
	}
	return out
}

// overrideRank orders override severities for Compare: a cap that ranks higher lowers fewer
// findings; "" (no cap) ranks above every cap.
var overrideRank = rank("off", "info", "low", "medium", "high", "")

// overrides compares by rule, an override absent on one side counting as empty (cli#117, B25).
// Severity and every word compare apart, never as one record, so a gate hash commits to the
// content: a severity change loosens unless the new one ranks higher; every word added or
// removed loosens, since whether a list finds more or less depends on the list. A reason-only
// change is neutral.
func overrides(out []Change, base, head []Override) []Change {
	const key = "overrides"
	byRule := func(l []Override) map[string]Override {
		m := make(map[string]Override, len(l))
		for _, o := range l {
			m[o.Rule] = o
		}
		return m
	}
	bm, hm := byRule(base), byRule(head)
	rulesSeen := map[string]bool{}
	for _, l := range [][]Override{base, head} {
		for _, o := range l {
			rulesSeen[o.Rule] = true
		}
	}
	none := func(s string) string {
		if s == "" {
			return "none"
		}
		return s
	}
	for _, rule := range sortedKeys(rulesSeen) {
		b, h := bm[rule], hm[rule]
		n := len(out)
		if b.Severity != h.Severity {
			out = append(out, Change{Key: key, Item: rule, Old: none(b.Severity), New: none(h.Severity),
				Loosens: overrideRank[h.Severity] <= overrideRank[b.Severity]})
		}
		for _, k := range sortedKeys(unionKeys(b.Params, h.Params)) {
			for _, op := range [...]struct {
				name       string
				base, head []string
			}{{"add", b.Params[k].Add, h.Params[k].Add}, {"remove", b.Params[k].Remove, h.Params[k].Remove}} {
				inBase, inHead := toSet(op.base), toSet(op.head)
				item := rule + " params." + k + "." + op.name + " "
				for _, w := range op.head {
					if !inBase[w] {
						out = append(out, Change{Key: key, Item: item + w, New: w, Loosens: true})
					}
				}
				for _, w := range op.base {
					if !inHead[w] {
						out = append(out, Change{Key: key, Item: item + w, Old: w, Loosens: true})
					}
				}
			}
		}
		if len(out) == n && b.Reason != h.Reason && b.Rule != "" && h.Rule != "" {
			out = append(out, Change{Key: key, Item: rule, New: "reason changed"})
		}
	}
	return out
}

func unionKeys(a, b map[string]ParamEdit) map[string]bool {
	m := make(map[string]bool, len(a)+len(b))
	for k := range a {
		m[k] = true
	}
	for k := range b {
		m[k] = true
	}
	return m
}
