package lock

import (
	"fmt"
	"slices"
	"strings"
)

// LockState is what the caller found at the lockfile's path.
type LockState int

// The states of the lockfile on disk.
const (
	LockAbsent LockState = iota
	LockPresent
	LockUnreadable
	// LockNewer is a lockfile written by a newer fastassert: unreadable here, but the advice is to
	// upgrade, never to rewrite it with lock --update (cli#86).
	LockNewer
)

// The statuses a Gate verdict carries.
const (
	StatusMatch           = "match"
	StatusChanged         = "changed"
	StatusRefreshNeeded   = "refresh-needed"
	StatusWriteFirst      = "write-first"
	StatusInit            = "init"
	StatusLockfileDeleted = "lockfile-deleted"
	StatusUnreadable      = "unreadable"
	StatusScopedInCI      = "scoped-in-ci"
)

// Exit codes of a verdict.
const (
	exitOK       = 0
	exitChanged  = 1
	exitUsage    = 2
	exitRefusals = 4
)

// maxReasonChanges caps how many changes a verdict names, so a hostile surface cannot make
// the verdict huge.
const maxReasonChanges = 20

// GateInput is everything the verdict depends on (L9). BaseRoles are the roles of the base
// lockfile, nil when there is none or it does not parse. BaseHasLock means a blob exists at the
// lockfile path in the base tree, whether or not it parses. Changes come from Diff against the
// lockfile (nil Lock: everything added). In CI a non-nil Scope is accepted only when it equals
// BaseRoles as a set, or when the base has no lockfile at all (then it is recorded in the
// reasons); otherwise the verdict is 4, scoped-in-ci.
type GateInput struct {
	CI            bool
	Lock          LockState
	BaseHasLock   bool
	Init          bool
	Changes       []Change
	Scope         []string
	BaseRoles     []string
	VolatileTools []string
	// BaseNewer: in CI, the base lockfile was written by a newer fastassert, which this binary
	// cannot judge a change against (cli#86).
	BaseNewer bool
}

// NamedChange is one change a verdict names: an index into GateInput.Changes and its class,
// "" for a change that fails the gate, "cosmetic" or "volatile".
type NamedChange struct {
	Index int
	Class string
}

// GateResult is the verdict: the process exit code, a status and the reasons. Reasons quote
// roles and keys with %q. Named is every change the reasons name, uncapped and in Reasons'
// order; it is for display only (JSON reads Reasons). Notes is the reasons that are not change
// lines, in order (cli#102).
type GateResult struct {
	Exit    int
	Status  string
	Reasons []string
	Named   []NamedChange
	Notes   []string
}

// Gate decides the verdict by the rules of L9, in order. It is pure. Whether a change is
// cosmetic comes from IsCosmetic alone (values, never Fields). VolatileTools makes only the
// presence of a tool (tool-added, tool-removed) non-failing; a tool-changed always counts.
func Gate(in GateInput) GateResult {
	var reasons []string

	// A lockfile from a newer fastassert, at HEAD or (in CI) as the base, cannot be judged by this
	// binary: refuse before anything else, so neither a downgrade nor a scope hides it (cli#86).
	if in.Lock == LockNewer || in.CI && in.BaseNewer {
		exit := exitUsage
		if in.CI {
			exit = exitRefusals
		}
		why := "fastassert.lock was written by a newer fastassert; upgrade fastassert"
		if in.Lock != LockNewer {
			why = "base fastassert.lock was written by a newer fastassert; upgrade fastassert"
		}
		return noneNamed(exit, StatusUnreadable, []string{why})
	}

	// 0. A scope in CI must be the base's roles, exactly; with no base lockfile it is recorded.
	if in.CI && in.Scope != nil {
		refuse := func(reason string) GateResult {
			return noneNamed(exitRefusals, StatusScopedInCI, []string{reason + "; CI never takes a scope from the run"})
		}
		scope := setOf(in.Scope)
		switch {
		case len(in.Scope) == 0:
			// An empty scope makes Diff compare nothing but method and server.
			return refuse("empty scope")
		case in.BaseRoles != nil:
			base := setOf(in.BaseRoles)
			for _, r := range in.Scope {
				if !base[r] {
					return refuse(fmt.Sprintf("scope role %q is not a role of the base lockfile", r))
				}
			}
			for _, r := range in.BaseRoles {
				if !scope[r] {
					return refuse(fmt.Sprintf("base role %q is outside the scope", r))
				}
			}
		case in.BaseHasLock:
			return refuse("base fastassert.lock is unreadable")
		default:
			reasons = append(reasons, fmt.Sprintf("scoped to %s", quoteList(in.Scope)))
		}
	}

	// 1. Unreadable lockfile: never 0.
	if in.Lock == LockUnreadable || in.Lock == LockNewer {
		exit := exitUsage
		if in.CI {
			exit = exitRefusals
		}
		why := "fastassert.lock is unreadable; rerun the tests and fastassert lock --update"
		if in.Lock == LockNewer {
			why = "fastassert.lock was written by a newer fastassert; upgrade fastassert"
		}
		return noneNamed(exit, StatusUnreadable, append(reasons, why))
	}

	// 2. Absent lockfile.
	if in.Lock == LockAbsent {
		switch {
		case !in.CI:
			return noneNamed(exitOK, StatusWriteFirst, append(reasons, "no fastassert.lock yet; run fastassert lock --update"))
		case in.BaseHasLock:
			return noneNamed(exitRefusals, StatusLockfileDeleted, append(reasons, "fastassert.lock exists in the base and is missing here"))
		case in.Init:
			return noneNamed(exitOK, StatusInit, append(reasons, "no fastassert.lock in the base; --init accepts this run"))
		}
		// No base lockfile and no --init: whatever Changes holds, this is a change.
		reasons = append(reasons, "no fastassert.lock; commit fastassert.lock, or pass --init")
		notes := slices.Clone(reasons)
		var all []int
		for i := range in.Changes {
			all = append(all, i)
		}
		reasons = append(reasons, prefixed("", in.Changes)...)
		return GateResult{Exit: exitChanged, Status: StatusChanged, Reasons: reasons, Named: named("", all), Notes: notes}
	}

	// 3–4. The changes, with a local run's missing scoped roles set aside.
	f, c, v, missing := split(in)
	failing, cosmetic, volatile := pick(in.Changes, f), pick(in.Changes, c), pick(in.Changes, v)
	notes := slices.Clone(reasons)
	if len(failing) > 0 {
		reasons = append(reasons, prefixed("", failing)...)
		return GateResult{Exit: exitChanged, Status: StatusChanged, Reasons: reasons, Named: named("", f), Notes: notes}
	}
	reasons = append(reasons, prefixed("cosmetic", cosmetic)...)
	reasons = append(reasons, prefixed("volatile", volatile)...)
	res := GateResult{Exit: exitOK, Status: StatusMatch, Named: append(named("cosmetic", c), named("volatile", v)...)}
	switch {
	case len(missing) > 0:
		why := fmt.Sprintf("role %s not in fastassert.lock yet; run fastassert lock --update", quoteList(missing))
		reasons, notes = append(reasons, why), append(notes, why)
		res.Status = StatusWriteFirst
	case len(cosmetic)+len(volatile) > 0:
		res.Status = StatusRefreshNeeded
	}
	res.Reasons, res.Notes = reasons, notes
	return res
}

// noneNamed is a verdict that judges no change (a refusal, write-first, init): every reason is
// a note.
func noneNamed(exit int, status string, reasons []string) GateResult {
	return GateResult{Exit: exit, Status: status, Reasons: reasons, Notes: slices.Clone(reasons)}
}

// named marks each index of in.Changes with class, in order.
func named(class string, idx []int) []NamedChange {
	var out []NamedChange
	for _, i := range idx {
		out = append(out, NamedChange{Index: i, Class: class})
	}
	return out
}

// split sorts the changes by rules 3 and 4 into indexes of in.Changes: failing, cosmetic and
// volatile. Rule 3: in a local run, the changes of scoped roles the lockfile lacks are set aside
// (the first run of a role is not a change) and those roles are returned as missing. Rule 4:
// cosmetic changes come from IsCosmetic alone; VolatileTools exempts only a tool's presence.
func split(in GateInput) (failing, cosmetic, volatile []int, missing []string) {
	isMissing := map[string]bool{}
	if !in.CI {
		scope := setOf(in.Scope)
		for _, c := range in.Changes {
			if c.Kind == "role-added" && scope[c.Role] {
				missing = append(missing, c.Role)
				isMissing[c.Role] = true
			}
		}
	}
	volatileTool := setOf(in.VolatileTools)
	for i, c := range in.Changes {
		switch {
		case isMissing[c.Role]:
		case IsCosmetic(c):
			cosmetic = append(cosmetic, i)
		case (c.Kind == "tool-added" || c.Kind == "tool-removed") && volatileTool[c.Key]:
			volatile = append(volatile, i)
		default:
			failing = append(failing, i)
		}
	}
	return failing, cosmetic, volatile, missing
}

func pick(cs []Change, idx []int) []Change {
	var out []Change
	for _, i := range idx {
		out = append(out, cs[i])
	}
	return out
}

// FailingChanges returns the indexes into in.Changes of the changes that make Gate exit 1: under
// rule 2 (no lockfile in CI, no base lockfile, no --init) every change, else the failing changes
// of rules 3–4. It returns nil whenever Gate's exit is not 1 (cli#72 D9).
func FailingChanges(in GateInput) []int {
	if Gate(in).Exit != exitChanged {
		return nil
	}
	if in.Lock == LockAbsent {
		var all []int
		for i := range in.Changes {
			all = append(all, i)
		}
		return all
	}
	failing, _, _, _ := split(in)
	return failing
}

func setOf(ss []string) map[string]bool {
	m := make(map[string]bool, len(ss))
	for _, s := range ss {
		m[s] = true
	}
	return m
}

func quoteList(ss []string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = fmt.Sprintf("%q", s)
	}
	return strings.Join(q, ", ")
}

// prefixed describes each change as its kind and its non-empty role, view and key, quoted,
// at most maxReasonChanges of them.
func prefixed(prefix string, cs []Change) []string {
	var out []string
	for i, c := range cs {
		if i == maxReasonChanges {
			out = append(out, fmt.Sprintf("and %d more", len(cs)-i))
			break
		}
		s := c.Kind
		for _, p := range [...][2]string{{"role", c.Role}, {"view", c.View}, {"key", c.Key}} {
			if p[1] != "" {
				s += fmt.Sprintf(" %s %q", p[0], p[1])
			}
		}
		if prefix != "" {
			s = prefix + ": " + s
		}
		out = append(out, s)
	}
	return out
}
