package lock

import (
	"slices"
	"strings"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// cutMark ends a description whose redacted secret was cut at its end (secrets.MarkCut); a cut
// that drops the marker whole leaves no mark, and rule 5 covers it.
const cutMark = "…cut"

// maxIndent bounds each run dedent removes: line 1's lead, the common prefix, a whitespace-only
// line. Real docstring indentation is far below it; a longer run is padding, not indentation.
const maxIndent = 256

type cutKey struct{ role, view, kind, key string }

// WhitespaceOnly reports, for each change of cs, whether it is a tool-, prompt- or
// resource-changed whose description differs only in indentation, the way Python 3.13 strips a
// docstring's (B24, cli#126). It decides from the values of cs alone, so no caller can mark a
// change; a labelled change still fails the gate. Change i is labelled when all hold:
//
//  1. its kind is tool-changed, prompt-changed or resource-changed, and its key is at most
//     surface.MaxEvidenceKey-4 bytes (B24's rule; before cli#128 a longer key could share a cut
//     evidence key with a sibling, and the rule stays as a conservative limit);
//  2. Old and New are maps whose descriptions are different strings, neither ending in the
//     redaction cut mark nor of the cut size (defence in depth beside 5);
//  3. the descriptions are equal after dedent, and no run dedent removes is over maxIndent bytes;
//  4. the entries are equal once their descriptions are left out;
//  5. no evidence change in cs records a description-truncated digest for the same role, view,
//     array and evidence key (surface.EvidenceKey): the hidden tail of a cut description lives
//     only in that digest, and any change to the raw text changes it.
func WhitespaceOnly(cs []Change) []bool {
	cut := map[cutKey]bool{}
	for _, c := range cs {
		if c.Kind != "evidence-added" && c.Kind != "evidence-removed" {
			continue
		}
		for _, v := range []any{c.Old, c.New} {
			if ev, ok := v.(surface.Evidence); ok && ev.RuleID == surface.RuleDescriptionTruncated {
				cut[cutKey{c.Role, c.View, ev.Kind, ev.Key}] = true
			}
		}
	}
	out := make([]bool, len(cs))
	for i, c := range cs {
		kind := changedArray(c.Kind)
		if kind == "" || len(c.Key) > surface.MaxEvidenceKey-4 {
			continue
		}
		old, ok1 := c.Old.(map[string]any)
		cur, ok2 := c.New.(map[string]any)
		if !ok1 || !ok2 || old == nil || cur == nil {
			continue
		}
		od, ok1 := old["description"].(string)
		nd, ok2 := cur["description"].(string)
		if !ok1 || !ok2 || od == nd || mayBeCut(od) || mayBeCut(nd) {
			continue
		}
		ol, ok1 := dedent(od)
		nl, ok2 := dedent(nd)
		if !ok1 || !ok2 || !slices.Equal(ol, nl) || !sameValue(without(old, "description"), without(cur, "description")) {
			continue
		}
		// Under the 252-byte guard the old key (before cli#128) is the key itself.
		out[i] = !cut[cutKey{c.Role, c.View, kind, surface.EvidenceKey(c.Key)}] && !cut[cutKey{c.Role, c.View, kind, c.Key}]
	}
	return out
}

// mayBeCut is true when d may have been cut: it ends in the redaction cut mark or has the cut size.
func mayBeCut(d string) bool {
	return strings.HasSuffix(d, cutMark) || len(d) >= surface.MaxDescription-3
}

// changedArray is the entry array of a *-changed kind ("tools" for tool-changed), else "".
func changedArray(kind string) string {
	switch kind {
	case "tool-changed":
		return "tools"
	case "prompt-changed":
		return "prompts"
	case "resource-changed":
		return "resources"
	}
	return ""
}

// dedent is what Python 3.13's compiler does to a docstring, on spaces and tabs only: a line of
// only spaces and tabs becomes empty, line 1 loses its leading spaces and tabs, and the longest
// common leading run (as bytes, tabs not expanded) of the other non-empty lines is removed from
// each. Lines are never joined, split, added or removed; other whitespace is kept. ok is false
// when a removed run is over maxIndent bytes.
func dedent(s string) (lines []string, ok bool) {
	lines = strings.Split(s, "\n")
	prefix, first := "", true
	for i, l := range lines {
		if strings.Trim(l, " \t") == "" {
			if len(l) > maxIndent {
				return nil, false
			}
			lines[i] = ""
			continue
		}
		lead := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
		if i == 0 {
			if len(lead) > maxIndent {
				return nil, false
			}
			lines[0] = l[len(lead):]
			continue
		}
		if first {
			prefix, first = lead, false
			continue
		}
		n := 0
		for n < len(prefix) && n < len(lead) && prefix[n] == lead[n] {
			n++
		}
		prefix = prefix[:n]
	}
	if len(prefix) > maxIndent {
		return nil, false
	}
	for i := 1; i < len(lines); i++ {
		if lines[i] != "" {
			lines[i] = lines[i][len(prefix):]
		}
	}
	return lines, true
}

// without is a shallow copy of m with key left out.
func without(m map[string]any, key string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if k != key {
			out[k] = v
		}
	}
	return out
}
