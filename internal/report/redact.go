package report

import (
	"fmt"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/secrets"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// maxRedactPasses bounds redactDescription. The most any text is known to need is five.
const maxRedactPasses = 6

// RedactRun is the redaction pass (spec: before a surface file is written, before lock --update
// writes and before any report). It
// redacts set in place and returns it: every string value of every tool, prompt and resource holds no
// known secret: each is replaced by <prefix>…sha256:<hex> (secrets.Mark), so a hidden value
// still diffs when it changes. Identity is left alone and refused later if it holds a secret:
// the entry's key field (name; for a resource uri, else uriTemplate, as lock.EntryKey), object
// keys, role and view (of the file, and the copies decoded entries carry), server and evidence.
//
// A description that surface.Build cut (long enough, or with Build's truncation record) has
// its cut tail marked <prefix>…cut, and a marked description is kept within
// surface.MaxDescription. Both are repeated until nothing changes, so redacting a redacted file
// gives the same file: surface files are redacted before they are written and again when they are
// read (cli#19). Whenever either happens, a description-truncated record with the digest of the raw description is
// added, so the hidden part still diffs. An entry with an empty key cannot carry that record
// and is refused.
//
// In place (cli#46): a run at the value cap is one tree, not a tree and its redacted copy. set
// must be a tree (a decoded run is): a map or array shared by two entries would be marked
// twice. On an error set is partly redacted, so its Files are cleared. nil gives nil.
func RedactRun(set *surface.Set) (*surface.Set, error) {
	if set == nil {
		return nil, nil
	}
	for _, f := range set.Files {
		if err := redactFile(f); err != nil {
			set.Files = nil
			return nil, err
		}
	}
	return set, nil
}

// redactFile redacts one file of a run in place (RedactRun); nil is left alone.
func redactFile(f *surface.File) error {
	if f == nil {
		return nil
	}
	var added []surface.Evidence
	// Build cuts at 64 KiB and then normalises CRLF, so a cut description can be well under
	// the length test; Build's own truncation record marks it as cut too.
	buildCut := map[[2]string]bool{}
	for _, e := range f.Evidence {
		if e.RuleID == surface.RuleDescriptionTruncated {
			buildCut[[2]string{e.Kind, e.Key}] = true
		}
	}
	for _, a := range [...]struct {
		kind    string
		entries []any
	}{{"tools", f.Tools}, {"prompts", f.Prompts}, {"resources", f.Resources}} {
		for j, e := range a.entries {
			r, err := redactEntry(a.kind, e, buildCut, &added)
			if err != nil {
				return err
			}
			a.entries[j] = r
		}
	}
	if len(added) > 0 {
		ev, err := surface.SortEvidence(append(f.Evidence, added...))
		if err != nil {
			return err
		}
		f.Evidence = ev
	}
	return nil
}

func redactEntry(kind string, raw any, buildCut map[[2]string]bool, added *[]surface.Evidence) (any, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return raw, nil
	}
	keyField := "name"
	if kind == "resources" {
		keyField = "uriTemplate"
		if _, ok := m["uri"].(string); ok {
			keyField = "uri"
		}
	}
	key, _ := m[keyField].(string)
	for k, v := range m { // assigning to a key the range has reached is safe in Go
		d, isText := v.(string)
		switch {
		case k == keyField, k == "role", k == "view": // identity; decoded entries carry the file's
		case k == "description" && isText:
			// A surface file from before cli#128 holds Build's record under the old key; the added
			// record then takes that key too, so the two give one finding (poisonrule merges by key).
			evKey := surface.EvidenceKey(key)
			if old := surface.LegacyEvidenceKey(key); !buildCut[[2]string{kind, evKey}] && buildCut[[2]string{kind, old}] {
				evKey = old
			}
			marked, cut, err := redactDescription(d, buildCut[[2]string{kind, evKey}])
			if err != nil {
				return nil, err
			}
			if cut {
				if key == "" {
					return nil, fmt.Errorf("%s entry with an empty key has a description cut by redaction", kind)
				}
				*added = append(*added, surface.Evidence{RuleID: surface.RuleDescriptionTruncated, Kind: kind,
					Key: evKey, Digest: surface.TextDigest(d)})
			}
			m[k] = marked
		default:
			m[k] = redactValue(v)
		}
	}
	return m, nil
}

// redactDescription marks d's tokens and keeps it within surface.MaxDescription, until another
// pass would change nothing. A marker is longer than most tokens, so marking can push the text to
// the limit, and a cut there can leave the start of another token at the end. buildCut says that
// Build cut d. cut reports that a cut tail was marked or text was dropped; from then on the text
// counts as cut, as it does for the next reader, who sees the record of it.
func redactDescription(d string, buildCut bool) (out string, cut bool, err error) {
	for range maxRedactPasses {
		atLimit := len(d) >= surface.MaxDescription-3 // Build cuts on a rune boundary, ≤3 bytes short
		marked, tail, truncated := secrets.MarkLimit(d, buildCut || cut || atLimit, surface.MaxDescription)
		cut = cut || tail || truncated
		marked = canon.NormalizeDescription(marked) // a cut can end in whitespace the lockfile trims (D3)
		if marked == d {
			return d, cut, nil
		}
		d = marked
	}
	return "", false, fmt.Errorf("a description still changes after %d redaction passes", maxRedactPasses)
}

// redactValue marks every string of v in place and returns v (a string, marked); object keys
// are kept.
func redactValue(v any) any {
	switch t := v.(type) {
	case string:
		return secrets.Mark(t)
	case map[string]any:
		for k, e := range t {
			t[k] = redactValue(e)
		}
	case []any:
		for i, e := range t {
			t[i] = redactValue(e)
		}
	}
	return v
}
