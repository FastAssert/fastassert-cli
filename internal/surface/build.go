package surface

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/secrets"
)

// Pages are the raw SDK list results a helper sent, one JSON value per page, in the order
// received. Each page is one result of tools/list, prompts/list, resources/list or
// resources/templates/list.
type Pages struct{ Tools, Prompts, Resources, ResourceTemplates []json.RawMessage }

// BuildError is a refusal caused by what the server returned: Code 3 for data of the wrong
// shape (a bad page, a duplicate key, a missing name), Code 4 for a cap. Msg may carry
// untrusted strings, quoted with %q.
type BuildError struct {
	Code int
	Msg  string
}

func (e *BuildError) Error() string { return e.Msg }

func shapeErr(format string, a ...any) error {
	return &BuildError{Code: 3, Msg: fmt.Sprintf(format, a...)}
}

func capErr(format string, a ...any) error {
	return &BuildError{Code: 4, Msg: fmt.Sprintf(format, a...)}
}

// cutRunes returns s cut to at most max bytes without splitting a UTF-8 sequence.
func cutRunes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	n := max
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// quotedKey is an entry's key as an error quotes it: at most MaxEvidenceKey bytes, without a token
// the cut shortened, which the printed line's redaction could not recognise (cli#19).
func quotedKey(key string) string {
	if len(key) <= MaxEvidenceKey {
		return key
	}
	return secrets.DropCutToken(cutRunes(key, MaxEvidenceKey))
}

type builder struct {
	evidence []Evidence
}

func (b *builder) note(rule, kind, key, digest string) {
	b.evidence = append(b.evidence, Evidence{rule, kind, EvidenceKey(key), digest})
}

// Build assembles a surface File from raw SDK list pages (S4 to S8). The IDs, method, producer
// and server are checked first; a failure there is a plain error wrapping ErrInvalid (an
// input-format problem, exit 2 for the command). Everything after that is about the server's
// data and is returned as *BuildError: Code 3 for a page of the wrong shape, a duplicate key
// or a missing name, Code 4 for a cap (more than 500 pages in a list, more than 5,000 raw
// tool entries, or an encoded surface over 32 MiB).
//
// Tools whose name is not 1 to 128 characters of [A-Za-z0-9_-] are skipped with evidence,
// descriptions over 64 KiB are cut at a rune boundary with evidence, and a last page that still
// has a nextCursor string (even "") is recorded as an incomplete listing. The surface is never silently shortened.
// The returned evidence is sorted and deduplicated, exactly as the file holds it.
func Build(method Method, role, view, runID string, p Producer, srv *Server, pages Pages) (*File, error) {
	f, _, err := BuildEncoded(method, role, view, runID, p, srv, pages)
	return f, err
}

// BuildEncoded is Build that also returns Encode(f), which it has to compute anyway to enforce
// the size cap, so a caller that writes or prints the surface does not encode it twice. Only
// the entries are kept from each parsed page; the rest of the page is dropped as soon as it is
// read.
func BuildEncoded(method Method, role, view, runID string, p Producer, srv *Server, pages Pages) (*File, []byte, error) {
	return BuildSealed(method, role, view, runID, p, srv, pages, nil)
}

// BuildSealed is BuildEncoded that calls seal, when it is not nil, on the built File before the
// one Encode: the command's redaction, which may change f in place (cli#19). Near the value cap a
// second Encode would cost more memory than the command may use. An error of seal is returned
// as it is.
func BuildSealed(method Method, role, view, runID string, p Producer, srv *Server, pages Pages, seal func(*File) error) (*File, []byte, error) {
	f := &File{Method: method, Role: role, View: view, RunID: runID, Producer: p, Server: srv}
	if err := validate(f); err != nil {
		return nil, nil, err
	}
	lists := []struct {
		kind  string // the list's name, which is also its array key in a page
		pages []json.RawMessage
	}{
		{"tools", pages.Tools},
		{"prompts", pages.Prompts},
		{"resources", pages.Resources},
		{"resourceTemplates", pages.ResourceTemplates},
	}
	for _, l := range lists {
		if len(l.pages) > MaxPages {
			return nil, nil, capErr("%s: %d pages; at most %d", l.kind, len(l.pages), MaxPages)
		}
	}
	b := &builder{}
	f.Tools = []any{}
	f.Prompts = []any{}
	f.Resources = []any{}
	rawTools := 0
	// kept counts the values of the entries kept so far, as Encode counts them (a tool's root
	// $schema and $id are dropped): past MaxValues the surface is refused before another page is
	// parsed, so a server's pages, each under the cap, cannot pile up (cli#46).
	kept := 0
	for _, l := range lists {
		for i, raw := range l.pages {
			entries, more, err := readPage(l.kind, i, raw)
			if err != nil {
				return nil, nil, err
			}
			if l.kind == "tools" {
				rawTools += len(entries)
				if rawTools > MaxTools {
					return nil, nil, capErr("more than %d tools listed", MaxTools)
				}
			}
			if more && i == len(l.pages)-1 {
				b.note(RulePaginationUnbounded, l.kind, "", "")
			}
			for _, raw := range entries {
				n := len(f.Tools) + len(f.Prompts) + len(f.Resources)
				if err := b.entry(f, l.kind, raw); err != nil {
					return nil, nil, err
				}
				if len(f.Tools)+len(f.Prompts)+len(f.Resources) > n {
					if kept += entryValues(l.kind, raw); kept > MaxValues {
						return nil, nil, capErr("%s page %d: the surface holds more than %d values", l.kind, i+1, MaxValues)
					}
				}
			}
		}
	}
	ev, err := normEvidence(b.evidence)
	if err != nil {
		return nil, nil, shapeErr("%v", err)
	}
	f.Evidence = ev
	if seal != nil {
		if err := seal(f); err != nil {
			return nil, nil, err
		}
	}
	data, err := Encode(f)
	if err != nil {
		if errors.Is(err, ErrTooLarge) {
			return nil, nil, capErr("%v", err)
		}
		// Producer, server and IDs were validated above, so what is left is the data.
		return nil, nil, shapeErr("%v", err)
	}
	return f, data, nil
}

// readPage parses one page and returns only its entries and its nextCursor, so the page object
// itself is not kept once the caller holds the entries. more reports that nextCursor is present
// as a string, including "".
func readPage(kind string, i int, raw json.RawMessage) ([]any, bool, error) {
	v, err := canon.ParseLimit(raw, MaxValues)
	if errors.Is(err, canon.ErrTooManyValues) {
		return nil, false, capErr("%s page %d: %v", kind, i+1, err)
	}
	if err != nil {
		return nil, false, shapeErr("%s page %d: %v", kind, i+1, err)
	}
	page, ok := v.(map[string]any)
	if !ok {
		return nil, false, shapeErr("%s page %d is not an object", kind, i+1)
	}
	entries, ok := page[kind].([]any)
	if !ok {
		return nil, false, shapeErr("%s page %d has no %q array", kind, i+1, kind)
	}
	more, err := nextCursor(page)
	if err != nil {
		return nil, false, shapeErr("%s page %d: %v", kind, i+1, err)
	}
	return entries, more, nil
}

// nextCursor reports whether the page carries a cursor. MCP 2026-07-28 pagination: an
// empty-string cursor is not end of results, so present is true for any string, including "";
// null or absent means the listing is complete.
func nextCursor(page map[string]any) (present bool, err error) {
	v, ok := page["nextCursor"]
	if !ok || v == nil {
		return false, nil
	}
	if _, ok := v.(string); !ok {
		return false, errors.New("nextCursor must be a string or null")
	}
	return true, nil
}

func textDigest(s string) string {
	h := sha256.Sum256([]byte(s))
	return digestPrefix + hex.EncodeToString(h[:])
}

// entry validates one list entry, applies the name and description rules, and adds it to f.
func (b *builder) entry(f *File, kind string, raw any) error {
	e, ok := raw.(map[string]any)
	if !ok {
		return shapeErr("every %s entry must be an object", kind)
	}
	key, err := entryKeyOf(kind, e)
	if err != nil {
		return shapeErr("%v", err)
	}
	final := kind
	if kind == "resourceTemplates" {
		final = "resources"
	}
	if final == "tools" && !toolName.MatchString(key) {
		// The digest is of the entry as the server sent it, before anything is changed.
		h, err := canon.Hash(e)
		if err != nil {
			return shapeErr("tools %q: %v", quotedKey(key), err)
		}
		b.note(RuleToolNameInvalid, "tools", key, digestPrefix+hex.EncodeToString(h[:]))
		return nil
	}
	if d, present := e["description"]; present {
		s, ok := d.(string)
		if !ok {
			return shapeErr("%s %q: description must be a string", final, quotedKey(key))
		}
		if len(s) > MaxDescription {
			if key == "" {
				return shapeErr("%s entry with an empty key has a description over %d bytes", final, MaxDescription)
			}
			b.note(RuleDescriptionTruncated, final, key, textDigest(s))
			s = cutRunes(s, MaxDescription)
		}
		// As Encode writes it, so what reads f first (redaction, cli#19) hashes the file's bytes.
		e["description"] = canon.NormalizeDescription(s)
	}
	switch final {
	case "tools":
		f.Tools = append(f.Tools, e)
	case "prompts":
		f.Prompts = append(f.Prompts, e)
	default:
		f.Resources = append(f.Resources, e)
	}
	return nil
}

// entryKeyOf returns an entry's key by canon's rule: name for tools and prompts; uri, else
// uriTemplate, for resources and templates. A missing or non-string key field is an error,
// which Build reports as a shape error; Merge reads only decoded files, where it cannot happen.
func entryKeyOf(kind string, e map[string]any) (string, error) {
	str := func(field string) (string, bool, error) {
		v, present := e[field]
		if !present {
			return "", false, nil
		}
		s, ok := v.(string)
		if !ok {
			return "", false, fmt.Errorf("%s %s must be a string", kind, field)
		}
		return s, true, nil
	}
	if kind == "tools" || kind == "prompts" {
		s, ok, err := str("name")
		if err == nil && !ok {
			err = fmt.Errorf("%s entry without a string name", kind)
		}
		return s, err
	}
	for _, field := range []string{"uri", "uriTemplate"} {
		if s, ok, err := str(field); err != nil || ok {
			return s, err
		}
	}
	return "", fmt.Errorf("%s entry without uri or uriTemplate", kind)
}

// SortEvidence is normEvidence for callers outside the package (report's redaction pass, which
// adds description-truncated records): checked, sorted in canon key order, exact duplicates
// removed.
func SortEvidence(ev []Evidence) ([]Evidence, error) { return normEvidence(ev) }

// TextDigest is the evidence digest of a text: "sha256:" and 64 lower-case hex digits.
func TextDigest(s string) string { return textDigest(s) }

// entryValues counts the values of one entry of kind as a written surface file holds them:
// Encode adds the entry's role and view when missing, and drops a tool's root inputSchema
// $schema and $id (D2).
func entryValues(kind string, e any) int {
	n := canon.CountValues(e)
	m, _ := e.(map[string]any)
	for _, k := range [...]string{"role", "view"} {
		if _, ok := m[k]; !ok && m != nil {
			n++
		}
	}
	if kind == "tools" {
		if schema, ok := m["inputSchema"].(map[string]any); ok {
			for _, k := range [...]string{"$schema", "$id"} {
				if v, ok := schema[k]; ok {
					n -= canon.CountValues(v)
				}
			}
		}
	}
	return n
}

// EntryValues counts the values of f's entries, as MaxRunValues caps them over a run.
func EntryValues(f *File) int {
	n := 0
	for _, a := range [...]struct {
		kind    string
		entries []any
	}{{"tools", f.Tools}, {"prompts", f.Prompts}, {"resources", f.Resources}} {
		for _, e := range a.entries {
			n += entryValues(a.kind, e)
		}
	}
	return n
}
