package surface

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/FastAssert/fastassert-cli/internal/canon"
)

var toolName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func invalidf(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// validText reports whether s is valid UTF-8 without control characters.
func validText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func checkField(what, s string, max int) error {
	if s == "" || len(s) > max || !validText(s) {
		return invalidf("%s must be 1 to %d bytes of text without control characters", what, max)
	}
	return nil
}

// evidenceKinds is the S9 table: which kinds each rule may carry, whether its key may be empty,
// and whether it carries a digest (required when true, forbidden when false).
var evidenceKinds = map[string]struct {
	kinds    []string
	emptyKey bool
	digest   bool
}{
	RuleToolNameInvalid:      {[]string{"tools"}, true, true},
	RuleDescriptionTruncated: {[]string{"tools", "prompts", "resources"}, false, true},
	RulePaginationUnbounded:  {[]string{"tools", "prompts", "resources", "resourceTemplates"}, true, false},
}

const digestPrefix = "sha256:"

// validDigest reports whether s is exactly "sha256:" and 64 lower-case hex digits.
func validDigest(s string) bool {
	h, ok := strings.CutPrefix(s, digestPrefix)
	if !ok || len(h) != 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func checkEvidence(e Evidence) error {
	rule, ok := evidenceKinds[e.RuleID]
	if !ok {
		return invalidf("evidence rule %q is not known", e.RuleID)
	}
	if !slices.Contains(rule.kinds, e.Kind) {
		return invalidf("evidence kind %q does not suit rule %q", e.Kind, e.RuleID)
	}
	if e.Key == "" && !rule.emptyKey {
		return invalidf("evidence for rule %q needs a key", e.RuleID)
	}
	if len(e.Key) > MaxEvidenceKey || !utf8.ValidString(e.Key) {
		return invalidf("evidence key must be valid UTF-8 of at most %d bytes", MaxEvidenceKey)
	}
	switch {
	case rule.digest && !validDigest(e.Digest):
		return invalidf("evidence for rule %q needs a digest of the form sha256:<64 lower-case hex digits>", e.RuleID)
	case !rule.digest && e.Digest != "":
		return invalidf("evidence for rule %q carries no digest", e.RuleID)
	}
	return nil
}

func evidenceLess(a, b Evidence) bool {
	switch {
	case a.RuleID != b.RuleID:
		return canon.KeyLess(a.RuleID, b.RuleID)
	case a.Kind != b.Kind:
		return canon.KeyLess(a.Kind, b.Kind)
	case a.Key != b.Key:
		return canon.KeyLess(a.Key, b.Key)
	}
	return canon.KeyLess(a.Digest, b.Digest)
}

// normEvidence checks every item and returns a new slice sorted by ruleId, kind, key and
// digest in canon key order, with exact duplicates removed: the form the file holds. Build and
// Encode both use it, so Build's File.Evidence equals what Decode reads back.
func normEvidence(in []Evidence) ([]Evidence, error) {
	out := make([]Evidence, 0, len(in))
	for _, e := range in {
		if err := checkEvidence(e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool { return evidenceLess(out[i], out[j]) })
	return slices.Compact(out), nil
}

// checkEntry validates one tool, prompt or resource of f without copying it: role and view
// may be missing, and must equal the file's when present.
func checkEntry(f *File, array string, c map[string]any) error {
	for _, fw := range [...]struct{ field, want string }{{"role", f.Role}, {"view", f.View}} {
		field, want := fw.field, fw.want
		if v, present := c[field]; present {
			if s, ok := v.(string); !ok || s != want {
				return invalidf("%s entry %s must be the string %q (the file's %s)", array, field, want, field)
			}
		}
	}
	if d, present := c["description"]; present {
		s, ok := d.(string)
		if !ok {
			return invalidf("%s description must be a string", array)
		}
		if len(s) > MaxDescription {
			return invalidf("%s description is over %d bytes", array, MaxDescription)
		}
	}
	if array == "tools" {
		name, ok := c["name"].(string)
		if !ok {
			return invalidf("tool name is missing or not a string")
		}
		if !toolName.MatchString(name) {
			return invalidf("tool name %q is not 1 to %d characters of [A-Za-z0-9_-]", name, maxToolName)
		}
	}
	return nil
}

// checkEntries validates one entry array of f without copying anything.
func checkEntries(f *File, array string, in []any) error {
	for _, raw := range in {
		e, ok := raw.(map[string]any)
		if !ok {
			return invalidf("every %s entry must be an object", array)
		}
		if err := checkEntry(f, array, e); err != nil {
			return err
		}
	}
	return nil
}

// copyEntries returns copies of a validated entry array that canon may modify: role and view
// are filled in when missing.
func copyEntries(f *File, in []any) []any {
	out := make([]any, 0, len(in))
	for _, raw := range in {
		e := raw.(map[string]any)
		c := make(map[string]any, len(e)+2)
		for k, v := range e {
			c[k] = v
		}
		if s, ok := c["inputSchema"].(map[string]any); ok {
			sc := make(map[string]any, len(s))
			for k, v := range s {
				sc[k] = v
			}
			c["inputSchema"] = sc
		}
		if _, present := c["role"]; !present {
			c["role"] = f.Role
		}
		if _, present := c["view"]; !present {
			c["view"] = f.View
		}
		out = append(out, c)
	}
	return out
}

// Validate runs every check Encode runs except pretty-printing and the size limit: the header
// fields, the entry shapes, tool names, description sizes and the evidence table. It does not
// modify f and does not copy its entries. It does not look for duplicate entries, which canon
// reports when the file is canonicalised.
func Validate(f *File) error {
	if f == nil {
		return invalidf("nil file")
	}
	if err := validate(f); err != nil {
		return err
	}
	for _, a := range [...]struct {
		name string
		in   []any
	}{{"tools", f.Tools}, {"prompts", f.Prompts}, {"resources", f.Resources}} {
		if err := checkEntries(f, a.name, a.in); err != nil {
			return err
		}
	}
	_, err := normEvidence(f.Evidence)
	return err
}

func validate(f *File) error {
	switch f.Method {
	case MethodTest, MethodDump, MethodSpec, MethodLive:
	default:
		return invalidf("method %q is not one of test, dump, spec, live", string(f.Method))
	}
	for _, wi := range [...]struct{ what, id string }{{"role", f.Role}, {"view", f.View}, {"runId", f.RunID}} {
		what, id := wi.what, wi.id
		if !ValidID(id) {
			return invalidf("%s %q must be 1 to 64 characters of [A-Za-z0-9_-] and not a Windows device name", what, id)
		}
	}
	if err := checkField("producer name", f.Producer.Name, maxProducerName); err != nil {
		return err
	}
	if err := checkField("producer version", f.Producer.Version, maxProducerVer); err != nil {
		return err
	}
	if s := f.Server; s != nil {
		for _, wv := range [...]struct{ what, v string }{{"server name", s.Name}, {"server version", s.Version},
			{"server protocolVersion", s.ProtocolVersion}} {
			if err := checkField(wv.what, wv.v, maxServerField); err != nil {
				return err
			}
		}
	}
	if len(f.Tools) > MaxTools {
		return invalidf("%d tools; at most %d", len(f.Tools), MaxTools)
	}
	return nil
}

// Encode returns the bytes of f exactly as they are written to disk (S1). Entries are
// canonicalised by canon; evidence is sorted and deduplicated. f is not modified.
func Encode(f *File) ([]byte, error) {
	if err := Validate(f); err != nil {
		return nil, err
	}
	arrays := map[string][]any{
		"tools":     copyEntries(f, f.Tools),
		"prompts":   copyEntries(f, f.Prompts),
		"resources": copyEntries(f, f.Resources),
	}
	doc := map[string]any{
		"schemaVersion": float64(SchemaVersion),
		"method":        string(f.Method),
		"roles":         []any{f.Role},
		"tools":         arrays["tools"],
		"prompts":       arrays["prompts"],
		"resources":     arrays["resources"],
	}
	if err := canon.Canonicalize(doc); err != nil {
		return nil, fmt.Errorf("surface: %w", err)
	}
	ev, err := normEvidence(f.Evidence)
	if err != nil {
		return nil, err
	}
	evOut := make([]any, 0, len(ev))
	for _, e := range ev {
		item := map[string]any{"ruleId": e.RuleID, "kind": e.Kind, "key": e.Key}
		if e.Digest != "" {
			item["digest"] = e.Digest
		}
		evOut = append(evOut, item)
	}
	out := map[string]any{
		"schemaVersion": float64(SchemaVersion),
		"method":        string(f.Method),
		"role":          f.Role,
		"view":          f.View,
		"runId":         f.RunID,
		"producer":      map[string]any{"name": f.Producer.Name, "version": f.Producer.Version},
		"tools":         doc["tools"],
		"prompts":       doc["prompts"],
		"resources":     doc["resources"],
		"evidence":      evOut,
	}
	if s := f.Server; s != nil {
		out["server"] = map[string]any{"name": s.Name, "version": s.Version, "protocolVersion": s.ProtocolVersion}
	}
	// A file Decode would refuse for its value count is not written either.
	if n := canon.CountValues(out); n > MaxValues {
		return nil, fmt.Errorf("%w: %w: %d values; at most %d", ErrTooLarge, canon.ErrTooManyValues, n, MaxValues)
	}
	// PrettyLimit bounds the bytes before the trailing newline, so MaxRunBytes-1 caps the file
	// at MaxRunBytes.
	b, err := canon.PrettyLimit(out, SurfaceOrder, MaxRunBytes-1)
	if errors.Is(err, canon.ErrTooLarge) {
		return nil, fmt.Errorf("%w: more than %d bytes encoded", ErrTooLarge, MaxRunBytes)
	}
	if err != nil {
		return nil, invalidf("%v", err)
	}
	return b, nil
}

// Decode reads one surface file. It is strict (S10): the file is parsed with canon.Parse,
// every field is revalidated, and Encode must reproduce data byte for byte, otherwise the file
// is refused as not written by this fastassert.
func Decode(data []byte) (*File, error) {
	if len(data) > MaxRunBytes {
		return nil, fmt.Errorf("%w: %d bytes; at most %d", ErrTooLarge, len(data), MaxRunBytes)
	}
	v, err := canon.ParseLimit(data, MaxValues)
	if errors.Is(err, canon.ErrTooManyValues) {
		return nil, fmt.Errorf("%w: %w", ErrTooLarge, err)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, invalidf("top level is not an object")
	}
	if sv, present := doc["schemaVersion"]; present {
		n, ok := sv.(float64)
		if !ok {
			return nil, invalidf("schemaVersion must be a number")
		}
		if n != SchemaVersion {
			return nil, fmt.Errorf("%w: file version %v, this binary reads %d; upgrade fastassert", ErrVersion, n, SchemaVersion)
		}
	}
	f, err := fromDoc(doc)
	if err != nil {
		return nil, err
	}
	enc, err := Encode(f)
	if err != nil {
		if !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrTooLarge) {
			err = fmt.Errorf("%w: %w", ErrInvalid, err) // a canon error, such as a duplicate entry
		}
		return nil, err
	}
	if !bytes.Equal(enc, data) {
		return nil, fmt.Errorf("%w: the file is not in the canonical form", ErrNotCanonical)
	}
	return f, nil
}

// strictObject checks v is an object whose keys are exactly keys plus, optionally, the keys in
// optional, all with string values. Unknown keys are reported in canon key order, so the error
// is the same on every run.
func strictObject(v any, what string, optional []string, keys ...string) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, invalidf("%s must be an object", what)
	}
	for _, k := range keys {
		if _, present := m[k]; !present {
			return nil, invalidf("%s needs %q", what, k)
		}
	}
	for _, k := range sortedKeys(m) {
		if !slices.Contains(keys, k) && !slices.Contains(optional, k) {
			return nil, invalidf("%s has unknown key %q", what, k)
		}
		if _, ok := m[k].(string); !ok {
			return nil, invalidf("%s %q must be a string", what, k)
		}
	}
	return m, nil
}

func sortedKeys(m map[string]any) []string {
	keys := slices.Collect(maps.Keys(m))
	slices.SortFunc(keys, canon.KeyCompare)
	return keys
}

func fromDoc(doc map[string]any) (*File, error) {
	for _, k := range sortedKeys(doc) {
		if !slices.Contains(SurfaceOrder.Top, k) {
			return nil, invalidf("unknown top-level key %q", k)
		}
	}
	f := &File{}
	for _, nd := range [...]struct {
		name string
		dst  *string
	}{{"method", nil}, {"role", &f.Role}, {"view", &f.View}, {"runId", &f.RunID}} {
		s, ok := doc[nd.name].(string)
		if !ok {
			return nil, invalidf("%s must be a string", nd.name)
		}
		if nd.dst == nil {
			f.Method = Method(s)
		} else {
			*nd.dst = s
		}
	}
	p, err := strictObject(doc["producer"], "producer", nil, "name", "version")
	if err != nil {
		return nil, err
	}
	f.Producer = Producer{p["name"].(string), p["version"].(string)}
	if sv, present := doc["server"]; present {
		s, err := strictObject(sv, "server", nil, "name", "version", "protocolVersion")
		if err != nil {
			return nil, err
		}
		f.Server = &Server{s["name"].(string), s["version"].(string), s["protocolVersion"].(string)}
	}
	for _, nd := range [...]struct {
		name string
		dst  *[]any
	}{{"tools", &f.Tools}, {"prompts", &f.Prompts}, {"resources", &f.Resources}} {
		arr, ok := doc[nd.name].([]any)
		if !ok {
			return nil, invalidf("%s must be an array", nd.name)
		}
		*nd.dst = arr
	}
	ev, ok := doc["evidence"].([]any)
	if !ok {
		return nil, invalidf("evidence must be an array")
	}
	for _, raw := range ev {
		e, err := strictObject(raw, "evidence item", []string{"digest"}, "ruleId", "kind", "key")
		if err != nil {
			return nil, err
		}
		item := Evidence{RuleID: e["ruleId"].(string), Kind: e["kind"].(string), Key: e["key"].(string)}
		if d, present := e["digest"]; present {
			// Present means non-empty: Encode leaves the key out rather than write "".
			if item.Digest = d.(string); item.Digest == "" {
				return nil, invalidf("evidence digest is empty")
			}
		}
		f.Evidence = append(f.Evidence, item)
	}
	return f, nil
}
