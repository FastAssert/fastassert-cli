// Package lock is the model and file format of fastassert.lock, the committed contract of an
// MCP server's tool surface. Read is strict: a lockfile is either exactly what Encode would
// write or it is refused, so a reviewer, the gate and a merge driver all see one form. Spec:
// "fastassert.lock — the contract".
package lock

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// MaxLockBytes is the largest lockfile Read accepts and Encode writes (64 MiB).
const MaxLockBytes = 64 << 20

// MaxValues caps the JSON values in one lockfile, on read and on write (B5). It equals the
// cap on one run's entries, surface.MaxRunValues. At 1<<21 audit --ci --base peaked at about
// 1.05 GB against the 1 GB bound (cli#46 Part B).
const MaxValues = 1 << 20

// Limits (L3).
const (
	maxRoles        = 1000
	maxServerName   = 128
	maxProtoVersion = 128
	maxViewText     = 1024

	lockRunID = "lockfile"
)

// Errors returned by Read and Encode; test with errors.Is.
var (
	ErrTooLarge     = errors.New("fastassert.lock is too large")
	ErrNotCanonical = errors.New("fastassert.lock is not in canonical form; rerun the tests and fastassert lock --update")
	ErrInvalid      = errors.New("invalid fastassert.lock")
)

func invalidf(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Server is the lockfile's server block: the name and, when known, the protocol versions the
// helpers saw, in canon key order. Nothing else is stored (L3).
type Server struct {
	Name             string
	ProtocolVersions []string
}

// Lock is a lockfile in memory (L14). Files holds one surface.File per (role, view) that has
// entries or evidence, in canonical order (role order, then view), plus an empty default-view
// file for a declared role with nothing, so that the role survives a round trip. Entries keep
// their role and view fields, as in a surface file. Evidence lives in File.Evidence. Views is
// the reserved top-level views array (R29), carried as parsed.
//
// A Lock returned by Read also knows where each entry sits in its canonical bytes, which
// EntryLine uses. A Lock built by hand has no lines until it is passed through Read(Encode(l)).
type Lock struct {
	Method surface.Method
	Server *Server
	Roles  []string
	Files  []*surface.File
	Views  []any

	index lineIndex
}

var lockProducer = surface.Producer{Name: "fastassert-lock", Version: "1"}

// plainText reports whether s is 1 to max bytes of valid UTF-8 without control characters.
func plainText(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// RoleError is a declared role list that cannot be used. errors.Is matches its class:
// ErrInvalid for an empty list, more than 1000 roles or a role that fails surface.ValidID;
// ErrRoleOrder (from Update) for a role listed twice, two roles that differ only in letter
// case, or a role of the run missing from the list. Its text is the reason alone. Read and
// Encode report every class as a plain ErrInvalid.
type RoleError struct {
	class error
	msg   string
}

func (e *RoleError) Error() string { return e.msg }
func (e *RoleError) Unwrap() error { return e.class }

// roleIndex checks a declared role list (the one rule for Update, Read and Encode) and returns
// each role's position. dup is the class of a duplicate or case-only collision.
func roleIndex(roles []string, dup error) (map[string]int, error) {
	bad := func(class error, format string, a ...any) error {
		return &RoleError{class, fmt.Sprintf(format, a...)}
	}
	if len(roles) == 0 {
		return nil, bad(ErrInvalid, "roles must not be empty")
	}
	if len(roles) > maxRoles {
		return nil, bad(ErrInvalid, "%d roles; at most %d", len(roles), maxRoles)
	}
	pos := make(map[string]int, len(roles))
	folded := make(map[string]string, len(roles))
	for i, r := range roles {
		if !surface.ValidID(r) {
			return nil, bad(ErrInvalid, "role %q must be 1 to 64 characters of [A-Za-z0-9_-] and not a Windows device name", r)
		}
		if _, ok := pos[r]; ok {
			return nil, bad(dup, "role %q is listed twice", r)
		}
		if first, ok := folded[strings.ToLower(r)]; ok {
			return nil, bad(dup, "roles %q and %q differ only in letter case", first, r)
		}
		pos[r] = i
		folded[strings.ToLower(r)] = r
	}
	return pos, nil
}

// canonicalFiles returns files in canonical order (L14): by the role's position in roles, then
// by view in canon key order, with an empty default-view file from blank added for each
// declared role that has none, so the role survives a round trip.
func canonicalFiles(roles []string, files []*surface.File, blank func(role string) *surface.File) []*surface.File {
	pos := make(map[string]int, len(roles))
	for i, r := range roles {
		pos[r] = i
	}
	hasRole := make(map[string]bool, len(roles))
	for _, f := range files {
		hasRole[f.Role] = true
	}
	out := slices.Clone(files)
	for _, r := range roles {
		if !hasRole[r] {
			out = append(out, blank(r))
		}
	}
	slices.SortFunc(out, func(a, b *surface.File) int {
		if a.Role != b.Role {
			if c := pos[a.Role] - pos[b.Role]; c != 0 {
				return c
			}
			return canon.KeyCompare(a.Role, b.Role) // an undeclared role: Encode refuses it
		}
		return canon.KeyCompare(a.View, b.View)
	})
	return out
}

func checkServer(s *Server) error {
	if s == nil {
		return nil
	}
	if !plainText(s.Name, maxServerName) {
		return invalidf("server name %q must be 1 to %d bytes of text without control characters", s.Name, maxServerName)
	}
	if s.ProtocolVersions != nil && len(s.ProtocolVersions) == 0 {
		return invalidf("server protocolVersions must be left out when empty")
	}
	for i, v := range s.ProtocolVersions {
		if !plainText(v, maxProtoVersion) {
			return invalidf("server protocolVersion %q must be 1 to %d bytes of text without control characters", v, maxProtoVersion)
		}
		if i > 0 && !canon.KeyLess(s.ProtocolVersions[i-1], v) {
			return invalidf("server protocolVersions must be unique and in canonical order; %q follows %q", v, s.ProtocolVersions[i-1])
		}
	}
	return nil
}

func checkViews(views []any) error {
	for _, raw := range views {
		m, ok := raw.(map[string]any)
		if !ok {
			return invalidf("every views entry must be an object")
		}
		name, _ := m["name"].(string)
		if !surface.ValidID(name) {
			return invalidf("views name %q must be 1 to 64 characters of [A-Za-z0-9_-] and not a Windows device name", name)
		}
		for _, k := range [...]string{"from", "via"} {
			v, present := m[k]
			if !present {
				continue
			}
			s, ok := v.(string)
			if !ok || len(s) > maxViewText || !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
				return invalidf("views %q of view %q must be text of at most %d bytes without control characters", k, name, maxViewText)
			}
		}
	}
	return nil
}

// fileHeader returns a shallow copy of f with the fields every file of a lockfile shares.
func (l *Lock) fileHeader(f *surface.File) *surface.File {
	g := *f
	g.Method, g.RunID, g.Producer, g.Server = l.Method, lockRunID, lockProducer, nil
	return &g
}

// Set returns the lock as a surface.Set (RunID "lockfile", producer fastassert-lock 1), so one
// comparator serves lockfile-versus-run and base-versus-head (L14). Set.Roles is a copy of the
// declared order. Server carries the name only. The files share their entries with l, and are
// not meant to be passed to surface.Validate with a server block.
func (l *Lock) Set() *surface.Set {
	s := &surface.Set{Method: l.Method, RunID: lockRunID, Roles: append([]string{}, l.Roles...)}
	s.Files = make([]*surface.File, len(l.Files))
	for i, f := range l.Files {
		s.Files[i] = l.fileHeader(f)
	}
	if l.Server != nil {
		s.Server = &surface.Server{Name: l.Server.Name}
		s.ProtocolVersions = slices.Clone(l.Server.ProtocolVersions)
	}
	return s
}

// IsNewer reports whether err is Read refusing a lockfile written by a newer fastassert.
func IsNewer(err error) bool { return errors.Is(err, canon.ErrNewerVersion) }

// Read parses a lockfile. It refuses more than MaxLockBytes before parsing. It parses once,
// canonicalises in place, builds the model, and then Encodes it: the result must equal data

// byte for byte, which proves canonical form (L3, G9). It does not modify data.
func Read(data []byte) (*Lock, error) {
	if len(data) > MaxLockBytes {
		return nil, fmt.Errorf("%w: %d bytes; at most %d", ErrTooLarge, len(data), MaxLockBytes)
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
	if err := canon.Canonicalize(doc); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	l, err := fromDoc(doc)
	if err != nil {
		return nil, err
	}
	enc, err := encode(l, false) // the entries are already canonical, so they need no copy
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(enc, data) {
		return nil, ErrNotCanonical
	}
	if l.index, err = buildIndex(enc, l); err != nil {
		return nil, err
	}
	return l, nil
}

func strings1(v any, what string) ([]string, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, invalidf("%s must be an array", what)
	}
	out := make([]string, len(arr))
	for i, e := range arr {
		s, ok := e.(string)
		if !ok {
			return nil, invalidf("%s must hold strings", what)
		}
		out[i] = s
	}
	return out, nil
}

func fromDoc(doc map[string]any) (*Lock, error) {
	l := &Lock{}
	m, ok := doc["method"].(string)
	if !ok {
		return nil, invalidf("method must be a string")
	}
	l.Method = surface.Method(m)
	roles, err := strings1(doc["roles"], "roles")
	if err != nil {
		return nil, err
	}
	l.Roles = roles
	if sv, present := doc["server"]; present {
		sm := sv.(map[string]any) // Canonicalize checked the type
		l.Server = &Server{}
		for k, v := range sm {
			switch k {
			case "name":
				s, ok := v.(string)
				if !ok {
					return nil, invalidf("server name must be a string")
				}
				l.Server.Name = s
			case "protocolVersions":
				if l.Server.ProtocolVersions, err = strings1(v, "server protocolVersions"); err != nil {
					return nil, err
				}
			default:
				return nil, invalidf("server has unknown key %q", k)
			}
		}
		if _, ok := sm["name"]; !ok {
			return nil, invalidf("server needs a name")
		}
	}
	l.Views, _ = doc["views"].([]any)

	type pair struct{ role, view string }
	byPair := map[pair]*surface.File{}
	var order []pair
	file := func(role, view string) *surface.File {
		p := pair{role, view}
		f := byPair[p]
		if f == nil {
			f = &surface.File{Role: role, View: view, Method: l.Method, RunID: lockRunID, Producer: lockProducer}
			byPair[p] = f
			order = append(order, p)
		}
		return f
	}
	for _, a := range [...]struct {
		name string
		dst  func(f *surface.File) *[]any
	}{
		{"tools", func(f *surface.File) *[]any { return &f.Tools }},
		{"prompts", func(f *surface.File) *[]any { return &f.Prompts }},
		{"resources", func(f *surface.File) *[]any { return &f.Resources }},
	} {
		for _, raw := range doc[a.name].([]any) {
			e := raw.(map[string]any)
			role, _ := e["role"].(string)
			view, _ := e["view"].(string)
			dst := a.dst(file(role, view))
			*dst = append(*dst, e)
		}
	}
	for _, raw := range doc["evidence"].([]any) {
		e := raw.(map[string]any)
		role, _ := e["role"].(string)
		view, _ := e["view"].(string)
		item := surface.Evidence{}
		item.RuleID, _ = e["ruleId"].(string)
		item.Kind, _ = e["kind"].(string)
		item.Key, _ = e["key"].(string)
		item.Digest, _ = e["digest"].(string)
		f := file(role, view)
		f.Evidence = append(f.Evidence, item)
	}
	files := make([]*surface.File, len(order))
	for i, p := range order {
		files[i] = byPair[p]
	}
	l.Files = canonicalFiles(roles, files, func(r string) *surface.File { return file(r, surface.DefaultView) })
	return l, nil
}

// Encode returns the canonical bytes of l, the inverse of Read: every check Read makes is made
// here, files and entries are sorted into canonical order, and l is not modified.
func Encode(l *Lock) ([]byte, error) { return encode(l, true) }

// encode is Encode; with copyEntries false it hands the entries to canon as they are, which
// is safe only for entries that are already canonical (canon then changes nothing in them).
func encode(l *Lock, copyEntries bool) ([]byte, error) {
	if l == nil {
		return nil, invalidf("nil lock")
	}
	if _, err := roleIndex(l.Roles, ErrInvalid); err != nil {
		return nil, invalidf("%v", err)
	}
	if err := checkServer(l.Server); err != nil {
		return nil, err
	}
	if err := checkViews(l.Views); err != nil {
		return nil, err
	}
	type pair struct{ role, view string }
	seen := make(map[pair]bool, len(l.Files))
	var tools, prompts, resources, evidence []any
	for _, f := range l.Files {
		if f == nil {
			return nil, invalidf("nil file")
		}
		if err := surface.Validate(l.fileHeader(f)); err != nil {
			return nil, fmt.Errorf("%w: role %q view %q: %w", ErrInvalid, f.Role, f.View, err)
		}
		p := pair{f.Role, f.View}
		if seen[p] {
			return nil, invalidf("role %q view %q appears in more than one file", f.Role, f.View)
		}
		seen[p] = true
		if copyEntries {
			tools = appendCopies(tools, f, f.Tools)
			prompts = appendCopies(prompts, f, f.Prompts)
			resources = appendCopies(resources, f, f.Resources)
		} else {
			tools = append(tools, f.Tools...)
			prompts = append(prompts, f.Prompts...)
			resources = append(resources, f.Resources...)
		}
		for _, e := range f.Evidence {
			item := map[string]any{"role": f.Role, "view": f.View, "ruleId": e.RuleID, "kind": e.Kind, "key": e.Key}
			if e.Digest != "" {
				item["digest"] = e.Digest
			}
			evidence = append(evidence, item)
		}
	}
	roles := make([]any, len(l.Roles))
	for i, r := range l.Roles {
		roles[i] = r
	}
	doc := map[string]any{
		"schemaVersion": float64(surface.SchemaVersion),
		"method":        string(l.Method),
		"roles":         roles,
		"tools":         orEmpty(tools),
		"prompts":       orEmpty(prompts),
		"resources":     orEmpty(resources),
		"evidence":      orEmpty(evidence),
		"views":         orEmpty(slices.Clone(l.Views)),
	}
	if s := l.Server; s != nil {
		sm := map[string]any{"name": s.Name}
		if len(s.ProtocolVersions) > 0 {
			pv := make([]any, len(s.ProtocolVersions))
			for i, v := range s.ProtocolVersions {
				pv[i] = v
			}
			sm["protocolVersions"] = pv
		}
		doc["server"] = sm
	}
	if err := canon.Canonicalize(doc); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	// A lockfile Read would refuse for its value count is not written either.
	if n := canon.CountValues(doc); n > MaxValues {
		return nil, fmt.Errorf("%w: %w: %d values; at most %d", ErrTooLarge, canon.ErrTooManyValues, n, MaxValues)
	}
	// PrettyLimit bounds the bytes before the trailing newline.
	b, err := canon.PrettyLimit(doc, canon.LockOrder, MaxLockBytes-1)
	if errors.Is(err, canon.ErrTooLarge) {
		return nil, fmt.Errorf("%w: more than %d bytes encoded", ErrTooLarge, MaxLockBytes)
	}
	if err != nil {
		return nil, invalidf("%v", err)
	}
	return b, nil
}

func orEmpty(a []any) []any {
	if a == nil {
		return []any{}
	}
	return a
}

// appendCopies appends copies of entries that canon may modify: the entry map and the top
// level of its inputSchema, where canon removes $schema and $id. Role and view are filled in
// from f when missing, which Encode has already validated.
func appendCopies(dst []any, f *surface.File, in []any) []any {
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
		dst = append(dst, c)
	}
	return dst
}
