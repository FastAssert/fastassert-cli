package lock

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

var update = flag.Bool("update", false, "regenerate testdata/golden/*.lock from *.in.json")

var goldenNames = []string{"two-roles", "with-evidence", "empty-role", "server", "views", "workflow-command"}

func golden(t *testing.T, name string) []byte {
	t.Helper()
	in := filepath.Join("testdata", "golden", name+".in.json")
	out := filepath.Join("testdata", "golden", name+".lock")
	if *update {
		src, err := os.ReadFile(in) //nolint:gosec // G304: a fixed testdata path
		if err != nil {
			t.Fatal(err)
		}
		b, err := canon.CanonicalLock(src)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := os.WriteFile(out, b, 0o600); err != nil { //nolint:gosec // G703: a fixed testdata path
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(out) //nolint:gosec // G304: a fixed testdata path
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReadEncodeGolden(t *testing.T) {
	for _, name := range goldenNames {
		t.Run(name, func(t *testing.T) {
			b := golden(t, name)
			l, err := Read(b)
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			enc, err := Encode(l)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if !bytes.Equal(enc, b) {
				t.Fatalf("Encode(Read(b)) differs from b:\n%s", enc)
			}
			l2, err := Read(enc)
			if err != nil {
				t.Fatalf("second Read: %v", err)
			}
			if fmt.Sprint(l2.Roles) != fmt.Sprint(l.Roles) || len(l2.Files) != len(l.Files) {
				t.Fatalf("second Read differs")
			}
		})
	}
}

func fileOf(t *testing.T, l *Lock, role, view string) *surface.File {
	t.Helper()
	for _, f := range l.Files {
		if f.Role == role && f.View == view {
			return f
		}
	}
	t.Fatalf("no file for %q %q", role, view)
	return nil
}

func TestReadModel(t *testing.T) {
	l, err := Read(golden(t, "two-roles"))
	if err != nil {
		t.Fatal(err)
	}
	if l.Method != surface.MethodTest || fmt.Sprint(l.Roles) != "[viewer admin]" {
		t.Fatalf("method %q roles %v", l.Method, l.Roles)
	}
	if l.Server == nil || l.Server.Name != "demo" || l.Server.ProtocolVersions != nil {
		t.Fatalf("server %+v", l.Server)
	}
	if len(l.Files) != 2 || l.Files[0].Role != "viewer" || l.Files[1].Role != "admin" {
		t.Fatalf("files not in role order: %v", l.Files)
	}
	adm := fileOf(t, l, "admin", "default")
	if len(adm.Tools) != 2 || len(adm.Resources) != 1 || len(adm.Prompts) != 0 {
		t.Fatalf("admin file: %d tools %d resources", len(adm.Tools), len(adm.Resources))
	}
	if adm.Method != surface.MethodTest || adm.RunID != "lockfile" || adm.Producer != (surface.Producer{Name: "fastassert-lock", Version: "1"}) {
		t.Fatalf("file header %+v", adm)
	}

	l, err = Read(golden(t, "with-evidence"))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Files) != 2 {
		t.Fatalf("want default and repos files, got %d", len(l.Files))
	}
	if n := len(fileOf(t, l, "viewer", "default").Evidence); n != 2 {
		t.Fatalf("default evidence %d", n)
	}
	if n := len(fileOf(t, l, "viewer", "repos").Evidence); n != 1 {
		t.Fatalf("repos evidence %d", n)
	}

	l, err = Read(golden(t, "empty-role"))
	if err != nil {
		t.Fatal(err)
	}
	e := fileOf(t, l, "empty", "default")
	if len(e.Tools)+len(e.Prompts)+len(e.Resources)+len(e.Evidence) != 0 || len(l.Files) != 3 {
		t.Fatalf("empty role file wrong: %d files", len(l.Files))
	}

	l, err = Read(golden(t, "server"))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(l.Server.ProtocolVersions) != "[2024-11-05 2025-06-18]" {
		t.Fatalf("protocolVersions %v", l.Server.ProtocolVersions)
	}

	l, err = Read(golden(t, "views"))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Views) != 2 || len(l.Files) != 3 {
		t.Fatalf("views %d files %d", len(l.Views), len(l.Files))
	}
}

// lockDoc returns a valid lockfile document that tests mutate before encoding it, bypassing
// Canonicalize so that invalid content reaches Read in canonical layout.
func lockDoc() map[string]any {
	tool := func(role, name string) any {
		return map[string]any{"role": role, "view": "default", "name": name, "inputSchema": map[string]any{}}
	}
	return map[string]any{
		"schemaVersion": float64(1), "method": "test",
		"roles":     []any{"viewer", "admin"},
		"tools":     []any{tool("viewer", "a"), tool("viewer", "b"), tool("admin", "a")},
		"prompts":   []any{},
		"resources": []any{},
		"evidence":  []any{},
		"views":     []any{},
	}
}

func pretty(t *testing.T, d map[string]any) []byte {
	t.Helper()
	b, err := canon.Pretty(d, canon.LockOrder)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReadBaseDoc(t *testing.T) {
	if _, err := Read(pretty(t, lockDoc())); err != nil {
		t.Fatalf("base document refused: %v", err)
	}
}

func TestReadRefuses(t *testing.T) {
	long := strings.Repeat("a", 1025)
	digest := "sha256:" + strings.Repeat("0", 64)
	manyRoles := make([]any, 1001)
	for i := range manyRoles {
		manyRoles[i] = fmt.Sprintf("r%d", i)
	}
	manyTools := make([]any, surface.MaxTools+1)
	for i := range manyTools {
		manyTools[i] = map[string]any{"role": "viewer", "view": "default", "name": fmt.Sprintf("t%d", i)}
	}
	ev := func(m map[string]any) []any {
		return []any{m}
	}
	type mut func(d map[string]any)
	srv := func(m map[string]any) mut { return func(d map[string]any) { d["server"] = m } }
	cases := []struct {
		name string
		mut  mut
		want error
	}{
		{"schema version 2", func(d map[string]any) { d["schemaVersion"] = float64(2) }, ErrInvalid},
		{"unknown method", func(d map[string]any) { d["method"] = "scan" }, ErrInvalid},
		{"missing method", func(d map[string]any) { delete(d, "method") }, ErrInvalid},
		{"unknown top key", func(d map[string]any) { d["extra"] = "x" }, ErrInvalid},
		{"role with ESC", func(d map[string]any) { d["roles"] = []any{"viewer", "ad\x1bmin"} }, ErrInvalid},
		{"role path", func(d map[string]any) { d["roles"] = []any{"viewer", "../x"} }, ErrInvalid},
		{"role device name", func(d map[string]any) { d["roles"] = []any{"viewer", "nul"} }, ErrInvalid},
		{"roles equal under EqualFold", func(d map[string]any) { d["roles"] = []any{"viewer", "admin", "Admin"} }, ErrInvalid},
		{"more than 1000 roles", func(d map[string]any) { d["roles"] = manyRoles; d["tools"] = []any{} }, ErrInvalid},
		{"no roles", func(d map[string]any) { d["roles"] = []any{} }, ErrInvalid},
		{"server unknown key", srv(map[string]any{"name": "s", "version": "1"}), ErrInvalid},
		{"server without name", srv(map[string]any{"protocolVersions": []any{"a"}}), ErrInvalid},
		{"server empty name", srv(map[string]any{"name": ""}), ErrInvalid},
		{"server name control", srv(map[string]any{"name": "a\x07b"}), ErrInvalid},
		{"server name not string", srv(map[string]any{"name": float64(1)}), ErrInvalid},
		{"server not object", func(d map[string]any) { d["server"] = "s" }, ErrInvalid},
		{"protocolVersions empty list", srv(map[string]any{"name": "s", "protocolVersions": []any{}}), ErrInvalid},
		{"protocolVersions empty string", srv(map[string]any{"name": "s", "protocolVersions": []any{""}}), ErrInvalid},
		{"protocolVersions unsorted", srv(map[string]any{"name": "s", "protocolVersions": []any{"b", "a"}}), ErrInvalid},
		{"protocolVersions duplicate", srv(map[string]any{"name": "s", "protocolVersions": []any{"a", "a"}}), ErrInvalid},
		{"protocolVersions too long", srv(map[string]any{"name": "s", "protocolVersions": []any{strings.Repeat("a", 129)}}), ErrInvalid},
		{"protocolVersions control", srv(map[string]any{"name": "s", "protocolVersions": []any{"a\nb"}}), ErrInvalid},
		{"protocolVersions not strings", srv(map[string]any{"name": "s", "protocolVersions": []any{float64(1)}}), ErrInvalid},
		{"protocolVersions not a list", srv(map[string]any{"name": "s", "protocolVersions": "a"}), ErrInvalid},
		{"views name invalid", func(d map[string]any) {
			d["views"] = []any{map[string]any{"role": "viewer", "name": "../x", "from": "default", "via": "v"}}
		}, ErrInvalid},
		{"views from too long", func(d map[string]any) {
			d["views"] = []any{map[string]any{"role": "viewer", "name": "v", "from": long, "via": "v"}}
		}, ErrInvalid},
		{"views via control", func(d map[string]any) {
			d["views"] = []any{map[string]any{"role": "viewer", "name": "v", "from": "default", "via": "a\x1bb"}}
		}, ErrInvalid},
		{"views from not string", func(d map[string]any) {
			d["views"] = []any{map[string]any{"role": "viewer", "name": "v", "from": float64(1)}}
		}, ErrInvalid},
		{"views undeclared role", func(d map[string]any) {
			d["views"] = []any{map[string]any{"role": "ghost", "name": "v"}}
		}, ErrInvalid},
		{"evidence undeclared role", func(d map[string]any) {
			d["evidence"] = ev(map[string]any{"role": "ghost", "view": "default", "ruleId": surface.RulePaginationUnbounded, "kind": "tools", "key": ""})
		}, ErrInvalid},
		{"evidence view invalid", func(d map[string]any) {
			d["evidence"] = ev(map[string]any{"role": "viewer", "view": "../x", "ruleId": surface.RulePaginationUnbounded, "kind": "tools", "key": ""})
		}, ErrInvalid},
		{"evidence digest on pagination-unbounded", func(d map[string]any) {
			d["evidence"] = ev(map[string]any{"role": "viewer", "view": "default", "ruleId": surface.RulePaginationUnbounded, "kind": "tools", "key": "", "digest": digest})
		}, ErrInvalid},
		{"evidence unknown rule", func(d map[string]any) {
			d["evidence"] = ev(map[string]any{"role": "viewer", "view": "default", "ruleId": "X.y", "kind": "tools", "key": "k"})
		}, ErrInvalid},
		{"evidence missing digest", func(d map[string]any) {
			d["evidence"] = ev(map[string]any{"role": "viewer", "view": "default", "ruleId": surface.RuleDescriptionTruncated, "kind": "tools", "key": "k"})
		}, ErrInvalid},
		{"evidence duplicate", func(d map[string]any) {
			e := map[string]any{"role": "viewer", "view": "default", "ruleId": surface.RulePaginationUnbounded, "kind": "tools", "key": ""}
			d["evidence"] = []any{e, e}
		}, ErrInvalid},
		{"tool name invalid", func(d map[string]any) {
			d["tools"] = []any{map[string]any{"role": "viewer", "view": "default", "name": "a b"}}
		}, ErrInvalid},
		{"tool description too big", func(d map[string]any) {
			d["tools"] = []any{map[string]any{"role": "viewer", "view": "default", "name": "a", "description": strings.Repeat("x", surface.MaxDescription+1)}}
		}, ErrInvalid},
		{"too many tools in one file", func(d map[string]any) { d["tools"] = manyTools }, ErrInvalid},
		{"entry view invalid", func(d map[string]any) {
			d["tools"] = []any{map[string]any{"role": "viewer", "view": "a/b", "name": "a"}}
		}, ErrInvalid},
		{"entry view empty", func(d map[string]any) {
			d["tools"] = []any{map[string]any{"role": "viewer", "view": "", "name": "a"}}
		}, ErrInvalid},
		{"undeclared entry role", func(d map[string]any) {
			d["tools"] = []any{map[string]any{"role": "ghost", "view": "default", "name": "a"}}
		}, ErrInvalid},
		{"duplicate tool", func(d map[string]any) {
			t1 := map[string]any{"role": "viewer", "view": "default", "name": "a"}
			d["tools"] = []any{t1, map[string]any{"role": "viewer", "view": "default", "name": "a"}}
		}, ErrInvalid},
		{"entry moved", func(d map[string]any) {
			ts := d["tools"].([]any)
			ts[0], ts[1] = ts[1], ts[0]
		}, ErrNotCanonical},
		{"role order differs from tool order", func(d map[string]any) { d["roles"] = []any{"admin", "viewer"} }, ErrNotCanonical},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := lockDoc()
			c.mut(d)
			b, err := canon.Pretty(d, canon.LockOrder)
			if err != nil {
				t.Fatalf("test document: %v", err)
			}
			l, err := Read(b)
			if err == nil {
				t.Fatalf("Read accepted it: %+v", l)
			}
			if !errors.Is(err, c.want) {
				t.Fatalf("error %v, want %v", err, c.want)
			}
		})
	}

	raw := []struct {
		name string
		b    []byte
		want error
	}{
		{"merge markers", []byte("<<<<<<< ours\n{}\n=======\n{}\n>>>>>>> theirs\n"), ErrInvalid},
		{"empty input", nil, ErrInvalid},
		{"trailing data", append(pretty(t, lockDoc()), '{'), ErrInvalid},
		{"top level array", []byte("[]\n"), ErrInvalid},
		{"duplicate key", []byte(`{"schemaVersion":1,"schemaVersion":1}`), ErrInvalid},
		{"CRLF", bytes.ReplaceAll(pretty(t, lockDoc()), []byte("\n"), []byte("\r\n")), ErrNotCanonical},
		{"no trailing newline", bytes.TrimSuffix(pretty(t, lockDoc()), []byte("\n")), ErrNotCanonical},
		{"compact", mustCompact(t, lockDoc()), ErrNotCanonical},
		{"over 64 MiB", make([]byte, MaxLockBytes+1), ErrTooLarge},
	}
	for _, c := range raw {
		t.Run(c.name, func(t *testing.T) {
			_, err := Read(c.b)
			if !errors.Is(err, c.want) {
				t.Fatalf("error %v, want %v", err, c.want)
			}
		})
	}
}

func mustCompact(t *testing.T, d map[string]any) []byte {
	t.Helper()
	b, err := canon.Compact(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNotCanonicalMessage(t *testing.T) {
	_, err := Read(bytes.ReplaceAll(pretty(t, lockDoc()), []byte("\n"), []byte("\r\n")))
	want := "fastassert.lock is not in canonical form; rerun the tests and fastassert lock --update"
	if err == nil || err.Error() != want {
		t.Fatalf("message %v", err)
	}
}

func TestRefusalNamesAreQuoted(t *testing.T) {
	d := lockDoc()
	d["roles"] = []any{"ad\x1bmin"}
	d["tools"] = []any{}
	_, err := Read(pretty(t, d))
	if err == nil || strings.ContainsRune(err.Error(), 0x1b) || !strings.Contains(err.Error(), `\x1b`) {
		t.Fatalf("name not quoted: %q", err)
	}
}

func lineText(t *testing.T, b []byte, n int) string {
	t.Helper()
	lines := strings.Split(string(b), "\n")
	if n < 1 || n > len(lines) {
		t.Fatalf("line %d out of range (%d lines)", n, len(lines))
	}
	return lines[n-1]
}

func TestLineIndex(t *testing.T) {
	hostile := "evil\n\"tools\": [\n{\n  \"resources\": [ ]"
	d := lockDoc()
	d["roles"] = []any{"viewer", "empty", "admin"}
	d["tools"] = []any{
		map[string]any{"role": "viewer", "view": "default", "name": "a", "description": hostile},
		map[string]any{"role": "viewer", "view": "default", "name": "tools", "description": "\"tools\": [ {"},
		map[string]any{"role": "admin", "view": "default", "name": "a"},
	}
	d["prompts"] = []any{map[string]any{"role": "admin", "view": "docs", "name": "p"}}
	d["resources"] = []any{
		map[string]any{"role": "admin", "view": "default", "uriTemplate": "t://{x}"},
		map[string]any{"role": "admin", "view": "default", "uri": "u://1", "name": "n"},
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	d["evidence"] = []any{
		map[string]any{"role": "viewer", "view": "default", "ruleId": surface.RulePaginationUnbounded, "kind": "tools", "key": ""},
		map[string]any{"role": "admin", "view": "docs", "ruleId": surface.RuleDescriptionTruncated, "kind": "prompts", "key": "p", "digest": digest},
	}
	b := pretty(t, d)
	l, err := Read(b)
	if err != nil {
		t.Fatal(err)
	}
	elem := func(kind, role, view, key, wantField string) {
		t.Helper()
		n := l.EntryLine(kind, role, view, key)
		if n == 0 {
			t.Fatalf("%s %s %s %q: no line", kind, role, view, key)
		}
		if got := lineText(t, b, n); got != "    {" {
			t.Fatalf("%s %s %s %q: line %d is %q", kind, role, view, key, n, got)
		}
		found := false
		for i := 1; i <= 8; i++ {
			if lineText(t, b, n+i) == wantField {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s %s %s %q: %q not within the entry at line %d", kind, role, view, key, wantField, n)
		}
		// The entry is the one named: its role and view lines come first.
		if got := lineText(t, b, n+1); got != `      "role": "`+role+`",` {
			t.Fatalf("%s %s %s %q: role line %q", kind, role, view, key, got)
		}
	}
	elem("tools", "viewer", "default", "a", `      "name": "a",`)
	elem("tools", "viewer", "default", "tools", `      "name": "tools",`)
	elem("tools", "admin", "default", "a", `      "name": "a"`)
	elem("prompts", "admin", "docs", "p", `      "name": "p"`)
	elem("resources", "admin", "default", "u://1", `      "uri": "u://1"`)
	elem("resources", "admin", "default", "t://{x}", `      "uriTemplate": "t://{x}"`)
	for _, miss := range [][4]string{
		{"tools", "viewer", "default", "nope"}, {"tools", "empty", "default", "a"},
		{"tools", "ghost", "default", "a"}, {"tools", "viewer", "other", "a"},
		{"widgets", "viewer", "default", "a"}, {"prompts", "viewer", "default", "p"},
	} {
		if n := l.EntryLine(miss[0], miss[1], miss[2], miss[3]); n != 0 {
			t.Fatalf("%v: want 0, got %d", miss, n)
		}
	}

	for _, k := range []string{"schemaVersion", "method", "roles", "tools", "prompts", "resources", "evidence", "views"} {
		n := l.topLine(k)
		if n == 0 || !strings.HasPrefix(lineText(t, b, n), `  "`+k+`": `) {
			t.Fatalf("topLine(%q) = %d: %q", k, n, lineText(t, b, n))
		}
	}
	if l.topLine("server") != 0 || l.topLine("nope") != 0 {
		t.Fatal("topLine of an absent key must be 0")
	}
	for _, k := range []string{"roles", "tools", "prompts", "resources", "evidence"} {
		n := l.closeLine(k)
		if n == 0 || strings.TrimSuffix(lineText(t, b, n), ",") != "  ]" {
			t.Fatalf("closeLine(%q) = %d: %q", k, n, lineText(t, b, n))
		}
	}
	if l.closeLine("views") != 0 {
		t.Fatal("an empty array has no closing line")
	}
	for _, r := range []string{"viewer", "empty", "admin"} {
		n := l.RoleLine(r)
		if n == 0 || strings.TrimSuffix(lineText(t, b, n), ",") != `    "`+r+`"` {
			t.Fatalf("RoleLine(%q) = %d: %q", r, n, lineText(t, b, n))
		}
	}
	if l.RoleLine("ghost") != 0 {
		t.Fatal("RoleLine of an unknown role must be 0")
	}
	n := l.EvidenceLine("admin", "docs", surface.Evidence{RuleID: surface.RuleDescriptionTruncated, Kind: "prompts", Key: "p", Digest: digest})
	if n == 0 || lineText(t, b, n) != "    {" || lineText(t, b, n+1) != `      "role": "admin",` {
		t.Fatalf("EvidenceLine = %d", n)
	}
	n = l.EvidenceLine("viewer", "default", surface.Evidence{RuleID: surface.RulePaginationUnbounded, Kind: "tools"})
	if n == 0 || lineText(t, b, n+1) != `      "role": "viewer",` {
		t.Fatalf("EvidenceLine without digest = %d", n)
	}
	if l.EvidenceLine("viewer", "default", surface.Evidence{RuleID: "no"}) != 0 || l.EvidenceLine("ghost", "x", surface.Evidence{}) != 0 {
		t.Fatal("absent evidence must be line 0")
	}
}

func TestLineIndexRejectsMismatch(t *testing.T) {
	raw := golden(t, "two-roles")
	l, err := Read(raw)
	if err != nil {
		t.Fatal(err)
	}
	// A model that no longer matches its bytes: one tool fewer than the lines show.
	l.Files[0].Tools = l.Files[0].Tools[:len(l.Files[0].Tools)-1]
	if _, err := buildIndex(raw, l); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mismatch accepted: %v", err)
	}
	if _, err := buildIndex([]byte("{}\n"), l); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing top lines accepted: %v", err)
	}
}

func TestEntryLineWithoutIndex(t *testing.T) {
	l := &Lock{Method: surface.MethodTest, Roles: []string{"viewer"}}
	if l.EntryLine("tools", "viewer", "default", "a") != 0 || l.topLine("tools") != 0 || l.RoleLine("viewer") != 0 {
		t.Fatal("a Lock that was not read has no lines")
	}
}

func TestLockSetRoundTrip(t *testing.T) {
	for _, name := range goldenNames {
		t.Run(name, func(t *testing.T) {
			l, err := Read(golden(t, name))
			if err != nil {
				t.Fatal(err)
			}
			s := l.Set()
			if s.Method != l.Method || s.RunID != "lockfile" || fmt.Sprint(s.Roles) != fmt.Sprint(l.Roles) {
				t.Fatalf("set header %+v", s)
			}
			if len(s.Files) != len(l.Files) {
				t.Fatalf("files %d vs %d", len(s.Files), len(l.Files))
			}
			for _, f := range s.Files {
				if f.Server != nil {
					t.Fatal("lock files carry no server block")
				}
				if err := surface.Validate(f); err != nil {
					t.Fatalf("%s %s: %v", f.Role, f.View, err)
				}
			}
			if _, err := surface.Merge(s.Files); err != nil {
				t.Fatalf("Merge of the lock's files: %v", err)
			}
			if (l.Server == nil) != (s.Server == nil) {
				t.Fatalf("server %v vs %v", l.Server, s.Server)
			}
			if l.Server != nil {
				if s.Server.Name != l.Server.Name || fmt.Sprint(s.ProtocolVersions) != fmt.Sprint(l.Server.ProtocolVersions) {
					t.Fatalf("set server %+v %v", s.Server, s.ProtocolVersions)
				}
			}
			// Roles are a copy.
			s.Roles[0] = "changed"
			if l.Roles[0] == "changed" {
				t.Fatal("Set().Roles aliases the lock")
			}
			// The set keeps the lock's entries: Entries lists as many as the model holds.
			n := 0
			for _, f := range l.Files {
				n += len(f.Tools) + len(f.Prompts) + len(f.Resources)
			}
			if got := len(l.Set().Entries()); got != n {
				t.Fatalf("Entries %d, want %d", got, n)
			}
		})
	}
}

func TestEncodeRefuses(t *testing.T) {
	good := func() *Lock {
		l, err := Read(golden(t, "two-roles"))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	cases := []struct {
		name string
		mut  func(l *Lock)
	}{
		{"bad method", func(l *Lock) { l.Method = "scan" }},
		{"no roles", func(l *Lock) { l.Roles = nil }},
		{"bad role", func(l *Lock) { l.Roles[0] = "a/b" }},
		{"file with undeclared role", func(l *Lock) { l.Files[0].Role = "ghost" }},
		{"file with bad view", func(l *Lock) { l.Files[0].View = "a b" }},
		{"nil file", func(l *Lock) { l.Files[0] = nil }},
		{"duplicate file", func(l *Lock) { l.Files = append(l.Files, l.Files[0]) }},
		{"server without name", func(l *Lock) { l.Server = &Server{} }},
		{"bad views entry", func(l *Lock) { l.Views = []any{"x"} }},
		{"bad tool", func(l *Lock) { l.Files[0].Tools = []any{map[string]any{"name": "a b"}} }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := good()
			c.mut(l)
			if _, err := Encode(l); !errors.Is(err, ErrInvalid) {
				t.Fatalf("error %v", err)
			}
		})
	}
	if _, err := Encode(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil lock: %v", err)
	}
}

func TestEncodeDoesNotModifyLock(t *testing.T) {
	l, err := Read(golden(t, "two-roles"))
	if err != nil {
		t.Fatal(err)
	}
	l.Files[1].Tools[0].(map[string]any)["description"] = "x\r\n"
	before, _ := canon.Compact(l.Files[1].Tools[0])
	b, err := Encode(l)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := canon.Compact(l.Files[1].Tools[0])
	if !bytes.Equal(before, after) {
		t.Fatalf("Encode changed an entry: %s -> %s", before, after)
	}
	if !strings.Contains(string(b), `"description": "x"`) {
		t.Fatal("description not normalised in output")
	}
}

func TestEncodeSortsModel(t *testing.T) {
	// A model built by hand in any order encodes to the canonical bytes.
	want := golden(t, "two-roles")
	l, err := Read(want)
	if err != nil {
		t.Fatal(err)
	}
	for i, j := 0, len(l.Files)-1; i < j; i, j = i+1, j-1 {
		l.Files[i], l.Files[j] = l.Files[j], l.Files[i]
	}
	got, err := Encode(l)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("reversed files encode differently:\n%s", got)
	}
}

// bigLock builds a lock of about target bytes made of many small entries: every entry becomes
// a map.
func bigLock(t testing.TB, target int) []byte {
	t.Helper()
	return sizedLock(t, target, func(v int) *surface.File {
		f := &surface.File{Role: "viewer", View: fmt.Sprintf("v%d", v)}
		for i := 0; i < 2000; i++ {
			f.Tools = append(f.Tools, map[string]any{"name": fmt.Sprintf("tool_%d", i), "description": "d", "inputSchema": map[string]any{"type": "object"}})
		}
		return f
	})
}

// wideLock builds a lock of about target bytes that is one tool whose inputSchema holds one
// object with very many short keys: the worst case for key sorting.
func wideLock(t testing.TB, target int) []byte {
	t.Helper()
	n := target / 26 // an entry takes about 26 bytes once encoded
	props := make(map[string]any, n)
	for i := 0; i < n; i++ {
		props[fmt.Sprintf("k%d", i)] = map[string]any{}
	}
	l := &Lock{Method: surface.MethodTest, Roles: []string{"viewer"}, Files: []*surface.File{{
		Role: "viewer", View: surface.DefaultView,
		Tools: []any{map[string]any{"name": "t", "inputSchema": map[string]any{"type": "object", "properties": props}}},
	}}}
	b, err := Encode(l)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sizedLock(t testing.TB, target int, file func(v int) *surface.File) []byte {
	t.Helper()
	l := &Lock{Method: surface.MethodTest, Roles: []string{"viewer"}, Files: []*surface.File{file(0)}}
	one, err := Encode(l)
	if err != nil {
		t.Fatal(err)
	}
	for v := 1; v*len(one) < target; v++ {
		l.Files = append(l.Files, file(v))
	}
	b, err := Encode(l)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func allocOf(t testing.TB, b []byte) uint64 {
	t.Helper()
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	l, err := Read(b)
	if err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&m1)
	runtime.KeepAlive(l)
	return m1.TotalAlloc - m0.TotalAlloc
}

// readAllocBudget8MiB is the TotalAlloc ceiling of Read on an 8 MiB lock of either shape: the
// worse shape (many tools) measured 119 MB (145 MB under -race), so this leaves over 25% headroom.
const readAllocBudget8MiB = 190_000_000

func TestReadMemory(t *testing.T) {
	for _, shape := range []struct {
		name  string
		build func(testing.TB, int) []byte
	}{{"many tools", bigLock}, {"wide object", wideLock}} {
		t.Run(shape.name, func(t *testing.T) {
			b8, b4 := shape.build(t, 8<<20), shape.build(t, 4<<20)
			a8, a4 := allocOf(t, b8), allocOf(t, b4)
			t.Logf("Read of %d bytes allocated %d (%.1fx); %d bytes allocated %d (%.1fx)",
				len(b8), a8, float64(a8)/float64(len(b8)), len(b4), a4, float64(a4)/float64(len(b4)))
			if a8 > readAllocBudget8MiB {
				t.Fatalf("Read allocated %d bytes for %d, budget %d", a8, len(b8), uint64(readAllocBudget8MiB))
			}
			// Linear: the allocation per input byte stays within 1.6x between the two sizes.
			r8, r4 := float64(a8)/float64(len(b8)), float64(a4)/float64(len(b4))
			if r8 > 1.6*r4 || r4 > 1.6*r8 {
				t.Fatalf("allocation per byte not steady: %.2f at %d, %.2f at %d", r8, len(b8), r4, len(b4))
			}
		})
	}
}

func TestReadMemoryBig(t *testing.T) {
	if os.Getenv("FASTASSERT_BIG") != "1" {
		t.Skip("set FASTASSERT_BIG=1 for the 64 MiB run")
	}
	for name, build := range map[string]func(testing.TB, int) []byte{"many tools": bigLock, "wide object": wideLock} {
		b := build(t, MaxLockBytes-(1<<20))
		a := allocOf(t, b)
		t.Logf("%s: Read of %d bytes allocated %d (%.1fx)", name, len(b), a, float64(a)/float64(len(b)))
	}
}

func TestViewsExtraKeyRoundTrips(t *testing.T) {
	d := lockDoc()
	d["views"] = []any{map[string]any{"role": "viewer", "name": "issues", "from": "default", "via": "v", "x-later": map[string]any{"a": []any{float64(1)}}}}
	b := pretty(t, d)
	l, err := Read(b)
	if err != nil {
		t.Fatalf("a views entry with an extra key was refused: %v", err)
	}
	enc, err := Encode(l)
	if err != nil || !bytes.Equal(enc, b) {
		t.Fatalf("extra key did not round-trip: %v", err)
	}
}

// TestReadTooManyValues (cli#46 Part B): a lockfile holds at most MaxValues (1<<20) JSON values.
// At the cap the document parses (and is refused only as no lockfile); one more is too large.
func TestReadTooManyValues(t *testing.T) {
	if MaxValues != 1<<20 {
		t.Fatalf("MaxValues = %d, want 1<<20 (TECH-SPEC B5)", MaxValues)
	}
	at := []byte(`{"x":[` + strings.Repeat("0,", MaxValues-3) + `0]}`) // object, array, elements
	if _, err := Read(at); errors.Is(err, ErrTooLarge) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("at the cap: got %v, want ErrInvalid (not a lockfile), not ErrTooLarge", err)
	}
	over := []byte(`{"x":[` + strings.Repeat("0,", MaxValues-2) + `0]}`)
	_, err := Read(over)
	if !errors.Is(err, ErrTooLarge) || !errors.Is(err, canon.ErrTooManyValues) || errors.Is(err, ErrInvalid) {
		t.Fatalf("one over the cap: got %v, want ErrTooLarge wrapping canon.ErrTooManyValues", err)
	}
}

func TestEncodeTooManyValues(t *testing.T) {
	l, err := Read(golden(t, "two-roles"))
	if err != nil {
		t.Fatal(err)
	}
	// The lockfile with an empty x holds base values; an x of MaxValues-base more is exactly at
	// the cap and is written, and reads back; one more is refused (cli#46 Part B).
	withX := func(n int) ([]byte, error) {
		l.Files[0].Tools = []any{map[string]any{"name": "t", "inputSchema": map[string]any{"x": make([]any, n)}}}
		return Encode(l)
	}
	b, err := withX(0)
	if err != nil {
		t.Fatal(err)
	}
	v, err := canon.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	n := MaxValues - canon.CountValues(v)
	if b, err = withX(n); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	if _, err := Read(b); err != nil {
		t.Fatalf("at the cap, read back: %v", err)
	}
	_, err = withX(n + 1)
	if !errors.Is(err, ErrTooLarge) || !errors.Is(err, canon.ErrTooManyValues) {
		t.Fatalf("one over the cap: got %v, want ErrTooLarge wrapping canon.ErrTooManyValues", err)
	}
}

func TestReadHostileMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates hundreds of MB")
	}
	data := []byte(`{"x":[` + strings.Repeat("0,", MaxValues) + `0]}`)
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	_, err := Read(data)
	runtime.ReadMemStats(&m1)
	grown := m1.TotalAlloc - m0.TotalAlloc
	t.Logf("Read of %d bytes with MaxValues+2 values allocated %d bytes (%d MiB)", len(data), grown, grown>>20)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
	if limit := uint64(MaxValues) * 300; grown > limit {
		t.Errorf("allocated %d bytes, want at most %d", grown, limit)
	}
}

// cli#45: no golden lockfile holds a raw "##[" (GitHub's legacy command parser acts on it in a
// log line, e.g. a git diff of the lockfile in CI); workflow-command pins the escaped form.
func TestGoldenHasNoWorkflowCommand(t *testing.T) {
	for _, name := range goldenNames {
		b := golden(t, name)
		if bytes.Contains(b, []byte("##[")) {
			t.Errorf("%s.lock holds a raw ##[", name)
		}
	}
	if b := golden(t, "workflow-command"); !bytes.Contains(b, []byte(`"##\u005berror]x then ###\u005bwarning]y and #[z ##"`)) {
		t.Errorf("workflow-command.lock lacks the escaped description:\n%s", b)
	}
}

// cli#45: a lockfile written by an older build, with a raw "##[", is not canonical (lock --update
// rewrites it, R16).
func TestReadRefusesRawWorkflowCommand(t *testing.T) {
	raw := bytes.ReplaceAll(golden(t, "workflow-command"), []byte(`##\u005b`), []byte("##["))
	if !bytes.Contains(raw, []byte("##[")) {
		t.Fatal("the fixture holds no escape to undo")
	}
	if _, err := Read(raw); !errors.Is(err, ErrNotCanonical) {
		t.Fatalf("Read: %v, want ErrNotCanonical", err)
	}
}

// TestReadIsNewer (cli#86): Read's error tells a newer lockfile from a broken one.
func TestReadIsNewer(t *testing.T) {
	_, err := Read([]byte(`{"schemaVersion":2,"method":"test","roles":["a"],"instructions":[]}`))
	if err == nil || !IsNewer(err) || !errors.Is(err, ErrInvalid) {
		t.Errorf("v2: %v", err)
	}
	_, err = Read([]byte(`{"schemaVersion":1,"method":"test","roles":["a"],"instructions":[]}`))
	if err == nil || IsNewer(err) {
		t.Errorf("v1 with an unknown key: %v", err)
	}
}
