package surface

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/canon"
)

func goldenSurfaces(t testing.TB) map[string][]byte {
	t.Helper()
	dir := filepath.Join("testdata", "golden")
	names, err := fs.Glob(os.DirFS(dir), "*.surface.json")
	if err != nil || len(names) < 3 {
		t.Fatalf("golden surface files: %v %v", names, err)
	}
	out := map[string][]byte{}
	for _, n := range names {
		b, err := fs.ReadFile(os.DirFS(dir), n)
		if err != nil {
			t.Fatal(err)
		}
		out[n] = b
	}
	return out
}

func TestEncodeDecodeGolden(t *testing.T) {
	for name, src := range goldenSurfaces(t) {
		t.Run(name, func(t *testing.T) {
			f, err := Decode(src)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			got, err := Encode(f)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if !bytes.Equal(got, src) {
				t.Fatalf("re-encode differs:\n%s\nwant:\n%s", got, src)
			}
		})
	}
}

func parseDoc(t testing.TB, src []byte) map[string]any {
	t.Helper()
	v, err := canon.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	return v.(map[string]any)
}

// mutated returns the full golden file with edit applied, written in canonical key order.
func mutated(t testing.TB, edit func(doc map[string]any)) []byte {
	t.Helper()
	doc := parseDoc(t, goldenSurfaces(t)["full.surface.json"])
	edit(doc)
	b, err := canon.Pretty(doc, SurfaceOrder)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// digestA and digestB are well-formed evidence digests.
var (
	digestA = "sha256:" + strings.Repeat("a", 64)
	digestB = "sha256:" + strings.Repeat("b", 64)
)

// evidenceDoc sets one evidence item, with a valid digest when the rule needs one, so each
// refuse case fails for the reason it names.
func evidenceDoc(rule, kind, key string) func(map[string]any) {
	return func(d map[string]any) {
		e := map[string]any{"ruleId": rule, "kind": kind, "key": key}
		if rule != RulePaginationUnbounded {
			e["digest"] = digestA
		}
		d["evidence"] = []any{e}
	}
}

// evidenceDigest sets one evidence item with the given digest value (nil leaves it out).
func evidenceDigest(rule string, digest any) func(map[string]any) {
	return func(d map[string]any) {
		e := map[string]any{"ruleId": rule, "kind": "tools", "key": "k"}
		if digest != nil {
			e["digest"] = digest
		}
		d["evidence"] = []any{e}
	}
}

type refuseCase struct {
	name string
	in   []byte
	want error
}

func refuseCases(t testing.TB) []refuseCase {
	t.Helper()
	set := func(k string, v any) func(map[string]any) {
		return func(d map[string]any) { d[k] = v }
	}
	manyTools := make([]any, MaxTools+1)
	for i := range manyTools {
		manyTools[i] = map[string]any{"role": "viewer", "view": "default", "name": "t" + strconv.Itoa(i)}
	}
	bigDesc := strings.Repeat("a", MaxDescription+1)
	cases := []struct {
		name string
		edit func(map[string]any)
		want error
	}{
		{"version 2", set("schemaVersion", float64(2)), ErrVersion},
		{"unknown key", set("extra", "x"), ErrInvalid},
		{"bad method", set("method", "x"), ErrInvalid},
		{"role slash", set("role", "a/b"), ErrInvalid},
		{"role device", set("role", "NUL"), ErrInvalid},
		{"empty run id", set("runId", ""), ErrInvalid},
		{"tool a.b", func(d map[string]any) {
			d["tools"] = []any{map[string]any{"role": "viewer", "view": "default", "name": "a.b"}}
		}, ErrInvalid},
		{"entry view repos", func(d map[string]any) {
			d["tools"] = []any{map[string]any{"role": "viewer", "view": "repos", "name": "a"}}
		}, ErrInvalid},
		{"entry role escape", func(d map[string]any) {
			d["tools"] = []any{map[string]any{"role": "a\x1b[31mb", "view": "default", "name": "a"}}
		}, ErrInvalid},
		{"entry view escape", func(d map[string]any) {
			d["tools"] = []any{map[string]any{"role": "viewer", "view": "a\x1b[31mb", "name": "a"}}
		}, ErrInvalid},
		{"entry other role", func(d map[string]any) {
			d["tools"] = []any{map[string]any{"role": "admin", "view": "default", "name": "a"}}
		}, ErrInvalid},
		{"5001 tools", set("tools", manyTools), ErrInvalid},
		{"description 65537", func(d map[string]any) {
			d["tools"] = []any{map[string]any{"role": "viewer", "view": "default", "name": "a", "description": bigDesc}}
		}, ErrInvalid},
		{"evidence unknown rule", evidenceDoc("X", "tools", "a"), ErrInvalid},
		{"evidence extra key", func(d map[string]any) {
			d["evidence"] = []any{map[string]any{"ruleId": RuleToolNameInvalid, "kind": "tools", "key": "a", "message": "m"}}
		}, ErrInvalid},
		{"name rule kind prompts", evidenceDoc(RuleToolNameInvalid, "prompts", "a"), ErrInvalid},
		{"truncated kind templates", evidenceDoc(RuleDescriptionTruncated, "resourceTemplates", "a"), ErrInvalid},
		{"truncated empty key", evidenceDoc(RuleDescriptionTruncated, "tools", ""), ErrInvalid},
		{"evidence key too long", evidenceDoc(RuleToolNameInvalid, "tools", strings.Repeat("k", MaxEvidenceKey+1)), ErrInvalid},
		{"producer escape", func(d map[string]any) {
			d["producer"] = map[string]any{"name": "a\x1bb", "version": "1"}
		}, ErrInvalid},
		{"missing producer", func(d map[string]any) { delete(d, "producer") }, ErrInvalid},
		{"server empty name", func(d map[string]any) {
			d["server"] = map[string]any{"name": "", "version": "1", "protocolVersion": "p"}
		}, ErrInvalid},
		{"duplicate tool", func(d map[string]any) {
			e := map[string]any{"role": "viewer", "view": "default", "name": "a"}
			d["tools"] = []any{e, map[string]any{"role": "viewer", "view": "default", "name": "a"}}
		}, ErrInvalid},
		{"CRLF description", func(d map[string]any) {
			d["tools"] = []any{map[string]any{"role": "viewer", "view": "default", "name": "a", "description": "x\r\ny"}}
		}, ErrNotCanonical},
		{"evidence unsorted", func(d map[string]any) {
			d["evidence"] = []any{
				map[string]any{"ruleId": RulePaginationUnbounded, "kind": "tools", "key": ""},
				map[string]any{"ruleId": RuleToolNameInvalid, "kind": "tools", "key": "a.b", "digest": digestA},
			}
		}, ErrNotCanonical},
		{"evidence unsorted by digest", func(d map[string]any) {
			d["evidence"] = []any{
				map[string]any{"ruleId": RuleToolNameInvalid, "kind": "tools", "key": "a.b", "digest": digestB},
				map[string]any{"ruleId": RuleToolNameInvalid, "kind": "tools", "key": "a.b", "digest": digestA},
			}
		}, ErrNotCanonical},
		{"name evidence without digest", evidenceDigest(RuleToolNameInvalid, nil), ErrInvalid},
		{"truncated evidence without digest", evidenceDigest(RuleDescriptionTruncated, nil), ErrInvalid},
		{"pagination evidence with digest", evidenceDigest(RulePaginationUnbounded, digestA), ErrInvalid},
		{"pagination evidence empty digest", evidenceDigest(RulePaginationUnbounded, ""), ErrInvalid},
		{"digest not a string", evidenceDigest(RuleToolNameInvalid, 1.0), ErrInvalid},
		{"digest empty", evidenceDigest(RuleToolNameInvalid, ""), ErrInvalid},
		{"digest upper-case hex", evidenceDigest(RuleToolNameInvalid, "sha256:"+strings.Repeat("A", 64)), ErrInvalid},
		{"digest short", evidenceDigest(RuleToolNameInvalid, "sha256:"+strings.Repeat("a", 63)), ErrInvalid},
		{"digest long", evidenceDigest(RuleToolNameInvalid, "sha256:"+strings.Repeat("a", 65)), ErrInvalid},
		{"digest other algorithm", evidenceDigest(RuleToolNameInvalid, "sha512:"+strings.Repeat("a", 64)), ErrInvalid},
		{"digest no prefix", evidenceDigest(RuleToolNameInvalid, strings.Repeat("a", 64)), ErrInvalid},
		{"digest escape", evidenceDigest(RuleToolNameInvalid, "sha256:\x1b"+strings.Repeat("a", 63)), ErrInvalid},
	}
	var out []refuseCase
	for _, c := range cases {
		out = append(out, refuseCase{c.name, mutated(t, c.edit), c.want})
	}
	// Keys out of order: sorted keys instead of the surface order.
	sorted, err := canon.Pretty(parseDoc(t, goldenSurfaces(t)["full.surface.json"]), canon.Order{})
	if err != nil {
		t.Fatal(err)
	}
	out = append(out,
		refuseCase{"keys out of order", sorted, ErrNotCanonical},
		refuseCase{"not json", []byte("{"), ErrInvalid},
		refuseCase{"not object", []byte("[]\n"), ErrInvalid},
		refuseCase{"empty input", nil, ErrInvalid},
	)
	return out
}

func TestDecodeRefuses(t *testing.T) {
	for _, c := range refuseCases(t) {
		t.Run(c.name, func(t *testing.T) {
			f, err := Decode(c.in)
			if !errors.Is(err, c.want) || f != nil {
				t.Fatalf("Decode = %v, %v; want error %v", f, err, c.want)
			}
			if strings.ContainsRune(err.Error(), 0x1b) {
				t.Fatalf("error carries a raw ESC byte: %q", err)
			}
			if errors.Is(c.want, ErrVersion) && !strings.Contains(err.Error(), "upgrade fastassert") {
				t.Fatalf("version message %q lacks the upgrade hint", err)
			}
		})
	}
}

func TestDecodeTooLarge(t *testing.T) {
	if _, err := Decode(make([]byte, MaxRunBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
}

func TestEncodeTooLarge(t *testing.T) {
	f := newFile()
	desc := strings.Repeat("a", MaxDescription)
	for i := 0; i < 520; i++ {
		f.Tools = append(f.Tools, map[string]any{"name": "t" + strconv.Itoa(i), "description": desc})
	}
	if _, err := Encode(f); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
}

// manyValues returns an array of n numbers: n+1 values in a tree.
func manyValues(n int) []any { return make([]any, n) }

func TestEncodeTooManyValues(t *testing.T) {
	f := newFile()
	f.Tools = []any{map[string]any{"name": "t", "inputSchema": map[string]any{"type": "object", "x": manyValues(MaxValues)}}}
	_, err := Encode(f)
	if !errors.Is(err, ErrTooLarge) || !errors.Is(err, canon.ErrTooManyValues) {
		t.Fatalf("got %v, want ErrTooLarge wrapping canon.ErrTooManyValues", err)
	}
}

func TestDecodeTooManyValues(t *testing.T) {
	data := []byte(`{"x":[` + strings.Repeat("0,", MaxValues) + `0]}`)
	_, err := Decode(data)
	if !errors.Is(err, ErrTooLarge) || !errors.Is(err, canon.ErrTooManyValues) {
		t.Fatalf("got %v, want ErrTooLarge wrapping canon.ErrTooManyValues", err)
	}
	if errors.Is(err, ErrInvalid) {
		t.Fatalf("a value-cap refusal must not be ErrInvalid: %v", err)
	}
}

func newFile() *File {
	return &File{Method: MethodTest, Role: "viewer", View: DefaultView, RunID: "run-1",
		Producer: Producer{Name: "p", Version: "1"}}
}

func TestValidIDAndFileName(t *testing.T) {
	good := []string{"a", "A_b-9", strings.Repeat("a", 64), "com", "com10", "lpt0", "nul1", "console"}
	bad := []string{"", strings.Repeat("a", 65), "a b", "a/b", "a.b", "a@b", "\u00e9", "con", "CON", "Nul", "aux", "PRN",
		"com1", "COM9", "lpt1", "LPT9", "a\x00"}
	for _, s := range good {
		if !ValidID(s) {
			t.Errorf("ValidID(%q) = false", s)
		}
	}
	for _, s := range bad {
		if ValidID(s) {
			t.Errorf("ValidID(%q) = true", s)
		}
	}
	if got := FileName("viewer", "default"); got != "viewer.json" {
		t.Errorf("FileName default = %q", got)
	}
	if got := FileName("viewer", "repos"); got != "viewer@repos.json" {
		t.Errorf("FileName view = %q", got)
	}
}

func TestEncodeEvidenceSortedAndDeduplicated(t *testing.T) {
	f := newFile()
	f.Evidence = []Evidence{
		{RuleToolNameInvalid, "tools", "b.x", digestB},
		{RulePaginationUnbounded, "resources", "", ""},
		{RuleToolNameInvalid, "tools", "a.x", digestA},
		{RuleToolNameInvalid, "tools", "b.x", digestB},
		{RuleToolNameInvalid, "tools", "b.x", digestA},
		{RuleDescriptionTruncated, "prompts", "p", digestA},
	}
	b, err := Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	g, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	want := []Evidence{
		{RuleDescriptionTruncated, "prompts", "p", digestA},
		{RuleToolNameInvalid, "tools", "a.x", digestA},
		{RuleToolNameInvalid, "tools", "b.x", digestA},
		{RuleToolNameInvalid, "tools", "b.x", digestB},
		{RulePaginationUnbounded, "resources", "", ""},
	}
	if len(g.Evidence) != len(want) {
		t.Fatalf("evidence = %v", g.Evidence)
	}
	for i := range want {
		if g.Evidence[i] != want[i] {
			t.Fatalf("evidence[%d] = %v, want %v", i, g.Evidence[i], want[i])
		}
	}
}

func TestEncodeRefuses(t *testing.T) {
	cases := map[string]func(f *File){
		"bad view":         func(f *File) { f.View = "a/b" },
		"entry not map":    func(f *File) { f.Tools = []any{"x"} },
		"entry wrong view": func(f *File) { f.View = "repos"; f.Tools = []any{map[string]any{"name": "a", "view": "other"}} },
		"entry wrong role": func(f *File) { f.Tools = []any{map[string]any{"name": "a", "role": "admin"}} },
		"role not string":  func(f *File) { f.Tools = []any{map[string]any{"name": "a", "role": 1.0}} },
		"view not string":  func(f *File) { f.Tools = []any{map[string]any{"name": "a", "view": 1.0}} },
		"tool no name":     func(f *File) { f.Tools = []any{map[string]any{"description": "d"}} },
		"desc not string":  func(f *File) { f.Prompts = []any{map[string]any{"name": "a", "description": 1.0}} },
		"bad server":       func(f *File) { f.Server = &Server{Name: "n", Version: "v", ProtocolVersion: strings.Repeat("p", 129)} },
		"long producer":    func(f *File) { f.Producer.Version = strings.Repeat("v", 65) },
		"invalid utf8":     func(f *File) { f.Producer.Name = "a\xffb" },
		"bad method":       func(f *File) { f.Method = "" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFile()
			edit(f)
			if _, err := Encode(f); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Encode = %v, want ErrInvalid", err)
			}
		})
	}
	if _, err := Encode(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Encode(nil) = %v", err)
	}
}

func TestEncodeFillsRoleAndView(t *testing.T) {
	f := newFile()
	f.View = "repos"
	f.Prompts = []any{map[string]any{"name": "p"}}
	f.Resources = []any{map[string]any{"uriTemplate": "x://{a}", "name": "t"}}
	b, err := Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	g, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	e := g.Prompts[0].(map[string]any)
	if e["role"] != "viewer" || e["view"] != "repos" {
		t.Fatalf("entry = %v", e)
	}
	if f.Prompts[0].(map[string]any)["role"] != nil {
		t.Fatal("Encode mutated the caller's entry")
	}
}

func TestEncodeDoesNotMutateInput(t *testing.T) {
	f := newFile()
	schema := map[string]any{"$schema": "x", "type": "object"}
	f.Tools = []any{map[string]any{"name": "a", "inputSchema": schema}}
	if _, err := Encode(f); err != nil {
		t.Fatal(err)
	}
	if _, ok := schema["$schema"]; !ok {
		t.Fatal("Encode mutated the caller's inputSchema")
	}
}

func TestEncodeEvidenceDigestOrderInFile(t *testing.T) {
	f := newFile()
	f.Evidence = []Evidence{{RuleToolNameInvalid, "tools", "a.b", digestA}, {RulePaginationUnbounded, "tools", "", ""}}
	b, err := Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	want := `"ruleId": "MCP03.poison.tool-name-invalid",
      "kind": "tools",
      "key": "a.b",
      "digest": "` + digestA + `"`
	if !strings.Contains(string(b), want) {
		t.Fatalf("evidence item not in ruleId, kind, key, digest order:\n%s", b)
	}
	if strings.Count(string(b), `"digest"`) != 1 {
		t.Fatalf("pagination evidence carries a digest:\n%s", b)
	}
}

// M: when several fields are wrong, the error names the same one every time.
func TestValidationErrorsDeterministic(t *testing.T) {
	cases := map[string]struct {
		edit func(f *File)
		want string
	}{
		"ids":    {func(f *File) { f.Role, f.View, f.RunID = "a/b", "c/d", "e/f" }, `role "a/b"`},
		"server": {func(f *File) { f.Server = &Server{"", "", ""} }, "server name"},
		"entry role and view": {func(f *File) {
			f.Tools = []any{map[string]any{"name": "a", "role": "x", "view": "y"}}
		}, "tools entry role"},
		"arrays": {func(f *File) {
			f.Tools = []any{"x"}
			f.Prompts = []any{"x"}
			f.Resources = []any{"x"}
		}, "every tools entry"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			for i := 0; i < 30; i++ {
				f := newFile()
				c.edit(f)
				_, err := Encode(f)
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("try %d: err = %v, want it to name %q", i, err, c.want)
				}
			}
		})
	}
}

func TestEncodeNonStringToolName(t *testing.T) {
	f := newFile()
	f.Tools = []any{map[string]any{"name": 1.0}}
	_, err := Encode(f)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "missing or not a string") || strings.Contains(err.Error(), "%!") {
		t.Fatalf("err = %v", err)
	}
}

// L: the encoded-size cap is exact: MaxRunBytes is accepted, one byte more is refused.
func TestEncodeSizeBoundary(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates about 100 MB")
	}
	f := newFile()
	desc := strings.Repeat("a", MaxDescription)
	for i := 0; i < 511; i++ {
		f.Tools = append(f.Tools, map[string]any{"name": "t" + strconv.Itoa(1000+i), "description": desc})
	}
	last := map[string]any{"name": "z", "description": ""}
	f.Tools = append(f.Tools, last)
	b, err := Encode(f)
	if err != nil {
		t.Fatal(err)
	}
	pad := MaxRunBytes - len(b)
	if pad <= 0 || pad > MaxDescription {
		t.Fatalf("calibration: %d bytes, pad %d", len(b), pad)
	}
	last["description"] = strings.Repeat("a", pad)
	b, err = Encode(f)
	if err != nil || len(b) != MaxRunBytes {
		t.Fatalf("exactly %d bytes: len %d, err %v", MaxRunBytes, len(b), err)
	}
	last["description"] = strings.Repeat("a", pad+1)
	if _, err := Encode(f); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("%d bytes: err %v, want ErrTooLarge", MaxRunBytes+1, err)
	}
}

func TestValidate(t *testing.T) {
	good := func() *File {
		return &File{Method: MethodTest, Role: "viewer", View: DefaultView, RunID: "r1",
			Producer: Producer{"p", "1"}, Tools: []any{map[string]any{"name": "a", "role": "viewer"}}}
	}
	if err := Validate(good()); err != nil {
		t.Fatalf("good file: %v", err)
	}
	bad := map[string]func(f *File){
		"method":           func(f *File) { f.Method = "scan" },
		"role":             func(f *File) { f.Role = "../x" },
		"tool name":        func(f *File) { f.Tools = []any{map[string]any{"name": "a b"}} },
		"entry role":       func(f *File) { f.Tools = []any{map[string]any{"name": "a", "role": "admin"}} },
		"entry not object": func(f *File) { f.Prompts = []any{"x"} },
		"description size": func(f *File) {
			f.Prompts = []any{map[string]any{"name": "p", "description": strings.Repeat("x", MaxDescription+1)}}
		},
		"evidence": func(f *File) { f.Evidence = []Evidence{{RuleID: "nope"}} },
	}
	for name, mut := range bad {
		f := good()
		mut(f)
		if err := Validate(f); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Validate = %v", name, err)
		}
		if _, err := Encode(f); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Encode = %v", name, err)
		}
	}
	if err := Validate(nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("nil: %v", err)
	}
	f := good()
	if err := Validate(f); err != nil {
		t.Fatal(err)
	}
	if _, present := f.Tools[0].(map[string]any)["view"]; present {
		t.Error("Validate modified the file")
	}
}

// cli#45: a surface file escapes '[' after "##" as \u005b. The escaped form decodes; a file with
// the raw "##[" (an older build) is not canonical.
func TestDecodeWorkflowCommandEscape(t *testing.T) {
	data := mutated(t, func(d map[string]any) {
		d["tools"] = []any{map[string]any{"role": "viewer", "view": "default", "name": "a", "description": "x ##[error]y"}}
	})
	if !bytes.Contains(data, []byte(`##\u005berror]y`)) {
		t.Fatalf("the encoded file lacks the escape:\n%s", data)
	}
	if _, err := Decode(data); err != nil {
		t.Fatalf("escaped file: %v", err)
	}
	raw := bytes.ReplaceAll(data, []byte(`##\u005b`), []byte("##["))
	if _, err := Decode(raw); !errors.Is(err, ErrNotCanonical) {
		t.Fatalf("raw ##[: %v, want ErrNotCanonical", err)
	}
}
