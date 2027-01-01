package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// Tokens are assembled at run time so the repository never holds a string a secret scanner
// would take for a live key.
func ghp() string    { return "gh" + "p_" + strings.Repeat("a1B2", 9) }
func awsKey() string { return "AK" + "IA" + strings.Repeat("Z7", 8) }

func hexOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

const ell = "\u2026"

func ghpMarker() string { return "ghp_" + ell + "sha256:" + hexOf(ghp()) }

func runOf(f *surface.File) *surface.Set {
	return &surface.Set{Method: surface.MethodTest, RunID: "r1", Files: []*surface.File{f}}
}

func file(tools, prompts, resources []any, ev ...surface.Evidence) *surface.File {
	return &surface.File{Method: surface.MethodTest, Role: "viewer", View: surface.DefaultView, RunID: "r1",
		Producer: surface.Producer{Name: "test", Version: "1"},
		Tools:    tools, Prompts: prompts, Resources: resources, Evidence: ev}
}

func mustRedact(t *testing.T, set *surface.Set) *surface.Set {
	t.Helper()
	out, err := RedactRun(set)
	if err != nil {
		t.Fatalf("RedactRun: %v", err)
	}
	return out
}

func clone(v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := map[string]any{}
		for k, e := range t {
			m[k] = clone(e)
		}
		return m
	case []any:
		a := make([]any, len(t))
		for i, e := range t {
			a[i] = clone(e)
		}
		return a
	}
	return v
}

func TestRedactRunValues(t *testing.T) {
	tool := map[string]any{
		"name":        "search",
		"description": "uses " + ghp(),
		"inputSchema": map[string]any{
			"properties": map[string]any{"x": map[string]any{
				"description": "key " + ghp(),
				"enum":        []any{"a", ghp()},
				"default":     ghp(),
			}},
		},
	}
	before := clone(tool)
	out := mustRedact(t, runOf(file([]any{tool}, nil, nil)))
	got := out.Files[0].Tools[0].(map[string]any)
	if got["description"] != "uses "+ghpMarker() {
		t.Errorf("description = %q", got["description"])
	}
	x := got["inputSchema"].(map[string]any)["properties"].(map[string]any)["x"].(map[string]any)
	if x["description"] != "key "+ghpMarker() || x["default"] != ghpMarker() ||
		!reflect.DeepEqual(x["enum"], []any{"a", ghpMarker()}) {
		t.Errorf("nested values not marked: %#v", x)
	}
	// cli#46: RedactRun redacts its input in place (it was a copy before).
	if reflect.DeepEqual(tool, before) || !reflect.DeepEqual(tool, got) {
		t.Error("RedactRun did not redact its input in place")
	}
}

func TestRedactRunKeepsIdentity(t *testing.T) {
	// Decoded entries carry the file's role and view; they are identity too (PR #73 review 3).
	role, view := awsKey(), "v_"+awsKey()
	tool := map[string]any{"name": ghp(), "role": role, "view": view, "inputSchema": map[string]any{
		"properties": map[string]any{ghp(): map[string]any{"type": "string"}}}}
	res := map[string]any{"uri": "https://x/" + ghp(), "name": "r", "role": role, "view": view}
	f := file([]any{tool}, nil, []any{res})
	f.Role, f.View = role, view
	out := mustRedact(t, runOf(f))
	of := out.Files[0]
	if !reflect.DeepEqual(of.Tools[0], tool) {
		t.Errorf("tool identity changed: %#v", of.Tools[0])
	}
	if of.Resources[0].(map[string]any)["uri"] != res["uri"] {
		t.Errorf("resource uri changed: %#v", of.Resources[0])
	}
	if of.Role != f.Role || of.View != f.View {
		t.Error("role or view changed")
	}
	if err := surface.Validate(of); err != nil {
		t.Errorf("Validate: %v", err)
	}
}

func TestRedactRunURITemplateIsValueWhenURIKeys(t *testing.T) {
	res := map[string]any{"uri": "https://x/a", "uriTemplate": "https://x/{id}?k=" + ghp()}
	out := mustRedact(t, runOf(file(nil, nil, []any{res})))
	got := out.Files[0].Resources[0].(map[string]any)
	if got["uri"] != "https://x/a" || got["uriTemplate"] != "https://x/{id}?k="+ghpMarker() {
		t.Errorf("resource = %#v", got)
	}
	tmpl := map[string]any{"uriTemplate": "https://x/" + ghp()}
	out = mustRedact(t, runOf(file(nil, nil, []any{tmpl})))
	if got := out.Files[0].Resources[0].(map[string]any)["uriTemplate"]; got != tmpl["uriTemplate"] {
		t.Errorf("a uriTemplate that is the key was changed: %q", got)
	}
}

func pad(n int, end string) string {
	return strings.Repeat("x ", (n-len(end))/2) + strings.Repeat("y", (n-len(end))%2) + end
}

func truncRecords(f *surface.File, kind, key string) []surface.Evidence {
	var out []surface.Evidence
	for _, e := range f.Evidence {
		if e.RuleID == surface.RuleDescriptionTruncated && e.Kind == kind && e.Key == key {
			out = append(out, e)
		}
	}
	return out
}

func TestRedactRunCutDescription(t *testing.T) {
	end := " gh" + "p_abc12"
	d := pad(surface.MaxDescription-3, end) // cut by Build; the marker is one byte longer and still fits
	out := mustRedact(t, runOf(file([]any{map[string]any{"name": "t", "description": d}}, nil, nil)))
	got := out.Files[0].Tools[0].(map[string]any)["description"].(string)
	if !strings.HasSuffix(got, " ghp_"+ell+"cut") || strings.Contains(got, "abc12") {
		t.Errorf("cut tail not marked: ...%q", got[len(got)-30:])
	}
	if r := truncRecords(out.Files[0], "tools", "t"); len(r) != 1 || r[0].Digest != surface.TextDigest(d) {
		t.Errorf("records = %+v", r)
	}
	short := "see" + end
	out = mustRedact(t, runOf(file([]any{map[string]any{"name": "t", "description": short}}, nil, nil)))
	if got := out.Files[0].Tools[0].(map[string]any)["description"]; got != short {
		t.Errorf("short description changed: %q", got)
	}
}

func TestRedactRunUncutPaddedTail(t *testing.T) {
	payload := strings.Repeat("Qz9", 20)
	d := pad(65534, " sk-"+payload)
	f := file([]any{map[string]any{"name": "t", "description": d}}, nil, nil)
	out := mustRedact(t, runOf(f))
	if got := out.Files[0].Tools[0].(map[string]any)["description"].(string); !strings.HasSuffix(got, " sk-"+ell+"cut") {
		t.Errorf("tail = %q", got[len(got)-20:])
	}
	r := truncRecords(out.Files[0], "tools", "t")
	if len(r) != 1 || r[0].Digest != surface.TextDigest(d) {
		t.Fatalf("records = %+v", r)
	}
	d2 := d[:len(d)-1] + "A"
	out2 := mustRedact(t, runOf(file([]any{map[string]any{"name": "t", "description": d2}}, nil, nil)))
	if truncRecords(out2.Files[0], "tools", "t")[0].Digest == r[0].Digest {
		t.Error("a changed payload kept the same digest")
	}
}

func TestRedactRunEmptyKeyTailRefused(t *testing.T) {
	d := pad(65534, " sk-"+strings.Repeat("Qz9", 20))
	_, err := RedactRun(runOf(file(nil, []any{map[string]any{"name": "", "description": d}}, nil)))
	if err == nil || !strings.Contains(err.Error(), "empty key has a description cut by redaction") {
		t.Fatalf("err = %v", err)
	}
}

func TestRedactRunTailAddsRecordBesideBuilds(t *testing.T) {
	d := pad(surface.MaxDescription, " gh"+"p_abc12")
	build := surface.Evidence{RuleID: surface.RuleDescriptionTruncated, Kind: "tools", Key: "t", Digest: surface.TextDigest("original")}
	f := file([]any{map[string]any{"name": "t", "description": d}}, nil, nil, build)
	out := mustRedact(t, runOf(f))
	if r := truncRecords(out.Files[0], "tools", "t"); len(r) != 2 {
		t.Errorf("records = %+v, want Build's and the raw-value one", r)
	}
	if err := surface.Validate(out.Files[0]); err != nil {
		t.Errorf("Validate: %v", err)
	}
	if out.Files[0] != f || len(f.Evidence) != 2 { // cli#46: the record is added in place
		t.Error("RedactRun did not add the record to the file it was given")
	}
}

func TestRedactRunMarkerOverCap(t *testing.T) {
	near := pad(surface.MaxDescription-10, " "+ghp()+" end")
	var keys strings.Builder
	for keys.Len()+len(awsKey())+1 <= surface.MaxDescription {
		keys.WriteString(awsKey() + " ")
	}
	for name, d := range map[string]string{"near": near, "keys": keys.String()} {
		f := file([]any{map[string]any{"name": "t", "description": d}}, nil, nil)
		out := mustRedact(t, runOf(f))
		got := out.Files[0].Tools[0].(map[string]any)["description"].(string)
		if len(got) > surface.MaxDescription {
			t.Errorf("%s: %d bytes", name, len(got))
		}
		if got != canon.NormalizeDescription(got) {
			t.Errorf("%s: not in canonical form (the lockfile would differ from the run)", name)
		}
		if strings.HasSuffix(got, ell) || strings.HasSuffix(got, "sha256:") ||
			strings.Contains(got, awsKey()) || strings.Contains(got, ghp()) {
			t.Errorf("%s: partial marker or raw key at the end: %q", name, got[max(0, len(got)-90):])
		}
		if r := truncRecords(out.Files[0], "tools", "t"); len(r) != 1 || r[0].Digest != surface.TextDigest(d) {
			t.Errorf("%s: records = %+v", name, r)
		}
		if err := surface.Validate(out.Files[0]); err != nil {
			t.Errorf("%s: Validate: %v", name, err)
		}
	}
}

func TestRedactRunNoTokens(t *testing.T) {
	tool := map[string]any{"name": "t", "description": "plain", "inputSchema": map[string]any{"type": "object"}}
	before := clone(tool)
	set := runOf(file([]any{tool}, nil, nil))
	// RedactRun works in place (cli#46), so the clean set is compared with a copy taken before.
	if out := mustRedact(t, set); !reflect.DeepEqual(out.Files[0].Tools, []any{before}) || len(out.Files[0].Evidence) != 0 {
		t.Errorf("clean set changed: %#v", out.Files[0])
	}
	if out, err := RedactRun(nil); out != nil || err != nil {
		t.Errorf("nil set: %v %v", out, err)
	}
}

// TestRedactRunBuildCutWithCRLF (PR #73 review 1): Build cuts at 64 KiB and then normalises
// CRLF to LF, so a cut description can be well under the length test. The truncation record
// Build wrote must still make the tail count as cut.
func TestRedactRunBuildCutWithCRLF(t *testing.T) {
	pem := "-----BEGIN RSA PRI" + "VATE KEY-----\nMIIE" + strings.Repeat("Ab", 40) + "\n-----END RSA PRI" + "VATE KEY-----"
	for name, c := range map[string]struct{ tok, wantEnd, leak string }{
		"github": {ghp(), " ghp_" + ell + "cut", ghp()[:12]},
		"pem":    {pem, " -----BEGIN" + ell + "cut", "MIIE"},
	} {
		t.Run(name, func(t *testing.T) { buildCutCRLF(t, c.tok, c.wantEnd, c.leak) })
	}
}

func buildCutCRLF(t *testing.T, tok, wantEnd, leak string) {
	head := strings.Repeat("ab\r\n", (surface.MaxDescription-12)/4)
	head += strings.Repeat("x", surface.MaxDescription-12-len(head)) + " "
	desc := head + tok + " tail" // the token straddles the 64 KiB cut
	page, err := json.Marshal(map[string]any{"tools": []any{map[string]any{"name": "t", "description": desc,
		"inputSchema": map[string]any{"type": "object"}}}})
	if err != nil {
		t.Fatal(err)
	}
	_, data, err := surface.BuildEncoded(surface.MethodTest, "viewer", surface.DefaultView, "r1",
		surface.Producer{Name: "test", Version: "1"}, nil, surface.Pages{Tools: []json.RawMessage{page}})
	if err != nil {
		t.Fatal(err)
	}
	f, err := surface.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if d := f.Tools[0].(map[string]any)["description"].(string); len(d) >= surface.MaxDescription-3 {
		t.Fatalf("fixture: decoded description is %d bytes; CRLF normalisation should shrink it", len(d))
	}
	out := mustRedact(t, runOf(f))
	got := out.Files[0].Tools[0].(map[string]any)["description"].(string)
	if !strings.HasSuffix(got, wantEnd) || strings.Contains(got, leak) {
		t.Errorf("cut token not marked: ...%q", got[len(got)-30:])
	}
	if r := truncRecords(out.Files[0], "tools", "t"); len(r) != 2 {
		t.Errorf("records = %+v, want Build's and the raw-value one", r)
	}
}

// TestRedactRunInPlace (cli#46): RedactRun redacts the set it is given and returns that set, so
// a run at the value cap holds one surface tree, not a tree and its redacted copy (two trees
// measured 923 MiB against 812 in place at the caps). A check of the mechanism; the bound
// itself is TestPeakRSS in cmd/fastassert.
func TestRedactRunInPlace(t *testing.T) {
	tool := map[string]any{"name": "t", "description": "uses " + ghp(),
		"inputSchema": map[string]any{"type": "object", "default": ghp()}}
	set := runOf(file([]any{tool}, nil, nil))
	f := set.Files[0]
	out := mustRedact(t, set)
	if out != set || out.Files[0] != f {
		t.Fatal("RedactRun returned a copy of the set or of its file")
	}
	if got := out.Files[0].Tools[0].(map[string]any); reflect.ValueOf(got).Pointer() != reflect.ValueOf(tool).Pointer() {
		t.Fatal("RedactRun copied the entry map")
	}
	if tool["description"] != "uses "+ghpMarker() || tool["inputSchema"].(map[string]any)["default"] != ghpMarker() {
		t.Fatalf("not redacted in place: %#v", tool)
	}
}

// TestRedactRunErrorDropsFiles (cli#46): on an error the set is partly
// redacted, so RedactRun clears its files: a caller that keeps the set past the error cannot
// read a later file's secret unredacted.
func TestRedactRunErrorDropsFiles(t *testing.T) {
	bad := file(nil, []any{map[string]any{"name": "", "description": pad(65534, " sk-"+strings.Repeat("Qz9", 20))}}, nil)
	later := file([]any{map[string]any{"name": "t", "description": "uses " + ghp()}}, nil, nil)
	later.Role = "zed"
	set := &surface.Set{Method: surface.MethodTest, RunID: "r1", Files: []*surface.File{bad, later}}
	if _, err := RedactRun(set); err == nil {
		t.Fatal("no error")
	}
	if set.Files != nil {
		t.Fatalf("set.Files kept after the error: %d files", len(set.Files))
	}
}

// TestRedactRunLegacyKey (cli#128): a surface file from a build before cli#128 holds Build's record
// under the old key (the entry key cut at 256 bytes); its cut description tail is still marked.
func TestRedactRunLegacyKey(t *testing.T) {
	for _, n := range []int{230, 300} {
		key := strings.Repeat("k", n)
		build := surface.Evidence{RuleID: surface.RuleDescriptionTruncated, Kind: "prompts", Key: key[:min(n, surface.MaxEvidenceKey)], Digest: surface.TextDigest("original")}
		d := "the visible part, cut by Build inside gh" + "p_abc12"
		out := mustRedact(t, runOf(file(nil, []any{map[string]any{"name": key, "description": d}}, nil, build)))
		if got := out.Files[0].Prompts[0].(map[string]any)["description"].(string); strings.Contains(got, "p_abc12") || !strings.HasSuffix(got, "…cut") {
			t.Errorf("%d-byte key: cut tail not marked: %q", n, got)
		}
		// The added record joins Build's under the old key, so one cut gives one finding
		// (poisonrule merges records by key; cli#128).
		if r := truncRecords(out.Files[0], "prompts", build.Key); len(r) != 2 {
			t.Errorf("%d-byte key: records under the old key = %+v, want Build's and the raw-value one", n, r)
		}
		if r := truncRecords(out.Files[0], "prompts", surface.EvidenceKey(key)); len(r) != 0 {
			t.Errorf("%d-byte key: records under the mapped key = %+v, want none", n, r)
		}
	}
}

// TestRedactRunLongKey (cli#128): for a key over surface.EvidenceKeep bytes, Build's truncation
// record is found by the mapped evidence key, so a cut tail that ends in a token prefix is still
// marked, and the record redaction adds carries the same mapped key.
func TestRedactRunLongKey(t *testing.T) {
	key := strings.Repeat("k", 300)
	ek := surface.EvidenceKey(key)
	build := surface.Evidence{RuleID: surface.RuleDescriptionTruncated, Kind: "prompts", Key: ek, Digest: surface.TextDigest("original")}
	d := "the visible part, cut by Build inside gh" + "p_abc12"
	out := mustRedact(t, runOf(file(nil, []any{map[string]any{"name": key, "description": d}}, nil, build)))
	got := out.Files[0].Prompts[0].(map[string]any)["description"].(string)
	if strings.Contains(got, "p_abc12") || !strings.HasSuffix(got, "…cut") {
		t.Fatalf("cut tail not marked: %q", got)
	}
	if r := truncRecords(out.Files[0], "prompts", ek); len(r) != 2 {
		t.Fatalf("records under the mapped key = %+v, want Build's and the raw-value one", r)
	}
	if err := surface.Validate(out.Files[0]); err != nil {
		t.Fatal(err)
	}
}

// sealTwice builds one tool with description d, redacted before it is written (cli#19), and reads
// it back as lock and audit do: the file decodes, a second redaction changes nothing, and the
// result is what redacting the unsealed file gives. It returns the sealed bytes.
func sealTwice(t *testing.T, d string) string {
	t.Helper()
	page, err := json.Marshal(map[string]any{"tools": []any{map[string]any{"name": "t", "description": d}}})
	if err != nil {
		t.Fatal(err)
	}
	build := func(seal func(*surface.File) error) []byte {
		_, data, err := surface.BuildSealed(surface.MethodTest, "viewer", surface.DefaultView, "r1",
			surface.Producer{Name: "test", Version: "1"}, nil, surface.Pages{Tools: []json.RawMessage{page}}, seal)
		if err != nil {
			t.Fatalf("%d bytes, end %q: %v", len(d), d[max(0, len(d)-40):], err)
		}
		return data
	}
	reread := func(data []byte) string {
		f, err := surface.Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		mustRedact(t, runOf(f))
		out, err := surface.Encode(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	sealed := build(func(f *surface.File) error { _, err := RedactRun(runOf(f)); return err })
	if reread(sealed) != string(sealed) {
		t.Fatalf("%d bytes, end %q: a second redaction changed the file", len(d), d[max(0, len(d)-40):])
	}
	if reread(build(nil)) != string(sealed) {
		t.Fatalf("%d bytes, end %q: sealing and redacting later differ", len(d), d[max(0, len(d)-40):])
	}
	return string(sealed)
}

// A chain of cut words at the limit takes five passes: the marker grows the text over the limit,
// two cut words are dropped to make room, the third is marked, and the last pass changes nothing.
func fivePasses() string {
	return ghp() + strings.Repeat("a", 65445) + " xox xox xox xox!"
}

func crlfPEM() string {
	return "-----BEGIN PRI" + "VATE KEY-----\r\nMIIE\r\n-----END PRI" + "VATE KEY-----"
}

func TestRedactRunTwice(t *testing.T) {
	for name, d := range map[string]string{
		"plain":       "uses " + ghp() + " here",
		"crlf":        "a\r\n" + crlfPEM() + "\r\nb \r\n",
		"five passes": fivePasses(),
		"crlf at cap": strings.Repeat("ab\r\n", 1000) + crlfPEM() + strings.Repeat("b ", 30700) + ghp(),
		"over cap":    strings.Repeat("ab\r\n", 20000),
	} {
		t.Run(name, func(t *testing.T) {
			if out := sealTwice(t, d); strings.Contains(out, ghp()) || strings.Contains(out, "MIIE") {
				t.Error("the sealed file holds a token")
			}
		})
	}
}

// FuzzRedactRunTwice puts head and tail around filler, so the text ends near the 64 KiB limit, on
// either side of it: past it, Build cuts the tail first.
func FuzzRedactRunTwice(f *testing.F) {
	sg := "S" + "G." + strings.Repeat("aB", 11) + "."
	f.Add(ghp(), " xox xox xox xox!", int8(20))
	f.Add(ghp()+" "+awsKey(), " "+sg, int8(0))
	f.Add(crlfPEM(), "\r\n hf_ sk- SG.", int8(3))
	f.Add("", " "+ghp()+" gl"+"pat-", int8(90))
	f.Add("", strings.Repeat(" "+awsKey(), 3), int8(1))
	f.Add(crlfPEM()+"\r\n", " "+ghp()+" "+sg+strings.Repeat("c", 43), int8(-40))
	f.Fuzz(func(t *testing.T, head, tail string, under int8) {
		if !utf8.ValidString(head) || !utf8.ValidString(tail) || len(head)+len(tail) > 4096 {
			return
		}
		sealTwice(t, head+strings.Repeat("a ", (surface.MaxDescription-int(under)-len(head)-len(tail))/2)+tail)
	})
}
