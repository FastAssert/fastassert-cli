package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// oldSurfaceRun writes one run as a CLI before cli#19 did, unredacted, and its marker: surface
// files such a CLI left behind are still read by lock and audit.
func oldSurfaceRun(t *testing.T, dir, run, stdin string) {
	t.Helper()
	clearRun(t, dir)
	var errb bytes.Buffer
	e, code := decodeEnvelope([]byte(stdin), &errb)
	if code != 0 {
		t.Fatalf("decodeEnvelope: exit %d stderr %q", code, errb.String())
	}
	f, data, err := surface.BuildEncoded(surface.MethodTest, "default", surface.DefaultView, e.runID, e.producer, e.server, e.pages)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := surface.WriteEncoded(dir, f, data); err != nil {
		t.Fatal(err)
	}
	writeMarker(t, dir, run)
}

// plantedPages is the redaction golden's tools as one tools/list page.
func plantedPages(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"tools": []any{map[string]any{"tools": redactionRun().tools}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// noPlanted fails when text holds a planted token, raw or as JSON writes it, or a piece of one.
func noPlanted(t *testing.T, where, text string) {
	t.Helper()
	for name, tok := range plantedTokens() {
		if strings.Contains(text, tok) || strings.Contains(text, jsonString(tok)) {
			t.Errorf("%s holds the %s token", where, name)
		}
	}
	for _, piece := range []string{"MIIE", "p_abc12"} {
		if strings.Contains(text, piece) {
			t.Errorf("%s holds %q", where, piece)
		}
	}
}

// noPlantedFiles is noPlanted over every file under .fastassert, and fails when there is none.
func noPlantedFiles(t *testing.T, dir string) {
	t.Helper()
	n := 0
	err := filepath.WalkDir(filepath.Join(dir, ".fastassert"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		noPlanted(t, p, readFile(t, p))
		return nil
	})
	if err != nil || n == 0 {
		t.Fatalf("%d files under .fastassert, err %v", n, err)
	}
}

// surface writes and prints redacted files, and the lockfile made from them is the one made from
// a raw file: the redaction golden, its near-cap rows included.
func TestSurfaceSealsTokens(t *testing.T) {
	dir := t.TempDir()
	in := env("r1", plantedPages(t))
	code, printed, stderr := runIn(t, dir, in, "--stdin", "--role", "viewer", "--print")
	if code != 0 || !strings.Contains(printed, "ghp_\u2026sha256:") {
		t.Fatalf("--print: exit %d stderr %q", code, stderr)
	}
	noPlanted(t, "stdout", printed)
	noPlanted(t, "stderr", stderr)
	if code, _, stderr := runIn(t, dir, in, "--stdin", "--role", "viewer", "--write"); code != 0 {
		t.Fatalf("--write: exit %d stderr %q", code, stderr)
	}
	noPlantedFiles(t, dir)
	if got := readFile(t, fileAt(dir, ".fastassert/surface/viewer.json")); got != printed {
		t.Error("--write and --print differ")
	}
	writeMarker(t, dir, "r1")
	if code, _, stderr := lockIn(t, dir, noEnv, "--update"); code != 0 {
		t.Fatalf("lock --update: exit %d stderr %q", code, stderr)
	}
	if readFile(t, lockPath(dir)) != readFile(t, filepath.Join("testdata", "redaction.lock")) {
		t.Error("the lockfile of a sealed file differs from the one of a raw file")
	}
}

// A token that redaction must not rewrite (a name, a URI, an object key, the file's own header)
// is refused: exit 4, nothing written or printed, the token named only by its pattern.
func TestSurfaceRefusesIdentityToken(t *testing.T) {
	header := func(run, prod, ver, server string) string {
		return `{"stdinVersion":1,"producer":{"name":"` + prod + `","version":"` + ver + `"},"runId":"` + run + `"` + server + `,"pages":` + onePage + `}`
	}
	server := func(name, version, proto string) string {
		return `,"server":{"name":"` + name + `","version":"` + version + `","protocolVersion":"` + proto + `"}`
	}
	for what, c := range map[string]struct{ in, role string }{
		"run ID":           {header(ghToken, "t", "1", ""), "viewer"},
		"producer name":    {header("r1", "x "+ghToken, "1", ""), "viewer"},
		"producer version": {header("r1", "t", ghToken, ""), "viewer"},
		"server name":      {header("r1", "t", "1", server(ghToken, "1", "1")), "viewer"},
		"server version":   {header("r1", "t", "1", server("s", "1+"+ghToken, "1")), "viewer"},
		"protocol version": {header("r1", "t", "1", server("s", "1", ghToken)), "viewer"},
		"role":             {header("r1", "t", "1", ""), ghToken},
		"resource URI":     {env("r1", `{"resources":[{"resources":[{"uri":"x://h/`+ghToken+`","name":"r"}]}]}`), "viewer"},
		"prompt name":      {env("r1", `{"prompts":[{"prompts":[{"name":"p `+ghToken+`"}]}]}`), "viewer"},
		"invalid tool":     {env("r1", `{"tools":[{"tools":[{"name":"t `+ghToken+`"}]}]}`), "viewer"},
		"object key":       {env("r1", `{"tools":[{"tools":[{"name":"t","inputSchema":{"properties":{"`+ghToken+`":{}}}}]}]}`), "viewer"},
	} {
		for _, mode := range []string{"--write", "--print"} {
			dir := t.TempDir()
			code, stdout, stderr := runIn(t, dir, c.in, "--stdin", "--role", c.role, mode)
			if code != 4 || stdout != "" || !strings.Contains(stderr, "(github-token)") || !strings.Contains(stderr, "refusing to write it (no override)") {
				t.Errorf("%s, %s: exit %d stdout %q stderr %q, want a refusal", what, mode, code, stdout, stderr)
			}
			if strings.Contains(stderr, ghToken) {
				t.Errorf("%s, %s: stderr holds the token", what, mode)
			}
			noOutput(t, dir)
		}
	}
}

// nearCapEnum is an enum that leaves its surface file just under the 32 MiB cap, and over it once the
// 2,000 Slack tokens in it, 15 bytes each, are 77-byte markers. The rest is plain text, which is
// cheap to scan under -race.
func nearCapEnum() []any {
	return []any{strings.Repeat("plain text ", (surface.MaxRunBytes-64<<10)/11), strings.Repeat("xo"+"xb-"+"1234567890 ", 2000)}
}

// Markers can take a surface under the size cap past it: a clean refusal, nothing written.
func TestSurfaceSealedOverCap(t *testing.T) {
	if testing.Short() {
		t.Skip("32 MiB fixture")
	}
	page, err := json.Marshal(map[string]any{"tools": []any{map[string]any{"tools": []any{
		map[string]any{"name": "big", "inputSchema": map[string]any{"enum": nearCapEnum()}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	code, _, stderr := runIn(t, dir, env("r1", string(page)), "--stdin", "--write")
	if code != 4 || !strings.Contains(stderr, "bytes encoded") {
		t.Errorf("exit %d stderr %.300q, want the cap refusal", code, stderr)
	}
	if exists(t, fileAt(dir, ".fastassert/surface/default.json")) {
		t.Error("a surface file was written")
	}
}

// dump writes redacted files, with and without --crosscheck.
func TestDumpSealsTokens(t *testing.T) {
	for _, args := range [][]string{nil, {"--crosscheck"}} {
		dir := t.TempDir()
		code, out, errb := dumpIn(t, dir, pathEnv(nil), append([]string{"--cmd", fakeCmd("planted")}, args...)...)
		if code != 0 {
			t.Fatalf("%v: exit %d stderr %q", args, code, errb)
		}
		noPlanted(t, "stdout", out)
		noPlanted(t, "stderr", errb)
		noPlantedFiles(t, dir)
	}
}

// dump refuses a token in a schema key and leaves no file.
func TestDumpRefusesIdentityToken(t *testing.T) {
	dir := t.TempDir()
	code, out, errb := dumpIn(t, dir, pathEnv(nil), "--cmd", fakeCmd("plantedkey"))
	if code != 4 || out != "" || !strings.Contains(errb, "(github-token)") || strings.Contains(errb, ghToken) {
		t.Errorf("exit %d stdout %q stderr %q, want a refusal", code, out, errb)
	}
	noOutput(t, dir)
}

// A forwarded value that is itself a known token is still refused by name: D13 reads the bytes
// before redaction.
func TestDumpForwardedTokenRefusedByName(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "schemaVersion: 1\nenv: [SERVICE_DSN]\n")
	code, _, errb := dumpIn(t, dir, pathEnv(map[string]string{"SERVICE_DSN": ghToken}), "--cmd", fakeCmd("echodesc", "SERVICE_DSN"))
	if code != 4 || !strings.Contains(errb, "the value of SERVICE_DSN") || strings.Contains(errb, ghToken) {
		t.Errorf("exit %d stderr %q, want the D13 refusal", code, errb)
	}
	noOutput(t, dir)
}

// A refusal quotes the entry's key and a pointer, which may hold a forwarded value too short for
// D13: it is redacted there.
func TestSealRefusalRedactsValues(t *testing.T) {
	f := &surface.File{Method: surface.MethodDump, Role: "default", View: surface.DefaultView, RunID: "r1",
		Producer: surface.Producer{Name: "t", Version: "1"}, Tools: []any{}, Prompts: []any{},
		Resources: []any{map[string]any{"uri": "x://q7\"Zk9/r", "q7\"Zk9": map[string]any{ghToken: 1.0}}}}
	var errb bytes.Buffer
	err := sealSurface(f, map[string]string{"SHORT": `q7"Zk9`}, &errb)
	if err == nil || !strings.Contains(errb.String(), "(github-token)") || strings.Count(errb.String(), "<redacted:SHORT>") != 2 {
		t.Errorf("err %v stderr %q, want a refusal with both values redacted", err, errb.String())
	}
	for _, piece := range []string{"Zk9", ghToken} {
		if strings.Contains(errb.String(), piece) {
			t.Errorf("stderr holds %q: %q", piece, errb.String())
		}
	}
	if _, err := os.Stat(".fastassert"); err == nil {
		t.Error("files written")
	}
}

// One refusal line per token would let a server multiply its bytes into the CI log: a refusal
// prints at most maxRefusals lines, each quoting a short key.
func TestRefusalOutputIsBounded(t *testing.T) {
	props := map[string]any{}
	for i := range 200 {
		props[ghToken[:len(ghToken)-3]+strconv.Itoa(100+i)] = 1
	}
	page, err := json.Marshal(map[string]any{"resources": []any{map[string]any{"resources": []any{
		map[string]any{"uri": "x://" + strings.Repeat("k", 64<<10), "name": "r", "_meta": props}}}}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	code, _, stderr := runIn(t, dir, env("r1", string(page)), "--stdin", "--print")
	if code != 4 || len(stderr) > 16<<10 {
		t.Errorf("exit %d, %d bytes of stderr, want 4 and at most 16 KiB", code, len(stderr))
	}
	if n := strings.Count(stderr, "(no override)"); n != maxRefusals || !strings.Contains(stderr, "known secrets not listed here: 180") {
		t.Errorf("%d refusal lines, want %d and the count of the rest: %.300q", n, maxRefusals, stderr)
	}
	if strings.Contains(stderr, ghToken[:12]) {
		t.Error("stderr holds a token")
	}
}

// A key is cut only after it is redacted, so the cut leaves no part of a forwarded value.
func TestRefusalKeyCutAfterRedaction(t *testing.T) {
	for pad := range 300 {
		f := &surface.File{Method: surface.MethodDump, Role: "default", View: surface.DefaultView, RunID: "r1",
			Producer: surface.Producer{Name: "t", Version: "1"}, Tools: []any{}, Prompts: []any{},
			Resources: []any{map[string]any{"uri": strings.Repeat("x", pad) + leakValue + strings.Repeat("y", 300), "_meta": map[string]any{ghToken: 1.0}}}}
		var errb bytes.Buffer
		if err := sealSurface(f, map[string]string{"SERVICE_DSN": leakValue}, &errb); err == nil {
			t.Fatal("not refused")
		}
		noPiece(t, errb.String(), leakValue)
	}
}

// dump's own over-cap path: the raw file fits, and markers that take it past the cap exit 4.
func TestSealDumpOverCap(t *testing.T) {
	if testing.Short() {
		t.Skip("32 MiB fixture")
	}
	f := &surface.File{Method: surface.MethodDump, Role: "default", View: surface.DefaultView, RunID: "r1",
		Producer: surface.Producer{Name: "t", Version: "1"}, Prompts: []any{}, Resources: []any{},
		Tools: []any{map[string]any{"name": "big", "inputSchema": map[string]any{"enum": nearCapEnum()}}}}
	if _, err := surface.Encode(f); err != nil {
		t.Fatalf("the raw file must fit: %v", err)
	}
	var errb bytes.Buffer
	if data, code := sealDump(f, nil, &errb); code != 4 || data != nil || !strings.Contains(errb.String(), `role "default": `) {
		t.Errorf("exit %d, %d bytes, stderr %q, want the cap refusal", code, len(data), errb.String())
	}
}
