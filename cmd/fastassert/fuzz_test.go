package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// FuzzSurfaceStdin: any stdin gives exit 0, 2, 3 or 4, never a panic, and on exit 0 stdout is
// a surface file Decode accepts.
func FuzzSurfaceStdin(f *testing.F) {
	for _, name := range []string{"full", "empty", "templates"} {
		b, err := os.ReadFile(filepath.Join(goldenDir, name+".stdin.json")) //nolint:gosec // golden files under testdata
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	for _, s := range []string{
		``, `nope`, `[]`, `{"stdinVersion":2}`, `{"stdinVersion":1.5}`,
		env("r", `{"tools":[{"tools":[{"name":"a"},{"name":"a"}]}]}`),
		env("r", `{"tools":[{"tools":"x"}]}`),
		env("r", `{"tools":[{"tools":[{"name":"a.b"}],"nextCursor":5}]}`),
		env("a/b", onePage),
		env("r", `{"x":[]}`),
		`{"stdinVersion":1,"producer":{"name":"t","version":"1"},"runId":"r","pages":{},"server":{"name":"s"}}`,
	} {
		f.Add([]byte(s))
	}
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		var out, errb bytes.Buffer
		code := run([]string{"surface", "--stdin", "--print"}, bytes.NewReader(data), &out, &errb, wd(dir), noEnv)
		switch code {
		case 0:
			if _, err := surface.Decode(out.Bytes()); err != nil {
				t.Fatalf("exit 0 but stdout does not decode: %v\nstderr %q", err, errb.String())
			}
		case 2, 3, 4:
			if out.Len() != 0 {
				t.Fatalf("exit %d wrote to stdout", code)
			}
		default:
			t.Fatalf("exit %d; stderr %q", code, errb.String())
		}
	})
}
