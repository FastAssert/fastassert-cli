package canon

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// FuzzParse: Parse never panics, and anything it accepts round-trips: the pretty form parses
// back to the same pretty bytes and the same compact bytes. CanonicalLock must not panic either.
func FuzzParse(f *testing.F) {
	golden := os.DirFS(filepath.Join("testdata", "golden"))
	ins, _ := fs.Glob(golden, "*.in.json")
	for _, in := range ins {
		if b, err := fs.ReadFile(golden, in); err == nil {
			f.Add(b)
		}
	}
	for _, s := range []string{
		`{"a":1,"a":2}`, "{\"a\":\"\xff\"}", `"\ud800"`, `"\udc00x"`, `{} {}`, `1e400`, ``, `NaN`,
		`[[[[[[[[[[]]]]]]]]]]`, `-0`, `"\u2028<&>"`, `{"\ufb33":1,"\ud83d\ude00":2}`, `1E+2`, `0.1e-7`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = CanonicalLock(data)
		v, err := Parse(data)
		if err != nil {
			return
		}
		p1, err := Pretty(v, Order{})
		if err != nil {
			t.Fatalf("Pretty of a parsed value: %v", err)
		}
		v2, err := Parse(p1)
		if err != nil {
			t.Fatalf("Pretty output does not parse: %v\n%s", err, p1)
		}
		p2, err := Pretty(v2, Order{})
		if err != nil || !bytes.Equal(p1, p2) {
			t.Fatalf("Pretty is not stable (%v)\n%s\n---\n%s", err, p1, p2)
		}
		c1, err1 := Compact(v)
		c2, err2 := Compact(v2)
		if err1 != nil || err2 != nil || !bytes.Equal(c1, c2) {
			t.Fatalf("Compact differs after a round trip: %s vs %s", c1, c2)
		}
	})
}
