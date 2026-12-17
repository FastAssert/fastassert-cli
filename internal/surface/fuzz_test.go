package surface

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// FuzzDecode: Decode never panics, and anything it accepts is reproduced byte for byte by Encode.
func FuzzDecode(f *testing.F) {
	for _, b := range goldenSurfaces(f) {
		f.Add(b)
	}
	for _, c := range refuseCases(f) {
		f.Add(c.in)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := Decode(data)
		if err != nil {
			return
		}
		out, err := Encode(got)
		if err != nil {
			t.Fatalf("Decode accepted what Encode refuses: %v", err)
		}
		if !bytes.Equal(out, data) {
			t.Fatalf("Encode(Decode(x)) != x:\n%s\nvs\n%s", out, data)
		}
	})
}

// FuzzBuild: the bytes become one tools page; Build never panics, and what it builds encodes and
// decodes back to the same bytes.
func FuzzBuild(f *testing.F) {
	f.Add([]byte(`{"tools":[{"name":"a","description":"d"}]}`))
	f.Add([]byte(`{"tools":[{"name":"","description":"d"}],"nextCursor":"c"}`))
	f.Add([]byte(`{"tools":[{"name":"a/b"},{"name":"a/b"}]}`))
	f.Add([]byte(`{"tools":[{"name":"t","description":"` + strings.Repeat("x", MaxDescription+1) + `"}]}`))
	// cli#128: a long invalid tool name with a cut description
	f.Add([]byte(`{"tools":[{"name":"` + strings.Repeat("k.", 150) + `","description":"` + strings.Repeat("x", MaxDescription+1) + `"}]}`))
	// a mapped description-truncated key
	f.Add([]byte(`{"resourceTemplates":[{"uriTemplate":"f:///` + strings.Repeat("k", 300) + `{x}","description":"` + strings.Repeat("x", MaxDescription+1) + `"}]}`))
	// a rune at the cut
	f.Add([]byte(`{"tools":[{"name":"` + strings.Repeat("k", 188) + "é" + strings.Repeat(".", 110) + `","description":"d"}]}`))
	f.Add([]byte(`{"resourceTemplates":[{"uriTemplate":"f:///{x}","description":"` + strings.Repeat("\u00e9", MaxDescription) + `"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, p := range []Pages{{Tools: []json.RawMessage{data}}, {ResourceTemplates: []json.RawMessage{data}}} {
			got, err := Build(MethodTest, "viewer", "default", "run-1", Producer{"p", "1"}, nil, p)
			if err != nil {
				var be *BuildError
				if !errors.As(err, &be) {
					t.Fatalf("Build returned a plain error for server data: %v", err)
				}
				continue
			}
			b, err := Encode(got)
			if err != nil {
				t.Fatalf("Build returned a file Encode refuses: %v", err)
			}
			back, err := Decode(b)
			if err != nil {
				t.Fatalf("Decode(Encode(f)): %v", err)
			}
			b2, err := Encode(back)
			if err != nil || !bytes.Equal(b, b2) {
				t.Fatalf("round trip differs: %v", err)
			}
		}
	})
}
