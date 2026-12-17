package lock

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func FuzzRead(f *testing.F) {
	for _, name := range goldenNames {
		b, err := os.ReadFile(filepath.Join("testdata", "golden", name+".lock")) //nolint:gosec // G304: a fixed testdata path
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte("{}"))
	f.Add([]byte("<<<<<<< x\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := Read(b)
		if err != nil {
			return
		}
		enc, err := Encode(l)
		if err != nil {
			t.Fatalf("Encode of a lock that Read accepted: %v", err)
		}
		if !bytes.Equal(enc, b) {
			t.Fatalf("Encode(Read(b)) != b")
		}
		_ = l.Set()
		_ = l.EntryLine("tools", "x", "default", "y")
	})
}
