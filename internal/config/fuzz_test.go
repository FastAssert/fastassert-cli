package config

import (
	"errors"
	"io/fs"
	"os"
	"testing"
	"time"
)

// FuzzParse: Parse never panics, and every input over MaxBytes is refused with ErrTooLarge.
func FuzzParse(f *testing.F) {
	err := fs.WalkDir(os.DirFS("testdata"), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(os.DirFS("testdata"), p)
		if err == nil {
			f.Add(b)
		}
		return err
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte("\xEF\xBB\xBFschemaVersion: 1\n"))
	f.Add([]byte("\xFF\xFEs\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, err := Parse(data, time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC))
		if len(data) > MaxBytes && !errors.Is(err, ErrTooLarge) {
			t.Fatalf("%d bytes accepted or mis-refused: %v", len(data), err)
		}
	})
}
