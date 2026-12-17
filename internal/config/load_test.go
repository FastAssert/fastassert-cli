package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

func put(t *testing.T, dir, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func wantPathErr(t *testing.T, err error, code int) *surface.PathError {
	t.Helper()
	var pe *surface.PathError
	if !errors.As(err, &pe) || pe.Code != code {
		t.Fatalf("err = %v, want *surface.PathError code %d", err, code)
	}
	return pe
}

func TestLoadAbsent(t *testing.T) {
	c, err := Load(t.TempDir(), now)
	if c != nil || err != nil {
		t.Fatalf("Load = %v, %v; want nil, nil", c, err)
	}
}

func TestLoadOK(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, FileName, "schemaVersion: 1\nroles: [viewer, admin]\n")
	c, err := Load(dir, now)
	if err != nil || c == nil || strings.Join(c.Roles, ",") != "viewer,admin" {
		t.Fatalf("Load = %+v, %v", c, err)
	}
}

func TestLoadContentError(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, FileName, "schemaVersion: 2\n")
	_, err := Load(dir, now)
	var ce *Error
	if !errors.As(err, &ce) {
		t.Fatalf("err = %v, want *config.Error", err)
	}
}

func TestLoadNoWorkdir(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing"), now)
	if err == nil {
		t.Fatal("want an error")
	}
	var pe *surface.PathError
	if errors.As(err, &pe) {
		t.Fatalf("a missing workdir is a plain error, got %v", err)
	}
}

func TestLoadSymlink(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "real.yaml", "schemaVersion: 1\n")
	if err := os.Symlink("real.yaml", filepath.Join(dir, FileName)); err != nil {
		t.Skip(err)
	}
	_, err := Load(dir, now)
	if pe := wantPathErr(t, err, 4); pe.Path != FileName {
		t.Errorf("path %q", pe.Path)
	}
}

func TestLoadDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, FileName), 0o750); err != nil {
		t.Fatal(err)
	}
	_, err := Load(dir, now)
	_ = wantPathErr(t, err, 4)
}

func TestLoadTooLarge(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, FileName, "schemaVersion: 1\n#"+strings.Repeat("x", MaxBytes))
	_, err := Load(dir, now)
	_ = wantPathErr(t, err, 4)
}

func TestLoadParseTooLargeMapped(t *testing.T) {
	// A file at exactly MaxBytes passes ReadRegular; Parse takes over from there.
	dir := t.TempDir()
	put(t, dir, FileName, "schemaVersion: 1\n#"+strings.Repeat("x", MaxBytes-len("schemaVersion: 1\n#")))
	if _, err := Load(dir, now); err != nil {
		t.Fatalf("a file of MaxBytes loads: %v", err)
	}
	if got := mapTooLarge(ErrTooLarge); got == nil {
		t.Fatal("ErrTooLarge not mapped")
	} else {
		_ = wantPathErr(t, got, 4)
	}
	other := errors.New("x")
	if !errors.Is(mapTooLarge(other), other) {
		t.Error("other errors pass through")
	}
}

func TestLoadYml(t *testing.T) {
	for _, withYaml := range []bool{false, true} {
		dir := t.TempDir()
		put(t, dir, "fastassert.yml", "schemaVersion: 1\n")
		if withYaml {
			put(t, dir, FileName, "schemaVersion: 1\n")
		}
		_, err := Load(dir, now)
		pe := wantPathErr(t, err, 2)
		if pe.Path != "fastassert.yml" || !strings.Contains(pe.Reason, `rename "fastassert.yml" to fastassert.yaml`) {
			t.Errorf("withYaml=%v: %+v", withYaml, pe)
		}
	}
}

func TestLoadCaseVariant(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "FastAssert.yaml", "schemaVersion: 1\n")
	_, err := Load(dir, now)
	pe := wantPathErr(t, err, 2)
	if pe.Path != "FastAssert.yaml" {
		t.Errorf("path %q", pe.Path)
	}
}

func TestLoadUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads anything")
	}
	dir := t.TempDir()
	put(t, dir, FileName, "schemaVersion: 1\n")
	if err := os.Chmod(filepath.Join(dir, FileName), 0); err != nil {
		t.Fatal(err)
	}
	_, err := Load(dir, now)
	if err == nil {
		t.Fatal("want an error")
	}
	var pe *surface.PathError
	if errors.As(err, &pe) {
		t.Fatalf("EACCES is a plain error, got %v", err)
	}
}
