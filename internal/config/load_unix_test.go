//go:build unix

package config

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestLoadFIFO(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, FileName), 0o600); err != nil {
		t.Skip(err)
	}
	_, err := Load(dir, now)
	_ = wantPathErr(t, err, 4)
}
