package probe

import (
	"errors"
	"io/fs"
	"strings"
	"syscall"
	"testing"
)

func TestParseStat(t *testing.T) {
	// Fields after the comm: state(3) ppid(4) pgrp(5) session(6) ... starttime(22).
	rest := "S 10 20 30 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 10"
	with := func(i int, v string) string { // field i after the comm (0 = state)
		f := strings.Fields(rest)
		f[i] = v
		return strings.Join(f, " ")
	}
	for _, tc := range []struct {
		name, in string
		want     pinfo
		bad      bool
	}{
		{"plain", "42 (sleep) " + rest, pinfo{ppid: 10, pgid: 20, sid: 30, state: 'S', start: 987654}, false},
		{"comm with parens and spaces", "42 (a) (b) c) " + rest, pinfo{ppid: 10, pgid: 20, sid: 30, state: 'S', start: 987654}, false},
		{"zombie", "42 (x) Z" + rest[1:], pinfo{ppid: 10, pgid: 20, sid: 30, state: 'Z', start: 987654}, false},
		{"no paren", "42 sleep " + rest, pinfo{}, true},
		{"too few fields", "42 (x) S 1 2 3", pinfo{}, true},
		{"non-integer ppid", "42 (x) " + with(1, "x"), pinfo{}, true},
		{"non-integer pgrp", "42 (x) " + with(2, "1.5"), pinfo{}, true},
		{"non-integer session", "42 (x) " + with(3, "s"), pinfo{}, true},
		{"negative session", "42 (x) " + with(3, "-5"), pinfo{}, true},
		{"non-integer start", "42 (x) " + with(19, "9x"), pinfo{}, true},
		{"negative ppid", "42 (x) " + with(1, "-1"), pinfo{}, true},
		{"empty state", "42 (x)", pinfo{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseStat([]byte(tc.in))
			if tc.bad {
				if err == nil {
					t.Fatalf("parsed %+v", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}
}

// TestReadStat: a process exiting mid-walk is skipped, not a walk failure; a stat that stays
// malformed is one.
func TestReadStat(t *testing.T) {
	good := []byte("42 (x) S 10 20 30 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 10")
	gone := func() ([]byte, error) { return nil, fs.ErrNotExist }
	seq := func(rs ...func() ([]byte, error)) func() ([]byte, error) {
		i := 0
		return func() ([]byte, error) { r := rs[min(i, len(rs)-1)]; i++; return r() }
	}
	val := func(b string) func() ([]byte, error) { return func() ([]byte, error) { return []byte(b), nil } }
	for _, tc := range []struct {
		name   string
		read   func() ([]byte, error)
		ok     bool
		failed bool
	}{
		{"good", val(string(good)), true, false},
		{"gone", gone, false, false},
		{"gone with ESRCH", func() ([]byte, error) { return nil, syscall.ESRCH }, false, false},
		{"other read error", func() ([]byte, error) { return nil, errors.New("EIO") }, false, true},
		{"empty, then gone", seq(val(""), gone), false, false},
		{"truncated, then empty", seq(val("42 (x) S 1"), val("")), false, false},
		{"truncated, then good", seq(val("42 (x) S 1"), val(string(good))), true, false},
		{"malformed twice", val("42 (x) S 1"), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, ok, err := readStat(tc.read)
			if ok != tc.ok || (err != nil) != tc.failed {
				t.Fatalf("readStat = %+v, %v, %v; want ok=%v failed=%v", in, ok, err, tc.ok, tc.failed)
			}
			if ok && in.start != 987654 {
				t.Fatalf("parsed %+v", in)
			}
		})
	}
}
