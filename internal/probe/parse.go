package probe

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"syscall"
)

// pinfo is one process in a snapshot. start is the Linux starttime (clock ticks since boot,
// /proc/<pid>/stat field 22); 0 on macOS.
type pinfo struct {
	ppid, pgid int
	sid        int // session ID (Linux; 0 on macOS)
	state      byte
	start      uint64
}

// parseStat parses /proc/<pid>/stat. The comm field may hold spaces and parentheses, so the
// fields are read after the last ')': state(3) ppid(4) pgrp(5) session(6) ... starttime(22).
func parseStat(b []byte) (pinfo, error) {
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return pinfo{}, errors.New("probe: /proc stat without a comm field")
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 20 {
		return pinfo{}, fmt.Errorf("probe: /proc stat has %d fields after the comm, want at least 20", len(f))
	}
	ppid, err1 := strconv.Atoi(f[1])
	pgid, err2 := strconv.Atoi(f[2])
	sid, err3 := strconv.Atoi(f[3])
	start, err4 := strconv.ParseUint(f[19], 10, 64)
	if err := errors.Join(err1, err2, err3, err4); err != nil || ppid < 0 || pgid < 0 || sid < 0 {
		return pinfo{}, fmt.Errorf("probe: bad /proc stat: %q", b)
	}
	return pinfo{ppid: ppid, pgid: pgid, sid: sid, state: f[0][0], start: start}, nil
}

// readStat reads and parses one /proc/<pid>/stat through read. A process that is gone (or
// exits mid-read, leaving the file missing or empty) is skipped: ok false, no error. An
// unparseable stat is re-read once, so a read racing the exit is not a walk failure; one that
// stays malformed is.
func readStat(read func() ([]byte, error)) (in pinfo, ok bool, err error) {
	for try := 0; ; try++ {
		b, err := read()
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
				return pinfo{}, false, nil
			}
			return pinfo{}, false, err
		}
		if len(b) == 0 && try > 0 {
			return pinfo{}, false, nil
		}
		in, perr := parseStat(b)
		if perr == nil {
			return in, true, nil
		}
		if try > 0 {
			return pinfo{}, false, perr
		}
	}
}
