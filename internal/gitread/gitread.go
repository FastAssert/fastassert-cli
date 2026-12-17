// Package gitread reads fastassert.lock and fastassert.yaml from git commit objects, never from
// the working tree, so a pull request's tests cannot rewrite what the CI gate compares (R3). It
// runs git as a hardened subprocess (A4): an environment built from nothing, fixed -c options,
// literal subcommands, a timeout that kills the whole process group, and capped output.
package gitread

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/FastAssert/fastassert-cli/internal/config"
	"github.com/FastAssert/fastassert-cli/internal/files"
	"github.com/FastAssert/fastassert-cli/internal/lock"
	"github.com/FastAssert/fastassert-cli/internal/surface"
)

const (
	// DefaultTimeout bounds each git call when Reader.Timeout is zero.
	DefaultTimeout = 30 * time.Second

	waitDelay   = time.Second
	maxTree     = 8 << 20 // ls-tree output (P5)
	maxLine     = 4096    // rev-parse output
	maxStderr   = 4096
	tooLargeMsg = "git output is over its size limit; refusing to read it"
)

// Reader runs git for one working directory.
type Reader struct {
	// Git is the git binary; "" means exec.LookPath("git").
	Git string
	// Dir is the working directory, which must be the repository root.
	Dir string
	// GitDir and WorkTree are for tests only: when GitDir is set, git runs with
	// --git-dir=GitDir --work-tree=WorkTree (or Dir when WorkTree is "") instead of -C Dir.
	GitDir, WorkTree string
	// Timeout bounds each git call; 0 means DefaultTimeout.
	Timeout time.Duration
}

// Snapshot is what one commit holds at its root.
type Snapshot struct {
	// SHA is the full object name of the commit.
	SHA string
	// LockPresent is true when the root has an entry named exactly fastassert.lock, of any type.
	LockPresent bool
	// LockReadable is true when that entry is a regular blob (mode 100644 or 100755) of at most
	// lock.MaxLockBytes; Lock then holds its bytes.
	LockReadable bool
	Lock         []byte
	// Config is fastassert.yaml's bytes, or nil when the commit has none.
	Config []byte
}

// treeEntry is one line of ls-tree -l output. size is -1 for entries that are not blobs.
type treeEntry struct {
	mode, kind, oid, name string
	size                  int64
}

// CheckRoot refuses (code 2) a Dir that is not the top level of its repository, which also stops
// a directory that is not a repository from using one above it (F3).
func (r *Reader) CheckRoot(ctx context.Context) error {
	dir, err := r.dir()
	if err != nil {
		return err
	}
	out, err := r.call(ctx, dir, maxLine, "rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	top, err := filepath.EvalSymlinks(strings.TrimSuffix(string(out), "\n"))
	if err != nil {
		return &surface.PathError{Path: dir, Reason: "cannot resolve the repository root: " + err.Error(), Code: 3}
	}
	if top != dir {
		return &surface.PathError{Path: dir, Reason: fmt.Sprintf("is not the repository root %q; audit runs at the repository root in v0.1", top), Code: 2}
	}
	return nil
}

// IsAncestor reports whether base is an ancestor of head (merge-base --is-ancestor). Not an
// ancestor is false with no error; the caller decides that it is exit 4 (R17). Any other git
// failure is code 3 (G4). Both revisions must have been validated by the caller (A1).
func (r *Reader) IsAncestor(ctx context.Context, base, head string) (bool, error) {
	o, err := r.run(ctx, base, maxLine, "merge-base", "--is-ancestor", "--end-of-options", base, head)
	if err != nil {
		return false, err
	}
	switch o.status {
	case 0:
		return true, nil
	case 1:
		return false, nil
	}
	return false, failed(base, "merge-base", o)
}

// Snapshot reads the root of the commit rev names. rev must have been validated by the caller
// (A1). A bad revision is code 3; fastassert.yaml as a symlink, a non-blob or over
// config.MaxBytes is code 4; fastassert.yml or a case variant of fastassert.yaml is code 2.
func (r *Reader) Snapshot(ctx context.Context, rev string) (*Snapshot, error) {
	out, err := r.call(ctx, rev, maxLine, "rev-parse", "--verify", "--end-of-options", rev+"^{commit}")
	if err != nil {
		return nil, err
	}
	sha := strings.TrimSuffix(string(out), "\n")
	if !isOID(sha) {
		return nil, &surface.PathError{Path: rev, Reason: fmt.Sprintf("git rev-parse returned %q, not an object name", sha), Code: 3}
	}
	out, err = r.call(ctx, rev, maxTree, "ls-tree", "-z", "-l", "--full-tree", sha)
	if err != nil {
		return nil, err
	}
	entries, err := parseTree(out)
	if err != nil {
		return nil, &surface.PathError{Path: rev, Reason: "git ls-tree: " + err.Error(), Code: 3}
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.name
	}
	if err := wrongName(names); err != nil {
		return nil, err
	}
	lockEntry, err := find(entries, lock.FileName)
	if err != nil {
		return nil, err
	}
	cfgEntry, err := find(entries, config.FileName)
	if err != nil {
		return nil, err
	}

	s := &Snapshot{SHA: sha}
	if lockEntry != nil {
		s.LockPresent = true
		e := lockEntry
		if e.kind == "blob" && (e.mode == "100644" || e.mode == "100755") && e.size <= lock.MaxLockBytes {
			if s.Lock, err = r.blob(ctx, e, lock.MaxLockBytes); err != nil {
				return nil, err
			}
			s.LockReadable = true
		}
	}
	if e := cfgEntry; e != nil {
		if e.kind != "blob" || (e.mode != "100644" && e.mode != "100755") {
			return nil, &surface.PathError{Path: config.FileName, Reason: fmt.Sprintf("is a %s of mode %s in commit %s, not a regular file; refusing to read it", e.kind, e.mode, sha), Code: 4}
		}
		if e.size > config.MaxBytes {
			return nil, &surface.PathError{Path: config.FileName, Reason: fmt.Sprintf("is %d bytes in commit %s; at most %d", e.size, sha, config.MaxBytes), Code: 4}
		}
		if s.Config, err = r.blob(ctx, e, config.MaxBytes); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// blob reads one blob with cat-file (never show, so no textconv or filter runs), capped at
// limit+1 bytes. It must have the size ls-tree listed. The result is never nil.
func (r *Reader) blob(ctx context.Context, e *treeEntry, limit int) ([]byte, error) {
	data, err := r.call(ctx, e.name, limit+1, "cat-file", "blob", e.oid)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != e.size {
		return nil, &surface.PathError{Path: e.name, Reason: fmt.Sprintf("git cat-file returned %d bytes; ls-tree listed %d", len(data), e.size), Code: 4}
	}
	if data == nil {
		data = []byte{}
	}
	return data, nil
}

// find returns the entry named exactly name, nil when there is none, and refuses (code 4) a
// tree that lists the name twice, which git itself never writes.
func find(entries []treeEntry, name string) (*treeEntry, error) {
	var found *treeEntry
	for i := range entries {
		if entries[i].name != name {
			continue
		}
		if found != nil {
			return nil, &surface.PathError{Path: name, Reason: "is listed twice in the commit's tree; refusing to read it", Code: 4}
		}
		found = &entries[i]
	}
	return found, nil
}

// wrongName refuses fastassert.yml and any case variant of fastassert.yaml (code 2), as
// config.Load does for the working tree.
func wrongName(names []string) error {
	const yml = "fastassert.yml"
	for _, n := range names {
		if strings.EqualFold(n, yml) {
			return &surface.PathError{Path: n, Reason: fmt.Sprintf("is not read; rename %q to %s", n, config.FileName), Code: 2}
		}
	}
	if n, ok := files.CaseClash(names, config.FileName); ok {
		return &surface.PathError{Path: n, Reason: fmt.Sprintf("differs from %q only in letter case; rename %q to %s", config.FileName, n, config.FileName), Code: 2}
	}
	return nil
}

// parseTree parses ls-tree -z -l output: "<mode> <type> <oid> <size>\t<name>\0" per entry,
// where size is right-aligned and "-" for entries that are not blobs.
func parseTree(out []byte) ([]treeEntry, error) {
	var entries []treeEntry
	for rec := range strings.SplitSeq(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		if rec == "" && len(out) == 0 {
			break
		}
		meta, name, ok := strings.Cut(rec, "\t")
		if !ok || name == "" {
			return nil, fmt.Errorf("malformed entry %q", rec)
		}
		f := strings.Fields(meta)
		if len(f) != 4 || !isOID(f[2]) {
			return nil, fmt.Errorf("malformed entry %q", rec)
		}
		e := treeEntry{mode: f[0], kind: f[1], oid: f[2], name: name, size: -1}
		if f[3] != "-" {
			n, err := strconv.ParseInt(f[3], 10, 64)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("malformed size in entry %q", rec)
			}
			e.size = n
		} else if e.kind == "blob" {
			return nil, fmt.Errorf("blob without a size in entry %q", rec)
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// isOID reports whether s is a full SHA-1 or SHA-256 object name in lower-case hex.
func isOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// dir returns Dir made absolute with every symlink resolved (G7), or a code-3 error.
func (r *Reader) dir() (string, error) {
	abs, err := filepath.Abs(r.Dir)
	if err == nil {
		abs, err = filepath.EvalSymlinks(abs)
	}
	if err != nil {
		return "", &surface.PathError{Path: r.Dir, Reason: "cannot resolve the working directory: " + err.Error(), Code: 3}
	}
	return abs, nil
}

// outcome is a finished git call: its stdout, its (capped) stderr and its exit status.
type outcome struct {
	out    []byte
	stderr string
	status int
}

// call runs git and returns its stdout, turning a non-zero exit into a code-3 error.
func (r *Reader) call(ctx context.Context, path string, limit int, args ...string) ([]byte, error) {
	o, err := r.run(ctx, path, limit, args...)
	if err != nil {
		return nil, err
	}
	if o.status != 0 {
		return nil, failed(path, args[0], o)
	}
	return o.out, nil
}

// failed is the code-3 error for a git call that exited non-zero, quoting its stderr.
func failed(path, sub string, o outcome) error {
	return &surface.PathError{Path: path, Reason: fmt.Sprintf("git %s failed (exit %d): %q", sub, o.status, strings.TrimSpace(o.stderr)), Code: 3}
}

// run runs one git subcommand. A git that cannot start is code 3; a timeout, a child that holds
// the pipes past WaitDelay, or stdout over limit is code 4. A non-zero exit is returned in the
// outcome, not as an error.
func (r *Reader) run(ctx context.Context, path string, limit int, args ...string) (outcome, error) {
	dir, err := r.dir()
	if err != nil {
		return outcome{}, err
	}
	git := r.Git
	if git == "" {
		if git, err = exec.LookPath("git"); err != nil {
			return outcome{}, &surface.PathError{Path: "git", Reason: "cannot be found: " + err.Error(), Code: 3}
		}
	}
	full := []string{"-c", "safe.bareRepository=explicit", "-c", "core.fsmonitor=false", "-c", "safe.directory=" + dir}
	if r.GitDir != "" {
		wt := r.WorkTree
		if wt == "" {
			wt = dir
		}
		full = append(full, "--git-dir="+r.GitDir, "--work-tree="+wt)
	} else {
		full = append(full, "-C", dir)
	}
	full = append(full, args...)

	timeout := r.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, git, full...) //nolint:gosec // G204: fixed literal subcommands; rev validated (A1); git from LookPath
	cmd.Env = []string{
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_NO_REPLACE_OBJECTS=1",
		"GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_NO_LAZY_FETCH=1", "LC_ALL=C",
	}
	cmd.WaitDelay = waitDelay
	killGroup(cmd)
	stdout := &capped{max: limit, onOver: cancel}
	stderr := &capped{max: maxStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr

	err = cmd.Run()
	switch {
	case stdout.over:
		return outcome{}, &surface.PathError{Path: path, Reason: fmt.Sprintf("git %s: %s (%d bytes)", args[0], tooLargeMsg, limit), Code: 4}
	case ctx.Err() != nil:
		return outcome{}, &surface.PathError{Path: path, Reason: fmt.Sprintf("git %s did not finish within %s; stopped it", args[0], timeout), Code: 4}
	case errors.Is(err, exec.ErrWaitDelay):
		killLeftovers(cmd)
		return outcome{}, &surface.PathError{Path: path, Reason: fmt.Sprintf("git %s left a process holding its output; stopped waiting", args[0]), Code: 4}
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return outcome{out: stdout.buf.Bytes(), stderr: stderr.buf.String(), status: exit.ExitCode()}, nil
	}
	if err != nil {
		return outcome{}, &surface.PathError{Path: git, Reason: fmt.Sprintf("cannot run git %s: %v", args[0], err), Code: 3}
	}
	return outcome{out: stdout.buf.Bytes(), stderr: stderr.buf.String()}, nil
}

// capped keeps at most max bytes. Past that, with onOver set, it records the overflow, calls
// onOver (which stops the process group) and fails the write; with onOver nil it drops the rest
// silently, so a chatty stderr cannot make git fail.
type capped struct {
	buf    bytes.Buffer
	max    int
	over   bool
	onOver func()
}

var errOver = errors.New(tooLargeMsg)

func (c *capped) Write(p []byte) (int, error) {
	room := c.max - c.buf.Len()
	if len(p) <= room {
		return c.buf.Write(p)
	}
	c.buf.Write(p[:room])
	if c.onOver == nil {
		return len(p), nil
	}
	c.over = true
	c.onOver()
	return room, errOver
}
