package surface

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"

	"github.com/FastAssert/fastassert-cli/internal/canon"
	"github.com/FastAssert/fastassert-cli/internal/files"
)

// Where surface files and the run marker live, relative to the working directory (S13).
const (
	SurfaceDir = ".fastassert/surface"
	RunMarker  = ".fastassert/run.json"

	stateDir       = ".fastassert"
	maxMarkerBytes = 1024
	maxDirEntries  = 1000
)

// PathError is a refusal to touch a path (S11). Code is the exit code of surface --stdin: 2 for
// a case-insensitive name collision, 4 for a symlinked or non-directory path component.
type PathError struct {
	Path, Reason string
	Code         int
}

// afterCheck, when set by a test, runs after a directory passed its Lstat check and before it
// is opened, so a test can swap the directory for a symlink in that window. Nil in production.
var afterCheck func(path string)

func (e *PathError) Error() string { return fmt.Sprintf("%q: %s", e.Path, e.Reason) }

// openSub opens the directory name inside parent as its own root; path is how it is named in
// errors. When create is true it is made first if missing; otherwise a missing directory
// returns nil, nil. It must be a real directory: an os.Root follows symlinks that stay inside
// it, so the entry is Lstat-ed, then opened, and the opened directory must be the one Lstat saw
// (os.SameFile and the type), or a swap in between could redirect every later read or write.
// Everything after this goes through the returned root, never through a path again.
func openSub(parent *os.Root, name, path string, create bool) (*os.Root, error) {
	if create {
		if err := parent.Mkdir(name, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("create %q: %w", path, err)
		}
	}
	fi, err := parent.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) && !create {
		return nil, nil
	}
	if err != nil {
		return nil, &PathError{path, "cannot be inspected: " + err.Error(), 4}
	}
	if !fi.IsDir() { // a symlink reports ModeSymlink, never IsDir
		return nil, &PathError{path, "is a symbolic link or not a directory; refusing to use it", 4}
	}
	if afterCheck != nil {
		afterCheck(path)
	}
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return nil, &PathError{path, "changed while it was being opened; refusing to use it", 4}
	}
	opened, err := sub.Stat(".")
	if err != nil || !opened.IsDir() || !os.SameFile(fi, opened) {
		_ = sub.Close()
		return nil, &PathError{path, "changed while it was being opened; refusing to use it", 4}
	}
	return sub, nil
}

// openDirs opens workdir, then .fastassert and, when surface is true, .fastassert/surface
// inside it, each through openSub. It returns the innermost directory and a function closing
// all of them. When create is false and a directory is missing, it returns nil and a no-op.
func openDirs(workdir string, create, surface bool) (*os.Root, func(), error) {
	r, err := os.OpenRoot(workdir)
	if err != nil {
		return nil, func() {}, err
	}
	closers := []*os.Root{r}
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			_ = closers[i].Close()
		}
	}
	steps := []struct{ name, path string }{{stateDir, stateDir}}
	if surface {
		steps = append(steps, struct{ name, path string }{"surface", SurfaceDir})
	}
	cur := r
	for _, st := range steps {
		sub, err := openSub(cur, st.name, st.path, create)
		if err != nil || sub == nil {
			closeAll()
			return nil, func() {}, err
		}
		closers = append(closers, sub)
		cur = sub
	}
	return cur, closeAll, nil
}

// WriteFile validates and encodes f, then writes it atomically as FileName(role, view) in
// workdir/.fastassert/surface and returns the slash-separated path relative to workdir. The
// directories are created as needed. It refuses a symlinked or non-directory path component
// (PathError code 4) and a name that exists only in another letter case (code 2).
func WriteFile(workdir string, f *File) (string, error) {
	data, err := Encode(f)
	if err != nil {
		return "", err
	}
	return WriteEncoded(workdir, f, data)
}

// WriteEncoded is WriteFile for bytes the caller already has from Encode or BuildEncoded, so a
// large surface is not encoded twice. data must be Encode(f); only f's role and view are used
// here, to name the file.
func WriteEncoded(workdir string, f *File, data []byte) (string, error) {
	if f == nil || !ValidID(f.Role) || !ValidID(f.View) {
		return "", invalidf("role and view must be valid IDs")
	}
	name := FileName(f.Role, f.View)
	sd, closeAll, err := openDirs(workdir, true, true)
	defer closeAll()
	if err != nil {
		return "", err
	}
	if err := checkCase(sd, name); err != nil {
		return "", err
	}
	if err := files.WriteAtomic(sd, name, data, 0o644); err != nil {
		return "", err
	}
	return SurfaceDir + "/" + name, nil
}

// checkCase refuses a target when the directory holds an entry that equals it in another case.
func checkCase(sd *os.Root, name string) error {
	d, err := sd.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return err
	}
	if n, ok := files.CaseClash(names, name); ok {
		return &PathError{SurfaceDir + "/" + n, fmt.Sprintf("differs from %q only in letter case; rename or delete it", name), 2}
	}
	return nil
}

// ReadDir reads every surface file in workdir/.fastassert/surface in name order (S10). The
// directory is untrusted: a symlink, subdirectory, other non-regular entry, leftover temp file
// or non-.json name is an error, as is a file that does not Decode, one whose name is not
// FileName(role, view) of its content, a byte total over MaxRunBytes, or entries holding more
// than MaxRunValues values together. A missing directory returns nil, nil.
func ReadDir(workdir string) ([]*File, error) {
	sd, closeAll, err := openDirs(workdir, false, true)
	defer closeAll()
	if err != nil || sd == nil {
		return nil, err
	}
	var read []files.File
	var total int64
	skipped, err := files.WalkRoot(sd,
		files.Limits{MaxFileSize: MaxRunBytes, MaxEntries: maxDirEntries, MaxDepth: 0},
		func(f files.File) error {
			total += int64(len(f.Data))
			if total > MaxRunBytes {
				return fmt.Errorf("%w: %q takes the surface files past %d bytes in total", ErrTooLarge, f.Path, MaxRunBytes)
			}
			read = append(read, f)
			return nil
		})
	var le *files.LimitError
	if errors.As(err, &le) {
		return nil, fmt.Errorf("%w: more than %d entries in %s; delete stale files and rerun the tests", ErrTooLarge, le.Max, SurfaceDir)
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", SurfaceDir, err)
	}
	if len(skipped) > 0 {
		s := skipped[0]
		return nil, fmt.Errorf("%w: %q in %s was not read (%s); remove it", ErrInvalid, s.Path, SurfaceDir, s.Reason)
	}
	sort.Slice(read, func(i, j int) bool { return read[i].Path < read[j].Path })
	out := make([]*File, 0, len(read))
	values := 0
	for _, rf := range read {
		switch {
		case files.IsTemp(rf.Path):
			return nil, fmt.Errorf("%w: %q is a leftover from an interrupted write; delete it and rerun the tests", ErrInvalid, rf.Path)
		case !strings.HasSuffix(rf.Path, ".json"):
			return nil, fmt.Errorf("%w: %q in %s is not a .json surface file; remove it", ErrInvalid, rf.Path, SurfaceDir)
		}
		f, err := Decode(rf.Data)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", rf.Path, err)
		}
		if want := FileName(f.Role, f.View); rf.Path != want {
			return nil, fmt.Errorf("%w: %q holds role %q view %q, which belongs in %q", ErrInvalid, rf.Path, f.Role, f.View, want)
		}
		if values += EntryValues(f); values > MaxRunValues {
			return nil, fmt.Errorf("%w: %q takes the surface files past %d values in total", ErrTooLarge, rf.Path, MaxRunValues)
		}
		out = append(out, f)
	}
	return out, nil
}

// GuardRunID is the run ID of the marker ReplaceDir leaves while it is replacing the surface
// directory. It passes ValidID but is not a dump run ID (dump-<16 hex>) or a helper's.
const GuardRunID = "incomplete-write"

// replaceHook, when set by a test, runs before each file ReplaceDir writes and may fail it.
var replaceHook func(name string) error

// markerBytes is the content of .fastassert/run.json for id, exactly what ReadRunMarker accepts.
func markerBytes(id string) []byte { return []byte(`{"runId": "` + id + "\"}\n") }

// ReadRunMarker returns the run ID in workdir/.fastassert/run.json (S13), or "" when there is no
// marker. The file is read through a root, must be a regular file of at most 1 KiB, and must be
// exactly {"runId": <ValidID>}.
func ReadRunMarker(workdir string) (string, error) {
	fa, closeAll, err := openDirs(workdir, false, false)
	defer closeAll()
	if err != nil || fa == nil {
		return "", err
	}
	data, err := files.ReadRegular(fa, "run.json", maxMarkerBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", nil
	case errors.Is(err, files.ErrNotRegular):
		return "", fmt.Errorf("%q is a symbolic link or not a regular file; refusing to read it", RunMarker)
	case errors.Is(err, files.ErrChanged):
		return "", fmt.Errorf("%q changed while it was being read", RunMarker)
	case errors.Is(err, files.ErrTooLarge):
		return "", fmt.Errorf("%w: %q is over %d bytes", ErrInvalid, RunMarker, maxMarkerBytes)
	case err != nil:
		return "", fmt.Errorf("%q: %w", RunMarker, err)
	}
	v, err := canon.Parse(data)
	if err != nil {
		return "", fmt.Errorf("%w: %q: %w", ErrInvalid, RunMarker, err)
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) != 1 {
		return "", fmt.Errorf(`%w: %q must be exactly {"runId": "..."}`, ErrInvalid, RunMarker)
	}
	id, ok := m["runId"].(string)
	if !ok {
		return "", fmt.Errorf("%w: %q: runId is not a string", ErrInvalid, RunMarker)
	}
	if !ValidID(id) {
		return "", fmt.Errorf("%w: %q: runId %q is not a valid run ID", ErrInvalid, RunMarker, id)
	}
	return id, nil
}

// CrosscheckDir is where dump --crosscheck writes its surface files, relative to the working
// directory. It is never read by lock or audit.
const CrosscheckDir = ".fastassert/crosscheck"

// ReplaceDir replaces the contents of workdir/.fastassert/<sub> (sub is "surface" or
// "crosscheck") with out, which maps FileName(role, DefaultView) to the bytes BuildEncoded
// returned. When runID is not "" (surface only) it also replaces .fastassert/run.json, written
// last, with the marker ReadRunMarker accepts. It returns the written paths relative to
// workdir, slash-separated, in name order, marker last.
//
// The directory is untrusted. Before anything is removed it is listed, and an entry that is not
// a regular *.json file or a regular files.IsTemp leftover (a symlink, subdirectory, other
// type, foreign name, or more than maxDirEntries entries) is a PathError with code 4 naming it,
// and nothing is deleted. So is an existing run.json that is not a regular file. A new name
// that differs from another only in letter case, or from an existing entry, is code 2.
// "crosscheck" never touches surface/ or run.json.
func ReplaceDir(workdir, sub string, out map[string][]byte, runID string) ([]string, error) {
	var rel string
	switch sub {
	case "surface":
		rel = SurfaceDir
	case "crosscheck":
		rel = CrosscheckDir
	default:
		return nil, invalidf("unknown output directory %q", sub)
	}
	if runID != "" && (sub != "surface" || !ValidID(runID)) {
		return nil, invalidf("run ID %q is not allowed here", runID)
	}
	names := make([]string, 0, len(out))
	for n := range out {
		id, ok := strings.CutSuffix(n, ".json")
		if !ok || !ValidID(id) || FileName(id, DefaultView) != n {
			return nil, invalidf("output name %q is not <role>.json with a valid role", n)
		}
		names = append(names, n)
	}
	sort.Strings(names)
	for i := 1; i < len(names); i++ {
		if strings.EqualFold(names[i], names[i-1]) {
			return nil, &PathError{rel + "/" + names[i], fmt.Sprintf("differs from %q only in letter case", names[i-1]), 2}
		}
	}

	fa, closeFA, err := openDirs(workdir, true, false)
	defer closeFA()
	if err != nil {
		return nil, err
	}
	sd, err := openSub(fa, sub, rel, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sd.Close() }()

	old, err := listOwned(sd, rel)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if c, ok := files.CaseClash(old, n); ok {
			return nil, &PathError{rel + "/" + c, fmt.Sprintf("differs from %q only in letter case; rename or delete it", n), 2}
		}
	}
	if runID != "" {
		if fi, err := fa.Lstat("run.json"); err == nil {
			if !fi.Mode().IsRegular() {
				return nil, &PathError{RunMarker, "is a symbolic link or not a regular file; refusing to replace it", 4}
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, &PathError{RunMarker, "cannot be inspected: " + err.Error(), 4}
		}
	}

	// Nothing has been deleted so far. From here a failure or a kill can leave a partial
	// directory. In surface mode a guard marker, which no run's files can carry, is written
	// first, so lock --update and audit refuse the leftovers; only the final marker
	// replaces it. A crosscheck directory is never read by lock or audit, so it needs no guard.
	if runID != "" {
		if err := files.WriteAtomic(fa, "run.json", markerBytes(GuardRunID), 0o644); err != nil {
			return nil, fmt.Errorf("write %s: %w", RunMarker, err)
		}
	}
	for _, n := range old {
		if err := sd.Remove(n); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("remove %s/%s: %w", rel, n, err)
		}
	}
	paths := make([]string, 0, len(names)+1)
	for _, n := range names {
		if replaceHook != nil {
			if err := replaceHook(n); err != nil {
				return nil, fmt.Errorf("write %s/%s: %w", rel, n, err)
			}
		}
		if err := files.WriteAtomic(sd, n, out[n], 0o644); err != nil {
			return nil, fmt.Errorf("write %s/%s: %w", rel, n, err)
		}
		paths = append(paths, rel+"/"+n)
	}
	if runID != "" {
		if err := files.WriteAtomic(fa, "run.json", markerBytes(runID), 0o644); err != nil {
			return nil, fmt.Errorf("write %s: %w", RunMarker, err)
		}
		paths = append(paths, RunMarker)
	}
	return paths, nil
}

// ClearSurface removes the surface files of an earlier run and leaves the guard marker, which
// lock --update and audit refuse, until a later run replaces it (cli#21). It refuses
// what ReplaceDir refuses, with nothing deleted. Without a .fastassert directory it does nothing.
func ClearSurface(workdir string) error {
	fa, closeAll, err := openDirs(workdir, false, false)
	closeAll()
	if err != nil || fa == nil {
		return err
	}
	_, err = ReplaceDir(workdir, "surface", nil, GuardRunID)
	return err
}

// listOwned lists sd and returns the names ReplaceDir may delete: regular *.json files and
// regular temp leftovers. Anything else is a PathError with code 4.
func listOwned(sd *os.Root, rel string) ([]string, error) {
	d, err := sd.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	es, err := d.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	if len(es) > maxDirEntries {
		return nil, &PathError{rel, fmt.Sprintf("holds more than %d entries; refusing to clear it", maxDirEntries), 4}
	}
	owned := make([]string, 0, len(es))
	for _, e := range es {
		n := e.Name()
		if !e.Type().IsRegular() || (!strings.HasSuffix(n, ".json") && !files.IsTemp(n)) {
			return nil, &PathError{rel + "/" + n, "is not a regular .json file or a leftover temp file; refusing to clear the directory", 4}
		}
		owned = append(owned, n)
	}
	return owned, nil
}
