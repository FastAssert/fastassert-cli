package lock

import (
	"errors"
	"fmt"
	"slices"

	"github.com/FastAssert/fastassert-cli/internal/surface"
)

// ErrRoleOrder is the class of a *RoleError from Update when the declared role order cannot
// hold the run: a role of the run is missing from it, it lists a role twice, or two entries
// differ only in letter case.
var ErrRoleOrder = errors.New("invalid role order")

// Update merges a run into a lockfile and returns the result (L7). old may be nil (first run).
// Neither argument is modified, but the result shares entry values with both.
//
// roles is the declared order, lowest to highest (R14), and becomes the result's order exactly,
// so a reorder is a change. Rules:
//   - For each (role, view) file in the run, that pair's entries and evidence are replaced. An
//     empty file means the pair has no entries.
//   - A role of old that has no file in the run is kept whole. A role that has a file in the
//     run replaces ALL of its views: a view of that role missing from the run is dropped, with
//     its entries, evidence and views entries (a run that omits a view must not hide it from
//     the gate). Unless old.Method differs from the run's: then nothing is kept from old (no
//     entries, evidence or views entries), and the result is that of a first run with roles. One method per lockfile (L6); the role-order
//     checks still apply.
//   - A role of old that is not in roles is dropped with its views and any views entries that
//     name it. That is not an error.
//   - method is the run's. server is the run's, built from set.Server and set.ProtocolVersions,
//     and absent when the run has none.
//
// It returns the result and its canonical bytes (Encode's), so the caller writes exactly what
// was checked.
//
// Errors: a *RoleError (see RoleError for the rule and its classes, ErrInvalid or ErrRoleOrder)
// when roles cannot hold the run; ErrInvalid for a nil run or file, or when the result does not
// pass Encode's checks; ErrTooLarge when the result is over MaxLockBytes.
func Update(old *Lock, set *surface.Set, roles []string) (*Lock, []byte, error) {
	if set == nil {
		return nil, nil, invalidf("nil run")
	}
	pos, err := roleIndex(roles, ErrRoleOrder)
	if err != nil {
		return nil, nil, err
	}
	for _, f := range set.Files {
		if f == nil {
			return nil, nil, invalidf("nil file in run")
		}
		if _, ok := pos[f.Role]; !ok {
			return nil, nil, &RoleError{ErrRoleOrder, fmt.Sprintf("role %q of the run is not in the declared roles", f.Role)}
		}
	}

	type pair struct{ role, view string }
	files := map[pair]*surface.File{}
	u := &Lock{Method: set.Method, Roles: slices.Clone(roles)}
	// One method per lockfile (L6): a run of another method replaces the lockfile, so nothing is
	// kept from old and its kept pairs are not relabelled.
	runPairs := map[pair]bool{}
	runRoles := map[string]bool{}
	for _, f := range set.Files {
		runPairs[pair{f.Role, f.View}] = true
		runRoles[f.Role] = true
	}
	if old != nil && old.Method == set.Method {
		for _, f := range old.Files {
			// A role in the run replaces all of its views; only roles absent from it are kept.
			if _, ok := pos[f.Role]; ok && !runRoles[f.Role] {
				files[pair{f.Role, f.View}] = f
			}
		}
		for _, raw := range old.Views {
			if m, ok := raw.(map[string]any); ok {
				if role, _ := m["role"].(string); role != "" {
					if _, keep := pos[role]; !keep {
						continue
					}
					if name, _ := m["name"].(string); runRoles[role] && !runPairs[pair{role, name}] {
						continue
					}
				}
			}
			u.Views = append(u.Views, raw)
		}
	}
	for _, f := range set.Files {
		files[pair{f.Role, f.View}] = f
	}
	if set.Server != nil {
		u.Server = &Server{Name: set.Server.Name, ProtocolVersions: slices.Clone(set.ProtocolVersions)}
	}

	kept := make([]*surface.File, 0, len(files))
	for _, f := range files {
		if len(f.Tools)+len(f.Prompts)+len(f.Resources)+len(f.Evidence) > 0 {
			kept = append(kept, f)
		}
	}
	u.Files = canonicalFiles(roles, kept, func(r string) *surface.File { return &surface.File{Role: r, View: surface.DefaultView} })
	data, err := Encode(u)
	if err != nil {
		return nil, nil, err
	}
	return u, data, nil
}
