package lock

// Names is the part of a lockfile the gate reads from the base commit (cli#46): its roles, and
// per file its role, view and tool names in lockfile order. A base at the value cap is kept as
// this, not as its tree, so audit --base holds one full lockfile, HEAD's.
type Names struct {
	Roles []string
	Files []NamesFile
}

// NamesFile is one (role, view) file of a lockfile, by its tool names.
type NamesFile struct {
	Role, View string
	Tools      []string
}

// Names returns the lockfile's names. A tool entry that is not an object, or whose name is not
// a string, gives "" in its place, so positions still match the lockfile. A nil lockfile gives nil.
func (l *Lock) Names() *Names {
	if l == nil {
		return nil
	}
	n := &Names{Roles: l.Roles, Files: make([]NamesFile, len(l.Files))}
	for i, f := range l.Files {
		nf := NamesFile{Role: f.Role, View: f.View}
		for _, t := range f.Tools {
			name := ""
			if m, ok := t.(map[string]any); ok {
				name, _ = m["name"].(string)
			}
			nf.Tools = append(nf.Tools, name)
		}
		n.Files[i] = nf
	}
	return n
}
