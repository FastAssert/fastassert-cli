package lock

import "slices"

// RemovedRoles returns the roles of base, in base order, that are in scope (nil: every role) and
// that head's roles lack; nil when either is nil. The base is its names only (cli#46). audit's gate reason lines and the
// MCP02.roles.role-removed rule both call it, so they agree by construction (cli#55).
func RemovedRoles(base *Names, head *Lock, scope []string) []string {
	if base == nil || head == nil {
		return nil
	}
	var out []string
	for _, r := range base.Roles {
		if (scope == nil || slices.Contains(scope, r)) && !slices.Contains(head.Roles, r) {
			out = append(out, r)
		}
	}
	return out
}
