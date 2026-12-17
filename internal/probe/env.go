package probe

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ErrReserved is wrapped by Env when PATH or HOME is named in env: or roleEnv: the probe sets
// both and nothing may override them (F8, S7). dump maps it to exit 2.
var ErrReserved = errors.New("is set by the probe and cannot be forwarded")

// Env builds the child's environment (D4): PATH copied, HOME set to home (a fresh directory the
// caller made), each env: name whose job value is non-empty ("" counts as unset), then the
// role's roleEnv pairs, which win over an env: name of the same name. banner lists every name
// with its source and every unset env: name, never a value. secrets maps each forwarded env:
// name to its value; roleEnv values are committed config, not secrets.
func Env(getenv func(string) string, names []string, roleEnv map[string]string, home string) (env, banner []string, secrets map[string]string, err error) {
	for _, n := range names {
		if err := checkName(n, "env:"); err != nil {
			return nil, nil, nil, err
		}
	}
	keys := make([]string, 0, len(roleEnv))
	for k := range roleEnv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := checkName(k, "ci.roleEnv"); err != nil {
			return nil, nil, nil, err
		}
		if strings.ContainsRune(roleEnv[k], 0) {
			return nil, nil, nil, fmt.Errorf("probe: ci.roleEnv %s holds a NUL byte", k)
		}
	}
	if home == "" {
		return nil, nil, nil, errors.New("probe: no HOME directory for the server")
	}

	env = []string{}
	if path := getenv("PATH"); path != "" {
		env = append(env, "PATH="+path)
		banner = append(banner, "PATH: copied from this job")
	} else {
		banner = append(banner, "PATH: not set in this job")
	}
	env = append(env, "HOME="+home)
	banner = append(banner, "HOME: a fresh empty directory")
	secrets = map[string]string{}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			continue
		}
		seen[n] = true
		if _, ok := roleEnv[n]; ok {
			continue // listed with roleEnv below
		}
		v := getenv(n)
		if v == "" {
			banner = append(banner, n+": not set, not forwarded (env:)")
			continue
		}
		env = append(env, n+"="+v)
		secrets[n] = v
		banner = append(banner, n+": forwarded from this job's environment (env:)")
	}
	for _, k := range keys {
		env = append(env, k+"="+roleEnv[k])
		line := k + ": set by ci.roleEnv"
		if seen[k] {
			line += " (overrides env:)"
		}
		banner = append(banner, line)
	}
	return env, banner, secrets, nil
}

func checkName(n, where string) error {
	switch {
	case n == "PATH" || n == "HOME":
		return fmt.Errorf("probe: %s in %s %w", n, where, ErrReserved)
	case n == "" || strings.ContainsAny(n, "=\x00"):
		return fmt.Errorf("probe: %q in %s is not a variable name", n, where)
	}
	return nil
}
