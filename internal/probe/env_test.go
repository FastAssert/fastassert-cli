package probe

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func fakeEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestEnvBuildsOnlyTheAllowedNames(t *testing.T) {
	job := map[string]string{
		"PATH":      "/usr/bin:/bin",
		"HOME":      "/Users/someone",
		"API_TOKEN": "tok-123456",
		"EMPTY":     "",
		"OTHER":     "not-asked-for",
		"SHARED":    "from-the-job",
	}
	env, banner, secrets, err := Env(fakeEnv(job), []string{"API_TOKEN", "EMPTY", "MISSING", "API_TOKEN", "SHARED"},
		map[string]string{"FASTASSERT_ROLE": "viewer", "SHARED": "from-roleenv"}, "/tmp/fresh-home")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/tmp/fresh-home",
		"API_TOKEN=tok-123456",
		"FASTASSERT_ROLE=viewer",
		"SHARED=from-roleenv",
	}
	if !slices.Equal(env, want) {
		t.Fatalf("env:\n got %q\nwant %q", env, want)
	}
	if len(secrets) != 1 || secrets["API_TOKEN"] != "tok-123456" {
		t.Fatalf("secrets = %v, want only API_TOKEN (env: values from the job; roleEnv is committed config)", secrets)
	}
	all := strings.Join(banner, "\n")
	for _, v := range []string{"tok-123456", "viewer", "from-roleenv", "from-the-job", "/usr/bin", "/tmp/fresh-home", "/Users/someone"} {
		if strings.Contains(all, v) {
			t.Errorf("banner prints the value %q:\n%s", v, all)
		}
	}
	for _, line := range []string{
		"API_TOKEN: forwarded from this job's environment (env:)",
		"EMPTY: not set, not forwarded (env:)",
		"MISSING: not set, not forwarded (env:)",
		"FASTASSERT_ROLE: set by ci.roleEnv",
		"SHARED: set by ci.roleEnv (overrides env:)",
		"PATH: copied from this job",
		"HOME: a fresh empty directory",
	} {
		if !slices.Contains(banner, line) {
			t.Errorf("banner lacks %q:\n%s", line, all)
		}
	}
	if strings.Count(all, "API_TOKEN") != 1 {
		t.Errorf("a repeated env: name is listed twice:\n%s", all)
	}
}

func TestEnvWithoutPath(t *testing.T) {
	env, banner, _, err := Env(fakeEnv(nil), nil, nil, "/h")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(env, []string{"HOME=/h"}) {
		t.Fatalf("env = %q", env)
	}
	if !slices.Contains(banner, "PATH: not set in this job") {
		t.Fatalf("banner = %q", banner)
	}
}

func TestEnvRefuses(t *testing.T) {
	for _, tc := range []struct {
		name     string
		names    []string
		roleEnv  map[string]string
		home     string
		reserved bool
	}{
		{"PATH in env", []string{"PATH"}, nil, "/h", true},
		{"HOME in env", []string{"HOME"}, nil, "/h", true},
		{"PATH in roleEnv", nil, map[string]string{"PATH": "/evil"}, "/h", true},
		{"HOME in roleEnv", nil, map[string]string{"HOME": "/evil"}, "/h", true},
		{"empty name", []string{""}, nil, "/h", false},
		{"name with =", []string{"A=B"}, nil, "/h", false},
		{"name with NUL", []string{"A\x00B"}, nil, "/h", false},
		{"roleEnv value with NUL", nil, map[string]string{"A": "x\x00y"}, "/h", false},
		{"no home", nil, nil, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, banner, secrets, err := Env(fakeEnv(map[string]string{"PATH": "/bin"}), tc.names, tc.roleEnv, tc.home)
			if err == nil {
				t.Fatalf("no error; env %q", env)
			}
			if env != nil || banner != nil || secrets != nil {
				t.Fatal("a refusal still returned values")
			}
			if got := errors.Is(err, ErrReserved); got != tc.reserved {
				t.Fatalf("errors.Is(err, ErrReserved) = %v, want %v (%v)", got, tc.reserved, err)
			}
			if strings.Contains(err.Error(), "/evil") {
				t.Fatalf("error prints a value: %v", err)
			}
		})
	}
}
