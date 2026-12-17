package main

import "strings"

// IsCI reports whether the command runs in CI (L17): CI is set, non-empty, and not "false" or
// "0" (case-insensitive). Commands take getenv as a parameter so tests never touch the process
// environment.
func IsCI(getenv func(string) string) bool {
	v := getenv("CI")
	return v != "" && !strings.EqualFold(v, "false") && v != "0"
}
