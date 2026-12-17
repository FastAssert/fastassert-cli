// Package rules embeds the core rule pack, rules/core/<family>/<rule-id>.yaml, so a repository
// can never substitute its own rules. internal/rules loads it.
package rules

import "embed"

// Core holds the core pack; its root is the directory "core".
//
//go:embed core
var Core embed.FS
