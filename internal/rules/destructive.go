package rules

// Destructive reports whether a tool declares annotations.destructiveHint as the JSON boolean
// true. Any other shape (missing, string, null, non-object annotations) is not destructive.
func Destructive(tool map[string]any) bool {
	ann, ok := tool["annotations"].(map[string]any)
	if !ok {
		return false
	}
	v, ok := ann["destructiveHint"].(bool)
	return ok && v
}
