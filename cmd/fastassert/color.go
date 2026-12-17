package main

import "io"

// ciRendersColour reports whether the run's log renders ANSI colour (cli#109 D1): GitHub
// Actions, GitLab CI or CircleCI, each of which sets its variable to exactly "true". A bare
// CI=true (agent sandboxes, other CI) is not enough.
func ciRendersColour(getenv func(string) string) bool {
	return getenv("GITHUB_ACTIONS") == "true" || getenv("GITLAB_CI") == "true" || getenv("CIRCLECI") == "true"
}

// colorAuto is the one auto-colour rule (cli#109 D1, B19) for audit's text output and, from
// cli#109 Task 2, the stderr labels: w is a terminal or the log renders colour
// (ciRendersColour); NO_COLOR is empty or unset; TERM is not dumb; and on Windows only in
// Windows Terminal (WT_SESSION) or such a CI log. The --ci flag plays no part.
func colorAuto(w io.Writer, getenv func(string) string) bool {
	ciLog := ciRendersColour(getenv)
	return (isTerminal(w) || ciLog) && getenv("NO_COLOR") == "" && getenv("TERM") != "dumb" &&
		(goos != "windows" || getenv("WT_SESSION") != "" || ciLog)
}

// colorStderr marks a stderr whose labels label paints (cli#109 Task 2). Its writes pass
// through unchanged; only label adds SGR, and only around its own three prefixes.
type colorStderr struct{ io.Writer }

// paintStderr returns w marked for painted labels; a marked w is returned as is.
func paintStderr(w io.Writer) io.Writer {
	if _, ok := w.(colorStderr); ok {
		return w
	}
	return colorStderr{w}
}

// plainStderr returns w without the mark, so its labels print plain.
func plainStderr(w io.Writer) io.Writer {
	if c, ok := w.(colorStderr); ok {
		return c.Writer
	}
	return w
}

// labelSGR is the style of each painted label (cli#109): error bold red, hint bold cyan, note
// bold. A prefix outside this set is never painted.
var labelSGR = map[string]string{"error: ": "\x1b[1;31m", "hint: ": "\x1b[1;36m", "note: ": "\x1b[1m"}

// paintLabel is prefix as label prints it on w: on a colorStderr, one of the three labels gets
// its SGR pair around the word and colon, the trailing space outside; anything else as is.
func paintLabel(w io.Writer, prefix string) string {
	if _, ok := w.(colorStderr); !ok {
		return prefix
	}
	sgr, ok := labelSGR[prefix]
	if !ok {
		return prefix
	}
	return sgr + prefix[:len(prefix)-1] + "\x1b[0m "
}
