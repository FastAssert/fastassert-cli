package mcpclient

import (
	"context"
	"io"
)

// Conn is a duplex byte stream to one server process. Close must (a) unblock any pending Read
// and Write, and (b) return only after the server's whole process tree is dead, so no child
// outlives the call. The client calls Close on every exit path, success included.
type Conn interface {
	io.Reader
	io.Writer
	Close() error
}

// StartFunc starts a server and returns its Conn; the caller (cli#13) owns env, containment
// and stderr. The client calls it at most twice per listing: once, and once more for the
// legacy fallback. Only the caller's ctx bounds it: the startup budget starts before the call
// but is not passed in, so cli#13 must bound a start itself (its per-start wall clock).
type StartFunc func(ctx context.Context) (Conn, error)
