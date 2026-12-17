package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
)

// era is the protocol generation a session speaks; it decides which server traffic is legal.
type era uint8

const (
	eraModern era = iota + 1 // 2026-07-28: server/discover, no server requests, resultType
	eraLegacy                // 2025-11-25 and older: initialize; the server may ping
)

const (
	maxServerRequests = 64  // legacy server requests answered per session (C9)
	maxIDBytes        = 128 // longest string id of a legacy server request (C9)
)

// session is one JSON-RPC conversation over one Conn. One reader goroutine decodes messages
// and hands them over one at a time; every write happens on the calling goroutine, under the
// call's deadline (C10). Any failure other than a JSON-RPC error response ends the session.
type session struct {
	conn   Conn
	era    era
	inbox  chan inbound  // unbuffered: the reader holds at most one decoded message
	stop   chan struct{} // closed by shut; releases a reader blocked on inbox
	done   chan struct{} // closed when the reader has exited
	once   sync.Once
	lastID int64
	served int   // legacy server requests answered
	err    error // set once the session is dead; only touched by the calling goroutine
}

type inbound struct {
	m   *message
	err error
}

func newSession(conn Conn, e era) *session {
	s := &session{conn: conn, era: e, inbox: make(chan inbound), stop: make(chan struct{}), done: make(chan struct{})}
	go s.readLoop()
	return s
}

// readLoop is the only reader of conn. It exits after its first error, or when shut is called
// (Close unblocks a pending Read, stop unblocks a pending hand-over). It never writes.
func (s *session) readLoop() {
	defer close(s.done)
	fr := newFrameReader(s.conn)
	for {
		m, err := fr.read()
		select {
		case s.inbox <- inbound{m, err}:
		case <-s.stop:
			return
		}
		if err != nil {
			return
		}
	}
}

// shut closes the Conn once; safe from any goroutine, which is how a deadline releases a
// blocked Read or Write.
func (s *session) shut() {
	s.once.Do(func() {
		close(s.stop)
		_ = s.conn.Close()
	})
}

// close ends the session and returns once the reader goroutine has exited.
func (s *session) close() {
	s.shut()
	<-s.done
	if s.err == nil {
		s.err = protoErr("the session with the server is closed")
	}
}

// request is a client request. Its method has type method, so it can only be one of the six.
type request struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id"`
	Method  method `json:"method"`
	Params  any    `json:"params,omitempty"`
}

// MarshalJSON writes the method name, so a request carries a method value, never a string.
// It lives here, not in method.go, to keep that file free of imports for the source scan.
func (m method) MarshalJSON() ([]byte, error) { return json.Marshal(m.name) }

// initializedNotification is the one notification the client sends; its name is fixed.
type initializedNotification struct{}

// MarshalJSON writes the fixed notification.
func (initializedNotification) MarshalJSON() ([]byte, error) {
	return []byte(`{"jsonrpc":"2.0","method":"` + notificationInitialized + `"}`), nil
}

// outbound is everything the client may write. send takes nothing else, so a new message
// type with a free-form method cannot reach the wire without changing this list (C2).
type outbound interface {
	request | initializedNotification | reply
}

// call sends m and returns the matching result, bytes unchanged. A JSON-RPC error response is
// an *rpcError and leaves the session usable; every other failure is an *Error and ends it.
// deadline is absolute (StartupTimeout or RequestTimeout, chosen by the caller).
func (s *session) call(ctx context.Context, m method, params any, deadline time.Time) (json.RawMessage, error) {
	return s.guard(ctx, deadline, m.name, func(ctx context.Context) (json.RawMessage, error) {
		s.lastID++
		id := s.lastID
		if err := send(s, request{JSONRPC: "2.0", ID: id, Method: m, Params: params}); err != nil {
			return nil, err
		}
		return s.await(ctx, strconv.FormatInt(id, 10))
	})
}

// notifyInitialized sends notifications/initialized, the end of the 2025-11-25 handshake. It
// is the only notification the client sends, so its name is fixed here, not passed in (C2).
func (s *session) notifyInitialized(ctx context.Context, deadline time.Time) error {
	_, err := s.guard(ctx, deadline, notificationInitialized, func(context.Context) (json.RawMessage, error) {
		return nil, send(s, initializedNotification{})
	})
	return err
}

// guard runs fn under an absolute deadline: when ctx ends or the deadline passes, the Conn is
// closed, which releases a blocked Write or Read. Bytes from the server never extend it.
func (s *session) guard(ctx context.Context, deadline time.Time, what string, fn func(context.Context) (json.RawMessage, error)) (json.RawMessage, error) {
	if s.err != nil {
		return nil, s.err
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	stop := context.AfterFunc(ctx, s.shut)
	var res json.RawMessage
	err := ctx.Err()
	if err == nil {
		res, err = fn(ctx)
	}
	fired := !stop() // true once shut has run or is running: the Conn is gone
	var rpc *rpcError
	if !fired && (err == nil || errors.As(err, &rpc)) {
		return res, err
	}
	if cerr := ctx.Err(); cerr != nil {
		err = budgetErr(cerr, what)
	}
	s.err = err
	s.close()
	return nil, err
}

func budgetErr(cerr error, what string) *Error {
	if errors.Is(cerr, context.DeadlineExceeded) {
		return withCause(capErr("server did not answer %s within the time budget", what), cerr)
	}
	return withCause(capErr("stopped while waiting for the server's answer to %s", what), cerr)
}

// send writes one line on the calling goroutine.
func send[T outbound](s *session, v T) error {
	b, err := json.Marshal(v)
	if err != nil {
		return withCause(protoErr("encoding a message for the server failed"), err)
	}
	if _, err := s.conn.Write(append(b, '\n')); err != nil {
		return withCause(protoErr("writing to the server failed"), err)
	}
	return nil
}

// await reads until the response whose id bytes are exactly want. Notifications are skipped
// (the frame reader still counts their bytes); legacy server requests are answered here.
func (s *session) await(ctx context.Context, want string) (json.RawMessage, error) {
	for {
		var in inbound
		select {
		case in = <-s.inbox:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		switch m := in.m; {
		case in.err != nil:
			return nil, in.err
		case m.Method != "" && m.ID == nil:
			continue
		case m.Method != "":
			if err := s.serve(m); err != nil {
				return nil, err
			}
		case string(m.ID) != want:
			// Only one request is ever pending, so this is a duplicate, a stale or an unknown id.
			return nil, protoErr("server answered with id %s, want %s", cutQuote(string(m.ID)), want)
		case m.Error != nil:
			return nil, parseRPCError(m.Error)
		default:
			if s.era == eraModern {
				if err := checkComplete(m.Result); err != nil {
					return nil, err
				}
			}
			return m.Result, nil
		}
	}
}

// reply answers a legacy server request; it carries no method, so it names nothing.
type reply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  *struct{}       `json:"result,omitempty"`
	Error   *replyError     `json:"error,omitempty"`
}

type replyError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// serve answers a server request: ping gets {}, anything else -32601 with a fixed message that
// never echoes the server's method name. 2026-07-28 servers may not send requests on stdio.
func (s *session) serve(m *message) error {
	if s.era == eraModern {
		return protoErr("server sent a request (%s), which 2026-07-28 does not allow", cutQuote(m.Method))
	}
	if s.served++; s.served > maxServerRequests {
		return protoErr("server sent more than %d requests", maxServerRequests)
	}
	id, err := reencodeID(m.ID)
	if err != nil {
		return err
	}
	r := reply{JSONRPC: "2.0", ID: id}
	if m.Method == "ping" {
		r.Result = &struct{}{}
	} else {
		r.Error = &replyError{Code: -32601, Message: "Method not found"}
	}
	return send(s, r)
}

// reencodeID builds the id of our reply from the parsed value, never from the server's bytes:
// an int64, or a string of at most maxIDBytes.
func reencodeID(raw json.RawMessage) (json.RawMessage, error) {
	bad := protoErr("server request id must be an integer or a string of at most %d bytes", maxIDBytes)
	if len(raw) > 0 && raw[0] == '"' {
		var str string
		if len(raw) > 2+6*maxIDBytes || json.Unmarshal(raw, &str) != nil || len(str) > maxIDBytes {
			return nil, bad
		}
		return json.Marshal(str)
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return nil, bad
	}
	return strconv.AppendInt(nil, n, 10), nil
}

// rpcError is a JSON-RPC error response. The session survives it; era detection and listing
// decide what it means. Message is already cut to 256 bytes; Error quotes it after the cut, so
// control bytes can grow it up to fourfold in the text.
type rpcError struct {
	Code    int64
	Message string
}

func (e *rpcError) Error() string {
	return fmt.Sprintf("server answered with error %d: %s", e.Code, cutQuote(e.Message))
}

// parseRPCError needs an integer code and a string message; anything else is a protocol error.
func parseRPCError(raw json.RawMessage) error {
	var obj map[string]json.RawMessage
	var msg string
	bad := protoErr("server error response needs an integer code and a string message")
	if json.Unmarshal(raw, &obj) != nil || len(obj["message"]) == 0 || obj["message"][0] != '"' || json.Unmarshal(obj["message"], &msg) != nil {
		return bad
	}
	code, err := strconv.ParseInt(string(obj["code"]), 10, 64)
	if err != nil {
		return bad
	}
	return &rpcError{Code: code, Message: cut(msg)}
}

// checkComplete refuses a 2026-07-28 result whose resultType is present and not "complete"
// (input_required and friends): a partial answer must never become a partial surface. Keys are
// matched exactly; a result that is not an object is left for the caller to judge.
func checkComplete(res json.RawMessage) error {
	var obj map[string]json.RawMessage
	if json.Unmarshal(res, &obj) != nil {
		return nil
	}
	rt, ok := obj["resultType"]
	var str string
	if !ok || (rt[0] == '"' && json.Unmarshal(rt, &str) == nil && str == "complete") {
		return nil
	}
	return protoErr("server result is not complete (resultType %s)", cutQuote(string(rt)))
}
