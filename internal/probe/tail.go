package probe

import (
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/FastAssert/fastassert-cli/internal/secrets"
)

const (
	tailMax = 4 << 20 // stderr kept (D7)
	tailCut = 2 << 10 // stderr printed (D10)
)

// tailBuf keeps the last tailMax bytes written. Memory stays under about 2×tailMax.
type tailBuf struct {
	mu sync.Mutex
	b  []byte
}

func (t *tailBuf) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(p) >= tailMax {
		t.b = append(t.b[:0], p[len(p)-tailMax:]...)
		return len(p), nil
	}
	if len(t.b)+len(p) > 2*tailMax {
		n := copy(t.b, t.b[len(t.b)-tailMax:])
		t.b = t.b[:n]
	}
	t.b = append(t.b, p...)
	return len(p), nil
}

// bytes returns a copy of the last tailMax bytes.
func (t *tailBuf) bytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.b
	if len(b) > tailMax {
		b = b[len(b)-tailMax:]
	}
	return append([]byte(nil), b...)
}

func tailText(b []byte, vals map[string]string) string {
	return cutTail(secrets.Redact(secrets.RedactValues(string(b), vals)))
}

// cutTail keeps the last tailCut bytes, starting after the first newline in that window unless
// the window already starts a line; a window that is one long line starts at a rune boundary.
func cutTail(s string) string {
	if len(s) <= tailCut {
		return s
	}
	from := len(s) - tailCut
	w := s[from:]
	if s[from-1] == '\n' {
		return w
	}
	if i := strings.IndexByte(w, '\n'); i >= 0 {
		return w[i+1:]
	}
	for len(w) > 0 && !utf8.RuneStart(w[0]) {
		w = w[1:]
	}
	return w
}
