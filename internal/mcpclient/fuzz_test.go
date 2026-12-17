package mcpclient

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// FuzzReadMessage: no input panics the frame reader, errors are always *Error with code 3 or 4,
// and every accepted message has the exact shape the decoder promises.
func FuzzReadMessage(f *testing.F) {
	corpus := os.DirFS(filepath.Join("testdata", "corpus"))
	files, _ := fs.Glob(corpus, "*.jsonl")
	for _, name := range files {
		if b, err := fs.ReadFile(corpus, name); err == nil {
			f.Add(b)
		}
	}
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"id":2,"result":{}}` + "\n",
		`{"jsonrpc":"2.0","ID":1,"Result":{}}` + "\n",
		`{"JSONRPC":"2.0","id":1,"result":{}}` + "\n",
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"\xff\"}\n",
		`[{"jsonrpc":"2.0","id":1,"result":{}}]` + "\n",
		`{"jsonrpc":"2.0","id":1,"result":{},"error":{}}` + "\n",
		`{"jsonrpc":"2.0","id":null,"result":null}` + "\r\n\n",
		`{"jsonrpc":"2.0","method":"m"}`,
		"\n\n\r\n", "", "null\n", "{}\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r := newFrameReader(bytes.NewReader(data))
		for range 64 {
			m, err := r.read()
			if err != nil {
				var e *Error
				if !errors.As(err, &e) || (e.Code != 3 && e.Code != 4) {
					t.Fatalf("error %#v is not a coded *Error", err)
				}
				return
			}
			if m.JSONRPC != "2.0" {
				t.Fatalf("accepted jsonrpc %q", m.JSONRPC)
			}
			isReq := m.Method != ""
			if isReq && (m.Result != nil || m.Error != nil) {
				t.Fatalf("request with a result or error: %+v", m)
			}
			if !isReq && (m.Result == nil) == (m.Error == nil) {
				t.Fatalf("response without exactly one of result and error: %+v", m)
			}
		}
	})
}
