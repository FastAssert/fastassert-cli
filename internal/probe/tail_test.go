package probe

import (
	"bytes"
	"strings"
	"testing"
)

func cat(s ...string) string { return strings.Join(s, "") }

func TestTailKeepsTheLastFourMiB(t *testing.T) {
	var tb tailBuf
	chunk := make([]byte, 32<<10)
	total := 0
	for i := 0; total < 10<<20; i++ {
		for j := range chunk {
			chunk[j] = byte('a' + (total+j)%26)
		}
		n, err := tb.Write(chunk)
		if err != nil || n != len(chunk) {
			t.Fatalf("Write = %d, %v", n, err)
		}
		total += len(chunk)
	}
	got := tb.bytes()
	if len(got) != tailMax {
		t.Fatalf("kept %d bytes, want %d", len(got), tailMax)
	}
	want := make([]byte, tailMax)
	for j := range want {
		want[j] = byte('a' + (total-tailMax+j)%26)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("the kept bytes are not the last 4 MiB")
	}
	if c := cap(tb.b); c > 3*tailMax {
		t.Fatalf("buffer capacity %d grew past the bound", c)
	}
	// One write larger than the whole tail keeps its own last 4 MiB.
	big := bytes.Repeat([]byte("z"), tailMax+10)
	big[len(big)-1] = '!'
	if _, err := tb.Write(big); err != nil {
		t.Fatal(err)
	}
	if got := tb.bytes(); len(got) != tailMax || got[len(got)-1] != '!' {
		t.Fatalf("big write kept %d bytes", len(got))
	}
}

func TestTailText(t *testing.T) {
	secret := "s3cr3t-value"
	pem := cat("-----BEGIN ", "RSA PRIVATE KEY-----\n") + strings.Repeat("MIIEpAIBAAKCAQEA0123456789abcdef\n", 40) + cat("-----END ", "RSA PRIVATE KEY-----\n")
	for _, tc := range []struct {
		name  string
		in    string
		check func(t *testing.T, got string)
	}{
		{"short text is kept whole", "line one\nline two " + secret + "\n", func(t *testing.T, got string) {
			if got != "line one\nline two <redacted:KEY>\n" {
				t.Fatalf("got %q", got)
			}
		}},
		{"cut to 2 KiB at a line boundary", strings.Repeat("0123456789abcde\n", 400), func(t *testing.T, got string) {
			if len(got) > tailCut || !strings.HasPrefix(got, "0123456789abcde\n") || !strings.HasSuffix(got, "abcde\n") {
				t.Fatalf("len %d, starts %q", len(got), got[:min(20, len(got))])
			}
		}},
		{"window starting on a line start keeps that line", strings.Repeat("x", 100) + "\n" + strings.Repeat("y", tailCut-1) + "\n", func(t *testing.T, got string) {
			if got != strings.Repeat("y", tailCut-1)+"\n" {
				t.Fatalf("got %d bytes", len(got))
			}
		}},
		{"one long line is cut at a rune start", strings.Repeat("é", 3000), func(t *testing.T, got string) {
			if len(got) == 0 || len(got) > tailCut || !strings.HasPrefix(got, "é") {
				t.Fatalf("got %d bytes starting %q", len(got), got[:min(4, len(got))])
			}
		}},
		{"PEM block straddling the cut is redacted", "start\n" + pem + strings.Repeat("after the key\n", 60), func(t *testing.T, got string) {
			if strings.Contains(got, "MIIEpAIBAAKCAQEA") || strings.Contains(got, "PRIVATE KEY") {
				t.Fatalf("key material survived the cut:\n%s", got)
			}
			if !strings.HasSuffix(got, "after the key\n") {
				t.Fatalf("lost the end: %q", got[len(got)-20:])
			}
		}},
		{"value redaction runs before the cut", strings.Repeat("pad\n", 600) + "v=" + secret + "\n", func(t *testing.T, got string) {
			if strings.Contains(got, secret) || !strings.Contains(got, "<redacted:KEY>") {
				t.Fatalf("got %q", got[len(got)-40:])
			}
		}},
		{"known secret patterns are redacted", "token " + cat("ghp_", strings.Repeat("A", 36)) + "\n", func(t *testing.T, got string) {
			if !strings.Contains(got, "<redacted:github-token>") {
				t.Fatalf("got %q", got)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.check(t, tailText([]byte(tc.in), map[string]string{"KEY": secret}))
		})
	}
}
