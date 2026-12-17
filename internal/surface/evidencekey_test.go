package surface

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestEvidenceKey (cli#128): an entry key over EvidenceKeep bytes maps to a key unique to it
// (its cut, "…" and the sha256 of the whole key), 253 to 256 bytes long, so no other entry key
// can map to the same evidence key, a short one picked to look mapped included.
func TestEvidenceKey(t *testing.T) {
	if EvidenceKeep != 189 {
		t.Fatalf("EvidenceKeep = %d, want 189", EvidenceKeep)
	}
	long := strings.Repeat("k", 300)
	for _, k := range []string{"", "t", strings.Repeat("k", EvidenceKeep), strings.Repeat("é", 94) + "k"} {
		if got := EvidenceKey(k); got != k {
			t.Errorf("EvidenceKey(%d bytes) = %d bytes, want the key itself", len(k), len(got))
		}
		if _, ok := EvidenceKeyKept(k); ok {
			t.Errorf("EvidenceKeyKept(%d bytes) says mapped", len(k))
		}
	}
	for _, k := range []string{
		strings.Repeat("k", EvidenceKeep+1),
		long,
		strings.Repeat("k", EvidenceKeep-1) + "\U0001F600" + long, // a rune across the cut
		strings.Repeat("k", EvidenceKeep-2) + "\U0001F600" + long, // backs up 2 bytes: 254
		strings.Repeat("k", EvidenceKeep-3) + "\U0001F600" + long, // backs up 3 bytes: 253
		"foo" + strings.Repeat("\x80", 300),                       // invalid UTF-8
	} {
		got := EvidenceKey(k)
		if len(got) < 253 || len(got) > MaxEvidenceKey {
			t.Errorf("EvidenceKey(%d bytes) = %d bytes, want 253 to %d", len(k), len(got), MaxEvidenceKey)
		}
		if utf8.ValidString(k) && !utf8.ValidString(got) {
			t.Errorf("EvidenceKey(%d bytes) is not valid UTF-8", len(k))
		}
		kept, ok := EvidenceKeyKept(got)
		if !ok || !strings.HasPrefix(k, kept) || got != kept+"…"+strings.TrimPrefix(TextDigest(k), "sha256:") {
			t.Errorf("EvidenceKey(%d bytes) = %q, want its cut, … and the hex sha256 of the key", len(k), got)
		}
	}
	// A long key not in the mapped form (one cut the old way, at 256 bytes) is not mapped, nor
	// one shaped like it under 253 bytes, which EvidenceKey never makes.
	for _, k := range []string{
		strings.Repeat("k", MaxEvidenceKey),
		strings.Repeat("k", 189) + "…" + strings.Repeat("A", 64),
		strings.Repeat("k", 183) + "…" + strings.Repeat("0a", 32),
		strings.Repeat("k", 1) + "…" + strings.Repeat("0a", 32),
	} {
		if _, ok := EvidenceKeyKept(k); ok {
			t.Errorf("EvidenceKeyKept(%.20q…, %d bytes) says mapped", k, len(k))
		}
	}
	// Siblings that share their first 256 bytes map apart.
	if EvidenceKey(long+"_a") == EvidenceKey(long+"_b") {
		t.Error("two long keys share an evidence key")
	}
	// The forgery: a key equal to another key's mapped form maps elsewhere.
	forged := EvidenceKey(long + "_a")
	if EvidenceKey(forged) == forged {
		t.Error("a key spelled as another key's mapped form keeps that form")
	}
}

// FuzzEvidenceKey: lengths, identity below the keep, and the mapped and unmapped key sets never
// meet, whatever the bytes (defence in depth: Build and checkEvidence take valid UTF-8 only).
func FuzzEvidenceKey(f *testing.F) {
	f.Add("t")
	f.Add(strings.Repeat("k", 300))
	f.Add("foo" + strings.Repeat("\x80", 300))
	f.Add(strings.Repeat("k", EvidenceKeep-1) + "é" + strings.Repeat("k", 80))
	f.Fuzz(func(t *testing.T, k string) {
		got := EvidenceKey(k)
		if len(got) > MaxEvidenceKey {
			t.Fatalf("%d bytes", len(got))
		}
		if (len(k) > EvidenceKeep) != (len(got) > EvidenceKeep) {
			t.Fatalf("key of %d bytes maps to %d bytes: the mapped and unmapped sets meet", len(k), len(got))
		}
		if len(k) <= EvidenceKeep && got != k {
			t.Fatal("a short key is not its own evidence key")
		}
		if utf8.ValidString(k) && !utf8.ValidString(got) {
			t.Fatal("not valid UTF-8")
		}
	})
}

// TestBuildEvidenceKeysApart (cli#128): two prompts whose keys share their first 256 bytes and
// whose descriptions are the same and cut give two records, not one merged record.
func TestBuildEvidenceKeysApart(t *testing.T) {
	k := strings.Repeat("k", 256)
	d := strings.Repeat("x", MaxDescription) + " tail"
	f, err := Build(MethodTest, "r", "default", "run", testProducer, nil, Pages{Prompts: raws(
		`{"prompts":[{"name":"` + k + `_a","description":"` + d + `"},{"name":"` + k + `_b","description":"` + d + `"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	ev := evidenceOf(f, RuleDescriptionTruncated)
	if len(ev) != 2 || ev[0].Key == ev[1].Key {
		t.Fatalf("evidence %v, want two records with their own keys", ev)
	}
	roundTrips(t, f)
}
