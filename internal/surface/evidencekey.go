package surface

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode/utf8"
)

// evidenceSuffix is the length of what EvidenceKey adds to a cut key: "…" and 64 hex digits.
const evidenceSuffix = len("…") + 2*sha256.Size

// EvidenceKeep is the longest entry key that is its own evidence key (cli#128).
const EvidenceKeep = MaxEvidenceKey - evidenceSuffix // 189

// EvidenceKey is the evidence key of an entry key (cli#128): the key itself when it is at most
// EvidenceKeep bytes; else the key cut to at most EvidenceKeep bytes at a rune boundary
// (backing up at most 3 bytes, so invalid UTF-8 is cut at EvidenceKeep), then "…" and the
// sha256 of the whole key in hex. A mapped key is 253 to 256 bytes and an unmapped one at most
// 189, so no entry key, however it is picked, shares another's evidence key; the full hash,
// since the server picks every key (as B13 rules for marks).
func EvidenceKey(key string) string {
	if len(key) <= EvidenceKeep {
		return key
	}
	n := EvidenceKeep
	for n > EvidenceKeep-3 && !utf8.RuneStart(key[n]) {
		n--
	}
	if !utf8.RuneStart(key[n]) {
		n = EvidenceKeep
	}
	h := sha256.Sum256([]byte(key))
	return key[:n] + "…" + hex.EncodeToString(h[:])
}

// LegacyEvidenceKey is the evidence key of key before cli#128: the key cut at MaxEvidenceKey bytes
// on a rune boundary, which a surface file from an earlier build may hold. Remove it once no
// surface file from a pre-v0.1.0 build can remain.
func LegacyEvidenceKey(key string) string { return cutRunes(key, MaxEvidenceKey) }

// EvidenceKeyKept returns the cut part of a mapped evidence key, one in EvidenceKey's long
// form (<kept>…<64 lower-case hex>), and false for any other key: a short one, or a long one
// cut the old way (at 256 bytes, before cli#128), which the refusal checks on its own, or one
// under 253 bytes, which EvidenceKey never makes.
func EvidenceKeyKept(evKey string) (string, bool) {
	if len(evKey) < EvidenceKeep-3+evidenceSuffix || len(evKey) > MaxEvidenceKey {
		return "", false
	}
	n := len(evKey) - evidenceSuffix
	if !strings.HasPrefix(evKey[n:], "…") {
		return "", false
	}
	for _, c := range []byte(evKey[n+len("…"):]) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", false
		}
	}
	return evKey[:n], true
}
