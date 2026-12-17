package canon

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestPrettyLimitStopsEarly(t *testing.T) {
	var v any = float64(0)
	for i := 0; i < 100; i++ {
		v = []any{v, v, v}
	}
	// v shares sub-values, so it is small in memory but enormous printed.
	_, err := PrettyLimit(v, Order{}, 1<<20)
	if !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), "1048576") {
		t.Fatalf("got %v", err)
	}
	// Pretty and PrettyLimit with room agree.
	small := map[string]any{"a": []any{1.0, "x"}}
	a, err1 := Pretty(small, Order{})
	b, err2 := PrettyLimit(small, Order{}, 1000)
	if err1 != nil || err2 != nil || !bytes.Equal(a, b) {
		t.Fatal("Pretty and PrettyLimit differ")
	}
	if _, err := PrettyLimit(small, Order{}, 5); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("tiny limit: %v", err)
	}
}
