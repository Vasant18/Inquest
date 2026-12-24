package event

import (
	"strings"
	"testing"
)

func TestTruncatedRecognisesWhatCutLeaves(t *testing.T) {
	long := strings.Repeat("x", 100)
	cut := Cut(long, 40)
	if left, ok := Truncated(cut); !ok || left != 60 {
		t.Fatalf("%q: %d %v", cut, left, ok)
	}
	for _, s := range []string{"", long, "ends with more bytes]", "…[ more bytes]", "…[12x more bytes]", "…[" + strings.Repeat("9", 13) + " more bytes]", "…[5 more bytes] and then text"} {
		if left, ok := Truncated(s); ok {
			t.Errorf("%q is not a cut field: %d", s, left)
		}
	}
	if left, ok := Truncated("a…[7 more bytes]"); !ok || left != 7 {
		t.Error("the shortest cut")
	}
	// A field that already ends like a cut, then cut again, still says it was cut.
	if _, ok := Truncated(Cut(cut+long, 50)); !ok {
		t.Error("cut twice")
	}
}
