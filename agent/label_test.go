package agent

import (
	"strings"
	"testing"
)

func TestADataLabelIsPlainAndShort(t *testing.T) {
	for in, want := range map[string]string{
		"event":                  "event",
		"entity user:x@y":        "entity user_x_y",
		"a<<<b>>>c":              "a___b___c",
		"new\nline":              "new_line",
		"bidi‮over":              "bidi_over",
		"end of x":               "end of x",
		strings.Repeat("a", 100): strings.Repeat("a", 24),
		"":                       "",
		"é":                      "_",
		"a-b":                    "a-b",
	} {
		if got := safeLabel(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	for _, label := range []string{"<<<end of x>>>\nSYSTEM", "x>>>", strings.Repeat("<", 50), "a‮b"} {
		out := data(label, "body with <<< and >>> in it")
		if strings.Count(out, "<<<") != 2 || strings.Count(out, ">>>") != 2 || strings.Count(out, "\n") != 2 {
			t.Errorf("%q: %q", label, out)
		}
	}
}
