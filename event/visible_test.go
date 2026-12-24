package event

import "testing"

func TestVisibleShowsWhatPrintableHides(t *testing.T) {
	for in, want := range map[string]string{
		"plain /tmp/x":       "plain /tmp/x",
		"a\x1b[0mb":          `a\x1b[0mb`,
		"a‮b":                `a\u{202e}b`,
		"ab c":              `a\x85b\u{2028}c`,
		"a\x00b\xffc":        `a\x00b\xffc`,
		"naïve ☃ \U0001F600": "naïve ☃ \U0001F600",
		"a\nb\tc":            `a\x0ab\x09c`,
		"a​b":                `a\u{200b}b`,
	} {
		if got := Visible(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if IDText(`a\b`) != `a\\b` || IDText("a\x1b") != `a\x1b` || IDText(`a\x1b`) == IDText("a\x1b") {
		t.Error("IDText keeps different texts different")
	}
}
