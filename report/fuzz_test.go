package report

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzEscaping(f *testing.F) {
	for _, s := range []string{"", "plain", "a`b``c", "`", "[x](http://a)", "<script>", "# h\n- l", "\" ]; x", "#35;", strings.Repeat("`", 40), "\x1b‮"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !utf8.ValidString(s) {
			s = strings.ToValidUTF8(s, "?")
		}
		// Nothing put in a code span can leave it.
		if left := removeSpans(code(s)); strings.TrimSpace(left) != "" {
			t.Fatalf("%q leaves %q outside its span", s, left)
		}
		// Nothing markdown reads survives plain text, and a line cannot break.
		p := plain(s)
		for i := 0; i < len(p); i++ {
			if p[i] == '\\' {
				i++
				continue
			}
			if strings.IndexByte("*_[]()<>#|`!~&@", p[i]) >= 0 {
				t.Fatalf("%q unescaped in %q", p[i], p)
			}
		}
		if strings.ContainsAny(p, "\n\r\t") {
			t.Fatal("a break")
		}
		if m := mermaidText(s); strings.ContainsAny(m, "\"&<>[]()|`\\{};%\n\r'") && strings.ContainsAny(strings.NewReplacer("#34;", "", "#38;", "").Replace(m), "\"<>") {
			t.Fatalf("%q", m)
		}
		if d := dotText(s); strings.Contains(strings.ReplaceAll(strings.ReplaceAll(d, `\\`, ""), `\"`, ""), `"`) || strings.ContainsAny(d, "\n\r") {
			t.Fatalf("%q -> %q", s, d)
		}
	})
}
