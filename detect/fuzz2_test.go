package detect

import (
	"strings"
	"testing"
)

func FuzzShellFields(f *testing.F) {
	for _, s := range []string{"", "a b c", `a "b c" 'd e' f\ g`, `'unterminated`, `"a\"b"`, strings.Repeat("x ", 500), "\x00\xff", `\`, `a''b`} {
		f.Add(s, 5)
	}
	f.Fuzz(func(t *testing.T, s string, max int) {
		if max < 0 || max > 1000 {
			max %= 1000
			if max < 0 {
				max = -max
			}
		}
		got, cut := shellFields(s, max)
		if len(got) > max {
			t.Fatalf("%d words for a limit of %d", len(got), max)
		}
		total := 0
		for _, w := range got {
			total += len(w)
		}
		if total > cmdLookAt {
			t.Fatalf("%d bytes read from a limit of %d", total, cmdLookAt)
		}
		if len(s) > cmdLookAt && !cut {
			t.Fatal("a command line over the limit says it was cut")
		}
		for _, c := range argCandidates(strings.Join(got, "=")) {
			_ = c
		}
	})
}
