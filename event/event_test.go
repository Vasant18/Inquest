package event

import (
	"strings"
	"testing"
	"time"
)

func TestIDDependsOnEveryInput(t *testing.T) {
	base := ID("abc", 3, 0, "line")
	if !ValidID(base) {
		t.Fatalf("ID %q is not valid", base)
	}
	for name, other := range map[string]string{
		"digest": ID("abd", 3, 0, "line"),
		"line":   ID("abc", 4, 0, "line"),
		"sub":    ID("abc", 3, 1, "line"),
		"raw":    ID("abc", 3, 0, "line "),
	} {
		if other == base {
			t.Errorf("changing the %s left the ID the same", name)
		}
	}
	if ID("abc", 3, 0, "line") != base {
		t.Error("the ID is not stable")
	}
	// A digest that runs into the line number must not collide with a shorter one.
	if ID("ab", 3, 0, "cline") == ID("abc", 3, 0, "line") {
		t.Error("digest and raw text run together")
	}
}

func TestValidID(t *testing.T) {
	for _, s := range []string{"", "xyz", strings.Repeat("a", 23), strings.Repeat("A", 24), strings.Repeat("g", 24)} {
		if ValidID(s) {
			t.Errorf("%q passed as an ID", s)
		}
	}
}

func TestSortByTimeThenID(t *testing.T) {
	t0 := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	es := []Event{{ID: "b", Time: t0}, {ID: "a", Time: t0.Add(time.Second)}, {ID: "a", Time: t0}}
	Sort(es)
	got := []string{es[0].ID, es[1].ID, es[2].ID}
	if strings.Join(got, ",") != "a,b,a" || !es[2].Time.After(t0) {
		t.Fatalf("order %v", got)
	}
}

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"plain":             "plain",
		"a\x1b[31mred":      "a?[31mred",
		"zero\u200bwidth":   "zero?width",
		"bidi\u202egnp.exe": "bidi?gnp.exe",
		"bad\xffutf8":       "bad?utf8",
		"tab\there":         "tab?here",
		"café":              "café",
	} {
		if got := Printable(in); got != want {
			t.Errorf("Printable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCut(t *testing.T) {
	if got := Cut("héllo", 2); got != "h…[5 more bytes]" {
		t.Errorf("Cut = %q", got)
	}
	if Cut("short", 10) != "short" {
		t.Error("cut a short string")
	}
}
