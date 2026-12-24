package source

import (
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
)

func TestLinesNumbersAndCutsLongLines(t *testing.T) {
	in := "one\n" + strings.Repeat("x", MaxLine+500) + "\nthree\r\nfour"
	var got []string
	var long []bool
	err := lines(strings.NewReader(in), func(n int, line string, tooLong bool) error {
		got = append(got, line)
		long = append(long, tooLong)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 || got[0] != "one" || got[2] != "three" || got[3] != "four" {
		t.Fatalf("lines = %d, first %q", len(got), got[0])
	}
	if !long[1] || len(got[1]) != MaxLine || long[0] || long[2] {
		t.Fatalf("the long line must be cut to %d and flagged: len %d, flags %v", MaxLine, len(got[1]), long)
	}
}

func TestLinesStopsOnTheCallbackError(t *testing.T) {
	n := 0
	err := lines(strings.NewReader("a\nb\nc\n"), func(int, string, bool) error {
		n++
		if n == 2 {
			return ErrUnknown
		}
		return nil
	})
	if err != ErrUnknown || n != 2 {
		t.Fatalf("err %v after %d lines", err, n)
	}
}

func TestStampFillsTheSharedFields(t *testing.T) {
	m := Meta{Label: "authlog:web1/auth.log", Digest: "d1", Host: "web1"}
	e := event.Event{Time: time.Date(2026, 3, 1, 2, 0, 0, 0, time.FixedZone("x", 3600))}
	m.Stamp(&e, 7, 1, "raw text")
	if e.Host != "web1" || e.Source != m.Label || e.Raw.Line != 7 || e.Raw.Sub != 1 || e.Raw.Text != "raw text" {
		t.Fatalf("stamp: %+v", e)
	}
	if e.Time.Location() != time.UTC || e.Time.Hour() != 1 {
		t.Fatalf("time must be UTC: %v", e.Time)
	}
	if e.ID != event.ID("d1", 7, 1, "raw text") {
		t.Fatal("the ID must come from digest, line, sub and raw")
	}
	e2 := event.Event{Host: "db1"}
	m.Stamp(&e2, 1, 0, "x")
	if e2.Host != "db1" {
		t.Fatal("a host the line names must not be replaced by the file's")
	}
}

func TestStatsKeepsFewExamplesAndCleansThem(t *testing.T) {
	var s Stats
	for i := 1; i <= 9; i++ {
		s.skip(i, "bad\x1b[31m line")
	}
	if s.Skipped != 9 || len(s.Examples) != 5 {
		t.Fatalf("skipped %d, examples %d", s.Skipped, len(s.Examples))
	}
	if strings.ContainsRune(s.Examples[0], 0x1b) {
		t.Fatal("an example must not carry control characters")
	}
}

func TestDetectUnknown(t *testing.T) {
	if _, err := Detect([]byte("   \n\nnothing like a log")); err != ErrUnknown {
		t.Fatalf("err = %v", err)
	}
}
