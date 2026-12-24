package casefile

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/source"
)

// testParser reads "HH:MM:SS text" lines into exec events.
type testParser struct{}

func (testParser) Name() string { return "test-lines" }

func (testParser) Parse(r io.Reader, m source.Meta, emit source.Emit) (source.Stats, error) {
	var st source.Stats
	data, err := io.ReadAll(r)
	if err != nil {
		return st, err
	}
	for i, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		st.Lines++
		clock, text, ok := strings.Cut(line, " ")
		tm, err := time.ParseInLocation("15:04:05", clock, m.Zone)
		if !ok || err != nil {
			st.Skipped++
			continue
		}
		e := event.Event{Kind: event.Exec, Time: tm.AddDate(m.Year, 0, 0), Cmd: text}
		m.Stamp(&e, i+1, 0, line)
		if err := emit(e); err != nil {
			return st, err
		}
	}
	return st, nil
}

func init() { source.Register(testParser{}) }

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func newCase(t *testing.T) (*Case, string) {
	t.Helper()
	dir := t.TempDir()
	c, err := Create(filepath.Join(dir, "case"), "test", map[string][]string{"web1": {"10.0.0.11"}})
	if err != nil {
		t.Fatal(err)
	}
	src := write(t, dir, "a.log", "10:00:00 first\n09:00:00 second\nnot a line\n")
	if _, err := c.Add(src, Options{Parser: "test-lines", Host: "web1", Year: 1}); err != nil {
		t.Fatal(err)
	}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	return c, src
}

func TestAddSaveOpenVerify(t *testing.T) {
	c, _ := newCase(t)
	if len(c.Events) != 2 || c.Events[0].Cmd != "second" {
		t.Fatalf("events not sorted by time: %+v", c.Events)
	}
	s := c.Sources[0]
	if s.Label != "test-lines:web1/a.log" || s.Stats.Skipped != 1 || s.Stats.Events != 2 {
		t.Fatalf("source %+v", s)
	}
	back, err := Open(c.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Events) != 2 || back.Events[1].ID != c.Events[1].ID {
		t.Fatalf("reopened %+v", back.Events)
	}
	if e, ok := back.Event(c.Events[0].ID); !ok || e.Host != "web1" {
		t.Fatal("event lookup")
	}
	if back.HostOf("10.0.0.11") != "web1" || back.HostOf("::ffff:10.0.0.11") != "web1" || back.HostOf("10.0.0.12") != "" {
		t.Fatal("inventory lookup")
	}
	if p := back.Verify(); len(p) != 0 {
		t.Fatalf("verify found %v", p)
	}
}

func TestVerifySeesAChangedSource(t *testing.T) {
	c, src := newCase(t)
	write(t, filepath.Dir(src), "a.log", "10:00:00 first\n09:00:01 second\nnot a line\n")
	p := c.Verify()
	if len(p) != 1 || !strings.Contains(p[0].What, "changed since it was taken") {
		t.Fatalf("problems %v", p)
	}
}

func TestVerifySeesEditedEvents(t *testing.T) {
	c, _ := newCase(t)
	c.Events[0].User = "mallory"
	c.Events = append(c.Events, event.Event{ID: strings.Repeat("ab", 12), Source: "made-up"})
	c.reindex()
	p := c.Verify()
	var edited, invented bool
	for _, x := range p {
		edited = edited || strings.Contains(x.What, "was edited")
		invented = invented || strings.Contains(x.What, "comes from no source")
	}
	if !edited || !invented || len(p) != 2 {
		t.Fatalf("problems %v", p)
	}
}

func TestVerifySeesADroppedEvent(t *testing.T) {
	c, _ := newCase(t)
	c.Events = c.Events[1:]
	c.reindex()
	if p := c.Verify(); len(p) != 1 || !strings.Contains(p[0].What, "missing") {
		t.Fatalf("problems %v", p)
	}
}

func TestTheSameFileTwiceIsRefused(t *testing.T) {
	c, src := newCase(t)
	cp := write(t, t.TempDir(), "copy.log", mustRead(t, src))
	if _, err := c.Add(cp, Options{Parser: "test-lines"}); err == nil || !strings.Contains(err.Error(), "already in the case") {
		t.Fatalf("err %v", err)
	}
}

func TestLabelsStayUnique(t *testing.T) {
	c, src := newCase(t)
	other := write(t, t.TempDir(), "a.log", "11:00:00 third\n")
	s, err := c.Add(other, Options{Parser: "test-lines", Host: "web1"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Label != "test-lines:web1/a.log#2" {
		t.Fatalf("label %q next to %s", s.Label, src)
	}
}

func TestCreateRefusesAnExistingCase(t *testing.T) {
	c, _ := newCase(t)
	if _, err := Create(c.Dir, "again", nil); err == nil {
		t.Fatal("overwrote a case")
	}
	if _, err := Create(t.TempDir(), "x", map[string][]string{"h": {"not-an-ip"}}); err == nil {
		t.Fatal("took a bad address")
	}
}

func TestUnknownParserAndNotes(t *testing.T) {
	c, _ := newCase(t)
	if _, err := c.Add(write(t, t.TempDir(), "x", "?"), Options{Parser: "nope"}); err == nil {
		t.Fatal("took an unknown parser")
	}
	if err := c.AppendNote("test", map[string]int{"n": 1}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(c.Dir, "notes.jsonl"))
	if err != nil || !strings.Contains(string(b), `"kind":"test"`) {
		t.Fatalf("notes %q %v", b, err)
	}
}

func TestLoadZone(t *testing.T) {
	for _, z := range []string{"", "UTC", "+05:30", "-08:00", "Asia/Kolkata"} {
		if _, err := LoadZone(z); err != nil {
			t.Errorf("%q: %v", z, err)
		}
	}
	loc, _ := LoadZone("+05:30")
	if _, off := time.Date(2026, 1, 1, 0, 0, 0, 0, loc).Zone(); off != 5*3600+30*60 {
		t.Errorf("offset %d", off)
	}
	if _, err := LoadZone("Mars/Base"); err == nil {
		t.Error("took a made-up zone")
	}
}

func mustRead(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
