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

// aliasParser reads exactly what testParser reads, under another name.
type aliasParser struct{ testParser }

func (aliasParser) Name() string { return "test-lines-alias" }

func init() { source.Register(aliasParser{}) }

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
	if !edited || !invented || !hasProblem(p, "re-reading its sources gives") {
		t.Fatalf("problems %v", p)
	}
}

func TestVerifySeesADroppedEvent(t *testing.T) {
	c, _ := newCase(t)
	c.Events = c.Events[1:]
	c.reindex()
	if p := c.Verify(); !hasProblem(p, "missing") || !hasProblem(p, "re-reading its sources gives") {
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

func hasProblem(ps []Problem, sub string) bool {
	for _, p := range ps {
		if strings.Contains(p.What, sub) {
			return true
		}
	}
	return false
}

func TestOpenRefusesADuplicatedEventID(t *testing.T) {
	c, _ := newCase(t)
	path := filepath.Join(c.Dir, "events.jsonl")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	first := strings.SplitN(string(b), "\n", 2)[0]
	if err := os.WriteFile(path, append(b, []byte(first+"\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(c.Dir); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("a case with a repeated event ID opened: %v", err)
	}
}

func TestReindexAndVerifyRefuseADuplicatedEventID(t *testing.T) {
	c, _ := newCase(t)
	// The copy is byte for byte the same, so it would shadow nothing and pass a lookup by ID.
	c.Events = append(c.Events, c.Events[0])
	if err := c.reindex(); err == nil {
		t.Fatal("reindex took a repeated ID")
	}
	p := c.Verify()
	if !hasProblem(p, "appears 2 times") || !hasProblem(p, "re-reading its sources gives") {
		t.Fatalf("verify missed the copy: %v", p)
	}
}

func TestVerifySeesEditedParseSettings(t *testing.T) {
	for name, edit := range map[string]func(*Case){
		"parser":    func(c *Case) { c.Sources[0].Parser = "test-lines-alias" },
		"host":      func(c *Case) { c.Sources[0].Host = "web9" },
		"year":      func(c *Case) { c.Sources[0].Year = 2 },
		"zone":      func(c *Case) { c.Sources[0].Zone = "+05:30" },
		"label":     func(c *Case) { c.Sources[0].Label = "test-lines:web1/other.log" },
		"inventory": func(c *Case) { c.Meta.Hosts["web1"] = []string{"10.0.0.99"} },
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := newCase(t)
			edit(c)
			// The events are rewritten to match, as an attacker who edits the settings would.
			evs, _, err := c.parse(c.Sources[0])
			if err != nil {
				t.Fatal(err)
			}
			c.Events = evs
			event.Sort(c.Events)
			c.reindex()
			if p := c.Verify(); !hasProblem(p, "settings") {
				t.Fatalf("an edit of the %s went unnoticed: %v", name, p)
			}
		})
	}
}

func TestSettingsSurviveSaveAndOpen(t *testing.T) {
	c, _ := newCase(t)
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	back, err := Open(c.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if c.Sources[0].Binding == "" || back.Sources[0].Binding != c.Sources[0].Binding {
		t.Fatal("the binding must be kept with the source")
	}
	if p := back.Verify(); len(p) != 0 {
		t.Fatal(p)
	}
}

// dupParser gives two events the same position, as a parser with a bug would.
type dupParser struct{}

func (dupParser) Name() string { return "test-dup" }

func (dupParser) Parse(r io.Reader, m source.Meta, emit source.Emit) (source.Stats, error) {
	for range 2 {
		e := event.Event{Kind: event.Exec, Time: time.Unix(1, 0), Cmd: "x"}
		m.Stamp(&e, 1, 0, "same line")
		if err := emit(e); err != nil {
			return source.Stats{}, err
		}
	}
	return source.Stats{Lines: 1}, nil
}

func init() { source.Register(dupParser{}) }

func TestAddRefusesAParserThatRepeatsAnID(t *testing.T) {
	c, _ := newCase(t)
	before, sources := len(c.Events), len(c.Sources)
	_, err := c.Add(write(t, t.TempDir(), "d.log", "x\n"), Options{Parser: "test-dup"})
	if err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("err %v", err)
	}
	if len(c.Events) != before || len(c.Sources) != sources {
		t.Fatal("a refused file left something in the case")
	}
}
