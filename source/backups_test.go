package source

import (
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
)

const sampleBackups = `[
 {"id":"web1-0301-00","host":"web1","asset":"/srv","time":"2026-03-01T00:00:00Z","verdict":"clean"},
 {"id":"web1-0301-06","host":"web1","asset":"/srv","time":1772344800,"verdict":"Suspect","notes":"entropy up"},
 {"id":"web1-0301-12","host":"web1","asset":"/srv","time":"2026-03-01T12:00:00Z","verdict":""},
 {"id":"web1-0301-18","host":"web1","asset":"/srv","time":"2026-03-01T18:00:00Z","verdict":"weird"},
 {"host":"web1","time":"2026-03-01T18:00:00Z"},
 {"id":"x","host":"web1"}
]`

func TestBackupCatalog(t *testing.T) {
	evs, st := parseWith(t, "backups", Meta{}, sampleBackups)
	if len(evs) != 4 || st.Skipped != 2 {
		t.Fatalf("%d events, %+v", len(evs), st)
	}
	if e := evs[0]; e.Kind != event.BackupSnapshot || e.Host != "web1" || e.Attr("id") != "web1-0301-00" || e.Attr("verdict") != "clean" || e.Attr("asset") != "/srv" {
		t.Fatalf("%+v", e)
	}
	if e := evs[1]; e.Attr("verdict") != "suspect" || e.Attr("notes") != "entropy up" || !e.Time.Equal(time.Unix(1772344800, 0).UTC()) {
		t.Fatalf("%+v", e)
	}
	if evs[2].Attr("verdict") != "" {
		t.Fatalf("an empty verdict is unknown: %+v", evs[2])
	}
	if e := evs[3]; e.Attr("verdict") != "" || e.Attr("verdict_raw") != "weird" {
		t.Fatalf("an unrecognised verdict is kept apart from the three real ones: %+v", e)
	}
	if evs[0].Raw.Line != 1 || strings.Contains(evs[0].Raw.Text, "\n") {
		t.Fatalf("raw %+v", evs[0].Raw)
	}
}

func TestBackupCatalogAsLines(t *testing.T) {
	in := `{"id":"a","host":"h","asset":"/x","time":"2026-03-01T00:00:00Z","verdict":"infected"}
{"id":"b","host":"h","asset":"/x","time":"2026-03-01T06:00:00Z","verdict":"clean"}
`
	evs, _ := parseWith(t, "backups", Meta{}, in)
	if len(evs) != 2 || evs[0].Attr("verdict") != "infected" {
		t.Fatalf("%+v", evs)
	}
	if name, err := Detect([]byte(in)); err != nil || name != "backups" {
		t.Fatalf("%q %v", name, err)
	}
}

func TestBackupCatalogErrors(t *testing.T) {
	p, _ := Get("backups")
	if _, err := p.Parse(strings.NewReader("[{"), Meta{}, func(event.Event) error { return nil }); err == nil {
		t.Fatal("a broken array was read")
	}
}

func TestDetectsBackupArray(t *testing.T) {
	if name, err := Detect([]byte(sampleBackups)); err != nil || name != "backups" {
		t.Fatalf("%q %v", name, err)
	}
}

func TestDocumentsAreBounded(t *testing.T) {
	if _, err := readDoc(strings.NewReader(strings.Repeat(" ", maxDoc+1))); err == nil {
		t.Fatal("a document over the limit was read")
	}
	if b, err := readDoc(strings.NewReader("[]")); err != nil || string(b) != "[]" {
		t.Fatalf("%q %v", b, err)
	}
}
