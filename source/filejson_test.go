package source

import (
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
)

const sampleFiles = `{"ts":1772330584.5,"host":"fs1","op":"write","path":"/srv/data/a.docx","pid":4321,"uid":1001,"exe":"/tmp/x/enc","sha256":"ABCD","size":10}
{"ts":"2026-03-01T02:03:05Z","host":"fs1","op":"rename","path":"/srv/data/a.docx","new_path":"/srv/data/a.docx.locked","pid":4321,"user":"deploy"}
{"ts":1772330586,"host":"fs1","op":"DELETE","path":"/var/log/auth.log"}
{"ts":1772330587,"host":"fs1","op":"chmod","path":"/tmp/x/enc","mode":"0755"}
{"ts":1772330588,"host":"fs1","op":"explode","path":"/x"}
{"ts":1772330589,"host":"fs1","op":"rename","path":"/x"}
{"ts":1772330590,"host":"fs1","op":"read"}
not json
`

func TestFileEvents(t *testing.T) {
	evs, st := parseWith(t, "files", Meta{}, sampleFiles)
	if len(evs) != 4 || st.Skipped != 4 || st.Lines != 8 {
		t.Fatalf("%d events, %+v", len(evs), st)
	}
	w := evs[0]
	if w.Kind != event.FileWrite || w.Host != "fs1" || w.PID != 4321 || w.UID != "1001" || w.Exe != "/tmp/x/enc" || w.Attr("sha256") != "abcd" ||
		!w.Time.Equal(time.Unix(1772330584, 500000000).UTC()) {
		t.Fatalf("%+v", w)
	}
	if r := evs[1]; r.Kind != event.FileRename || r.NewPath != "/srv/data/a.docx.locked" || r.User != "deploy" || !r.Time.Equal(time.Date(2026, 3, 1, 2, 3, 5, 0, time.UTC)) {
		t.Fatalf("%+v", r)
	}
	if evs[2].Kind != event.FileDelete || evs[3].Kind != event.FileChmod || evs[3].Attr("mode") != "0755" {
		t.Fatalf("%+v %+v", evs[2], evs[3])
	}
}

func TestDetectsFiles(t *testing.T) {
	if name, err := Detect([]byte(sampleFiles)); err != nil || name != "files" {
		t.Fatalf("%q %v", name, err)
	}
	_ = strings.TrimSpace
}

func TestFileEventTimeAsAnEpochString(t *testing.T) {
	evs, _ := parseWith(t, "files", Meta{}, `{"ts":"1772330584.25","op":"read","path":"/etc/passwd"}`+"\n")
	if len(evs) != 1 || !evs[0].Time.Equal(time.Unix(1772330584, 250000000).UTC()) {
		t.Fatalf("%+v", evs)
	}
}
