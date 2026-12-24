package source

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
)

var fuzzNames = []string{"auditd", "authlog", "backups", "files", "ioc", "journald", "zeek"}

func FuzzParsers(f *testing.F) {
	seeds := map[string]string{
		"auditd":  sys(1, `arch=c000003e syscall=59 success=yes`) + "\n" + rec("EXECVE", 1, `argc=1 a0="id"`) + "\n" + rec("EOE", 1, "") + "\n",
		"authlog": sampleAuth, "backups": sampleBackups, "files": sampleFiles, "ioc": sampleSTIX,
		"journald": sampleJournal, "zeek": zeekTSV,
	}
	for i, n := range fuzzNames {
		f.Add(byte(i), []byte(seeds[n]))
	}
	f.Add(byte(4), []byte("type,value\nip,198.51.100.7\n"))
	f.Add(byte(6), []byte(zeekConnJSON))
	f.Fuzz(func(t *testing.T, which byte, data []byte) {
		name := fuzzNames[int(which)%len(fuzzNames)]
		p, _ := Get(name)
		m := Meta{Label: name, Digest: "d", Year: 2026, Zone: time.UTC, HostOf: inventory}
		type pos struct{ line, sub int }
		seen := map[pos]bool{}
		n := 0
		st, err := p.Parse(bytes.NewReader(data), m, func(e event.Event) error {
			n++
			if !event.ValidID(e.ID) || e.Kind == "" || e.Time.IsZero() || e.Time.Location() != time.UTC {
				return fmt.Errorf("bad event: %+v", e)
			}
			if e.ID != event.ID("d", e.Raw.Line, e.Raw.Sub, e.Raw.Text) {
				return fmt.Errorf("the ID does not come from the raw text: %+v", e)
			}
			if e.Time.Year() < 1970 || e.Time.Year() > 2100 {
				return fmt.Errorf("a time out of range: %v", e.Time)
			}
			p := pos{e.Raw.Line, e.Raw.Sub}
			if seen[p] {
				return fmt.Errorf("two events at line %d, part %d", p.line, p.sub)
			}
			seen[p] = true
			if len(e.Raw.Text) > maxRaw+64 {
				return fmt.Errorf("raw text of %d bytes", len(e.Raw.Text))
			}
			for _, s := range e.Strings() {
				if len(s) > MaxField+64 {
					return fmt.Errorf("a field of %d bytes", len(s))
				}
			}
			return nil
		})
		if err != nil && n > 0 && st.Events != n {
			t.Fatal(err)
		}
		if err != nil {
			// A format error from a whole-document parser is fine; an emit error is not.
			if st.Events > 0 || n > 0 {
				t.Fatal(err)
			}
			return
		}
		if st.Events != n {
			t.Fatalf("%s: stats say %d events, %d were emitted", name, st.Events, n)
		}
	})
}
