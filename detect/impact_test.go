package detect

import (
	"fmt"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
)

func renames(b *tb, start time.Duration, n int, pid int, exe string, from, to string) {
	for i := 0; i < n; i++ {
		b.add(start+time.Duration(i)*time.Second, event.FileRename, event.Event{PID: pid, Exe: exe, User: "alice",
			Path: fmt.Sprintf("/srv/data/f%03d%s", i, from), NewPath: fmt.Sprintf("/srv/data/f%03d%s", i, to)})
	}
}

func TestRansomwareRenamingToNewExtensions(t *testing.T) {
	b := newTB(t)
	renames(b, h(30), 60, 99, "/tmp/enc", ".docx", ".docx.locked")
	f := one(t, b.run(), "mass-file-change")
	if f.Severity != Critical || f.Stage != Impact || f.Technique != "T1486" || f.Count != 60 || f.Attrs["renamed"] != "60" {
		t.Fatalf("%+v", f)
	}
	if f.First != t0.Add(h(30)) || f.Last != t0.Add(h(30)+s(59)) {
		t.Fatalf("%v %v", f.First, f.Last)
	}
	if len(f.Events) != MaxEvents || f.Events[0] != "e00000" {
		t.Fatalf("a big finding keeps the oldest and newest evidence: %d", len(f.Events))
	}
}

func TestRansomNoteWithManyChanges(t *testing.T) {
	b := newTB(t)
	for i := 0; i < 60; i++ {
		b.add(h(30)+time.Duration(i)*time.Second, event.FileWrite, event.Event{PID: 99, Exe: "/tmp/enc", Path: fmt.Sprintf("/srv/data/f%03d", i)})
	}
	b.add(h(30)+s(61), event.FileCreate, event.Event{PID: 99, Exe: "/tmp/enc", Path: "/srv/data/HOW_TO_RECOVER_FILES.txt"})
	f := one(t, b.run(), "mass-file-change")
	if f.Severity != Critical || f.Attrs["notes"] != "1" {
		t.Fatalf("%+v", f)
	}
}

func TestMassChangesThatAreNotRansomware(t *testing.T) {
	for name, build := range map[string]func(*tb){
		"a deploy that rewrites files": func(b *tb) {
			for i := 0; i < 300; i++ {
				b.add(h(30)+time.Duration(i)*100*time.Millisecond, event.FileWrite, event.Event{PID: 5, Exe: "/usr/bin/rsync", Path: fmt.Sprintf("/srv/app/f%d", i)})
			}
		},
		"log rotation":                     func(b *tb) { renames(b, h(30), 80, 5, "/usr/sbin/logrotate", ".log", ".log.1") },
		"rotation by a script":             func(b *tb) { renames(b, h(30), 80, 5, "/usr/bin/python3", ".log", ".log.1") },
		"numbered rotation":                func(b *tb) { renames(b, h(30), 80, 5, "/usr/bin/python3", ".log.1", ".log.2") },
		"temporary names that become real": func(b *tb) { renames(b, h(30), 80, 5, "/usr/bin/python3", ".tmp", "") },
		"a package manager":                func(b *tb) { renames(b, h(30), 80, 5, "/usr/bin/dpkg", ".dpkg-new", "") },
		"compression":                      func(b *tb) { renames(b, h(30), 80, 5, "/usr/bin/python3", ".csv", ".csv.gz") },
		"slowly": func(b *tb) {
			for i := 0; i < 60; i++ {
				renames(b, h(30)+time.Duration(i)*10*time.Minute, 1, 5, "/tmp/enc", ".docx", ".docx.locked")
			}
		},
		"too few": func(b *tb) { renames(b, h(30), 19, 5, "/tmp/enc", ".docx", ".docx.locked") },
		"a deploy that deletes and creates": func(b *tb) {
			for i := 0; i < 150; i++ {
				b.add(h(30)+time.Duration(i)*100*time.Millisecond, event.FileDelete, event.Event{PID: 5, Exe: "/usr/bin/rsync", Path: fmt.Sprintf("/srv/app/old%d", i)})
			}
			for i := 0; i < 60; i++ {
				b.add(h(30)+time.Duration(i)*100*time.Millisecond, event.FileCreate, event.Event{PID: 5, Exe: "/usr/bin/rsync", Path: fmt.Sprintf("/srv/app/new%d", i)})
			}
		},
		"a note that is not one": func(b *tb) {
			b.add(h(30), event.FileCreate, event.Event{PID: 5, Exe: "/bin/sh", Path: "/srv/README.md"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newTB(t)
			build(b)
			none(t, b.run(), "mass-file-change")
		})
	}
}

func TestWiper(t *testing.T) {
	b := newTB(t)
	for i := 0; i < 120; i++ {
		b.add(h(30)+time.Duration(i)*100*time.Millisecond, event.FileDelete, event.Event{PID: 7, Exe: "/bin/rm", Path: fmt.Sprintf("/srv/data/f%d", i)})
	}
	f := one(t, b.run(), "mass-file-change")
	if f.Severity != High || f.Technique != "T1485" || f.Attrs["deleted"] != "120" {
		t.Fatalf("%+v", f)
	}
}

func TestEachBurstOfOneProgramIsAFinding(t *testing.T) {
	b := newTB(t)
	renames(b, h(30), 60, 99, "/tmp/enc", ".docx", ".docx.locked")
	renames(b, h(40), 60, 99, "/tmp/enc", ".xlsx", ".xlsx.locked")
	if fs := only(b.run(), "mass-file-change"); len(fs) != 2 {
		t.Fatalf("%d", len(fs))
	}
}

func TestRenameClassification(t *testing.T) {
	for _, c := range []struct {
		old, new string
		want     bool
	}{
		{"/a/f.docx", "/a/f.docx.locked", true},
		{"/a/f.docx", "/a/f.locked", true},
		{"/a/f.docx", "/a/f.docx.Zx91", true},
		{"/a/f.docx", "/a/f.xyz", true},
		{"/a/f.log", "/a/f.log.1", false},
		{"/a/f.log.1", "/a/f.log.2", false},
		{"/a/f.csv", "/a/f.csv.gz", false},
		{"/a/f.tmp", "/a/f", false},
		{"/a/f.part", "/a/f.zip", false},
		{"/a/f", "/a/f", false},
		{"/a/f.txt", "/b/f.txt", false},
		{"/a/f.docx", "", false},
	} {
		e := &event.Event{Kind: event.FileRename, Path: c.old, NewPath: c.new}
		if got := renamedToNew(e); got != c.want {
			t.Errorf("%s -> %s: %v, want %v", c.old, c.new, got, c.want)
		}
	}
	if renamedToNew(&event.Event{Kind: event.FileWrite, Path: "/a/f.docx", NewPath: "/a/f.locked"}) {
		t.Error("only a rename is a rename")
	}
}

func TestBackupVerdicts(t *testing.T) {
	b := newTB(t)
	snap := func(at time.Duration, host, id, verdict string) {
		b.add(at, event.BackupSnapshot, event.Event{Host: host, Attrs: kv{"id": id, "verdict": verdict, "asset": "/srv"}})
	}
	snap(h(2), "web1", "w1", "clean")
	snap(h(30), "web1", "w2", "suspect")
	snap(h(36), "web1", "w3", "infected")
	snap(h(40), "web1", "w4", "")
	snap(h(30), "db1", "d1", "suspect")
	snap(h(30), "app1", "a1", "clean")
	fs := only(b.run(), "backup-verdict")
	if len(fs) != 2 {
		t.Fatalf("%d", len(fs))
	}
	by := map[string]Finding{}
	for _, f := range fs {
		by[f.Host] = f
	}
	if by["web1"].Severity != High || by["web1"].Count != 2 || by["web1"].Attrs["first_snapshot"] != "w2" || by["db1"].Severity != Medium {
		t.Fatalf("%+v", by)
	}
}

func TestAmbiguousLines(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.AuthFail, event.Event{User: "x from 8.8.8.8 port 1", Attrs: kv{"ambiguous": "yes", "src_claimed": "192.0.2.10"}})
	b.add(h(31), event.Sudo, event.Event{AUID: "alice", Attrs: kv{"ambiguous": "yes"}})
	b.add(h(31), event.AuthFail, event.Event{Host: "db1", User: "ok", SrcIP: "192.0.2.5"})
	f := one(t, b.run(), "ambiguous-log-line")
	if f.Severity != Medium || f.Stage != Forgery || f.Count != 2 || f.Attrs["claimed"] != "192.0.2.10" {
		t.Fatalf("%+v", f)
	}
}

func TestLateralMovement(t *testing.T) {
	build := func(b *tb, compromiseAt time.Duration) {
		// web1 shows compromise, then logs in to db1.
		b.add(compromiseAt, event.Exec, event.Event{PID: 5, User: "alice", Exe: "/home/alice/.x/miner", Cmd: "miner"})
		b.add(h(40), event.NetConn, event.Event{SrcIP: "10.0.0.11", DstIP: "10.0.0.12", DstPort: 22, Attrs: kv{"direction": "out"}})
		b.add(h(40)+s(1), event.AuthOK, event.Event{Host: "db1", User: "alice", SrcIP: "10.0.0.11", Attrs: kv{"service": "sshd"}})
	}
	b := newTB(t)
	build(b, h(30))
	f := one(t, b.run(), "lateral-movement")
	if f.Severity != High || f.Stage != Lateral || f.Technique != "T1021.004" || f.Host != "db1" || f.Attrs["from"] != "web1" || f.Attrs["because"] != "exec-from-writable" || f.Count != 1 {
		t.Fatalf("%+v", f)
	}
	b = newTB(t)
	build(b, h(50)) // the login came first
	none(t, b.run(), "lateral-movement")
	b = newTB(t)
	b.add(h(40), event.AuthOK, event.Event{Host: "db1", User: "alice", SrcIP: "10.0.0.11"}) // an ordinary hop
	none(t, b.run(), "lateral-movement")
}

func TestOnlyStrongFindingsMakeAHostCompromised(t *testing.T) {
	weak := newTB(t)
	for i := 0; i < 4; i++ {
		weak.add(h(1+i), event.AuthOK, event.Event{User: "alice", SrcIP: "192.0.2.1"})
	}
	weak.add(h(30), event.AuthOK, event.Event{User: "alice", SrcIP: "203.0.113.50"}) // first-seen: medium, 0.5
	weak.add(h(40), event.AuthOK, event.Event{Host: "db1", User: "alice", SrcIP: "10.0.0.11"})
	fs := weak.run()
	one(t, fs, "first-seen-login")
	none(t, fs, "lateral-movement")
	if shows(Finding{Rule: "backup-verdict", Severity: High}) || shows(Finding{Rule: "ambiguous-log-line", Severity: High}) || !shows(Finding{Severity: High}) || shows(Finding{Severity: Low, Confidence: 1}) {
		t.Fatal("shows")
	}
}
