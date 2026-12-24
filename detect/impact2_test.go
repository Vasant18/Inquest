package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
)

func TestMoreRenameClassification(t *testing.T) {
	for _, c := range []struct {
		old, new string
		want     bool
	}{
		{"/a/f.tmp", "/a/f.locked", true},    // a temporary name that is then encrypted
		{"/a/f.docx", "/a/random.enc", true}, // a new name with a ransom extension
		{"/a/f.docx", "/a/g.xyz", false},     // another name altogether
		{"/a/f.docx", "/a/other-longer-name.txt", false},
		{"/a/f.log.1", "/a/f.log.2", false},
	} {
		if got := renamedToNew(&event.Event{Kind: event.FileRename, Path: c.old, NewPath: c.new}); got != c.want {
			t.Errorf("%s -> %s: %v, want %v", c.old, c.new, got, c.want)
		}
	}
}

func TestProgramsThatRotateOrInstallAreSkippedEvenWhenTheirRenamesLookLikeEncryption(t *testing.T) {
	for _, exe := range []string{"/usr/sbin/logrotate", "/usr/bin/ansible"} {
		b := newTB(t)
		renames(b, h(30), 80, 5, exe, ".docx", ".docx.locked")
		none(t, b.run(), "mass-file-change")
	}
}

func TestMassChangeThresholds(t *testing.T) {
	b := newTB(t)
	renames(b, h(30), 30, 5, "/tmp/enc", ".docx", ".docx.locked") // enough renames, too few changes
	none(t, b.run(), "mass-file-change")
	b = newTB(t)
	for i := 0; i < 60; i++ {
		b.add(h(30)+time.Duration(i)*100*time.Millisecond, event.FileDelete, event.Event{PID: 7, Exe: "/bin/rm", Path: fmt.Sprintf("/srv/f%d", i)})
	}
	none(t, b.run(), "mass-file-change") // many changes, too few deletes to call a wipe
	b = newTB(t)
	for i := 0; i < 60; i++ {
		b.add(h(30)+time.Duration(i)*time.Second, event.FileWrite, event.Event{PID: 5, Exe: "/tmp/enc", Path: fmt.Sprintf("/srv/data/f%03d", i)})
	}
	b.add(h(30)+s(61), event.FileWrite, event.Event{PID: 5, Exe: "/tmp/enc", Path: "/srv/data/DECRYPT_INSTRUCTIONS.txt"}) // written, not created
	none(t, b.run(), "mass-file-change")
}

func TestNotesAreRecognised(t *testing.T) {
	for _, name := range []string{"README_DECRYPT.txt", "HOW_TO_RECOVER_FILES.txt", "Restore-My-Files.html", "your_files_are_encrypted.hta", "ransom.md", "decrypt.txt", "HELP_DECRYPT.TXT", "recover your files.rtf"} {
		if !ransomNote.MatchString(name) {
			t.Errorf("%s was not recognised as a note", name)
		}
	}
	for _, name := range []string{"notes.txt", "report.docx", "budget.xlsx", "main.go", "restore_script.sh", "README.md", "readme.txt", "HELP.txt", "recovery_plan.xlsx", "decrypt.sh"} {
		if ransomNote.MatchString(name) {
			t.Errorf("%s was taken for a note", name)
		}
	}
}

func hop(b *tb, at time.Duration) {
	b.add(at, event.NetConn, event.Event{SrcIP: "10.0.0.11", DstIP: "10.0.0.12", DstPort: 22, Attrs: kv{"direction": "out"}})
	b.add(at+s(1), event.AuthOK, event.Event{Host: "db1", User: "alice", SrcIP: "10.0.0.11", Attrs: kv{"service": "sshd"}})
}

func TestAMediumFindingOfEnoughConfidenceMakesAHostCompromised(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.Exec, event.Event{PID: 5, User: "alice", Exe: "/tmp/build/tool", Cmd: "tool"}) // medium, 0.6
	hop(b, h(40))
	f := one(t, b.run(), "lateral-movement")
	if f.Attrs["because"] != "exec-from-writable" || f.Attrs["user"] != "alice" {
		t.Fatalf("%+v", f.Attrs)
	}
}

func TestTheEarliestStrongFindingOnAHostIsTheReason(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.Exec, event.Event{PID: 5, User: "alice", Exe: "/home/alice/.x/a", Cmd: "a"})
	b.add(h(45), event.Exec, event.Event{PID: 6, User: "alice", Exe: "/home/alice/.y/b", Cmd: "b"})
	hop(b, h(40))
	if f := one(t, b.run(), "lateral-movement"); f.Attrs["because"] == "" {
		t.Fatal("the hop came after the first sign of compromise, not the second")
	}
	b = newTB(t)
	b.add(h(45), event.Exec, event.Event{PID: 6, User: "alice", Exe: "/home/alice/.y/b", Cmd: "b"})
	hop(b, h(40))
	none(t, b.run(), "lateral-movement")
}

func TestLateralMovementSummaryNamesWhoAndFromWhere(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.Exec, event.Event{PID: 5, User: "alice", Exe: "/home/alice/.x/a", Cmd: "a"})
	hop(b, h(40))
	f := one(t, b.run(), "lateral-movement")
	for _, want := range []string{`"alice"`, "web1", "db1", "exec-from-writable"} {
		if !strings.Contains(f.Summary, want) {
			t.Errorf("%q is not in %q", want, f.Summary)
		}
	}
}
