package detect

import (
	"fmt"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
)

func TestOnlyProgramsInSystemDirectoriesAreTrustedByName(t *testing.T) {
	for exe, want := range map[string]string{
		"/usr/sbin/sshd": "sshd", "/usr/bin/dpkg": "dpkg", "/bin/cat": "cat", "/sbin/unix_chkpwd": "unix_chkpwd", "/usr/local/bin/backup": "backup",
		"/lib/systemd/systemd": "systemd", "sshd": "sshd", // a name with no path comes from a source that gives names
		"/tmp/sshd": "", "/home/a/.x/sshd": "", "/var/tmp/logrotate": "", "/dev/shm/dpkg": "", "": "",
		"/usr/../tmp/sshd": "", "/usr/bin/../../tmp/sshd": "", "/opt/app/bin/x": "", "/usr/x/../../tmp/y": "",
	} {
		if got := trustedName(&event.Event{Exe: exe}); got != want {
			t.Errorf("%q: %q, want %q", exe, got, want)
		}
	}
}

func TestANameTakenFromAnUntrustedPathIsNotExempt(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.FileWrite, event.Event{PID: 1, Exe: "/tmp/dpkg", Path: "/etc/cron.d/x"})                       // a package manager
	b.add(h(30), event.FileRead, event.Event{PID: 2, Exe: "/tmp/sshd", Path: "/etc/shadow"})                          // the program that may read it
	b.add(h(30), event.FileDelete, event.Event{PID: 3, Exe: "/tmp/logrotate", Path: "/var/log/auth.log"})             // log rotation
	b.add(h(30), event.Exec, event.Event{PID: 4, UID: "1001", Exe: "/tmp/sudo", Cmd: "sudo", Attrs: kv{"euid": "0"}}) // a setuid program
	b.add(h(30), event.FileRead, event.Event{PID: 5, Exe: "/home/alice/.x/ssh", Path: "/home/alice/.ssh/id_rsa"})     // the program that uses the key
	fs := b.run()
	for _, rule := range []string{"persistence", "credential-access", "defense-evasion", "privilege-escalation"} {
		if len(only(fs, rule)) == 0 {
			t.Errorf("a program called by the name of an exempt one, run from an untrusted place, got away with it: %s (%v)", rule, ruleNames(fs))
		}
	}
	if n := len(only(fs, "credential-access")); n != 2 {
		t.Errorf("%d credential findings", n)
	}
	// And the same names from the system directories are fine.
	b = newTB(t)
	b.add(h(30), event.FileWrite, event.Event{PID: 1, Exe: "/usr/bin/dpkg", Path: "/etc/cron.d/x"})
	b.add(h(30), event.FileRead, event.Event{PID: 2, Exe: "/usr/sbin/sshd", Path: "/etc/shadow"})
	b.add(h(30), event.FileDelete, event.Event{PID: 3, Exe: "/usr/sbin/logrotate", Path: "/var/log/auth.log"})
	b.add(h(30), event.Exec, event.Event{PID: 4, UID: "1001", Exe: "/usr/bin/sudo", Cmd: "sudo", Attrs: kv{"euid": "0"}})
	b.add(h(30), event.FileRead, event.Event{PID: 5, Exe: "/usr/bin/ssh", Path: "/home/alice/.ssh/id_rsa"})
	if fs := b.run(); len(fs) != 0 {
		t.Fatalf("%v", ruleNames(fs))
	}
}

func TestAMassChangeByAnUntrustedLogrotateIsStillFlagged(t *testing.T) {
	b := newTB(t)
	renames(b, h(30), 60, 5, "/tmp/logrotate", ".docx", ".docx.locked")
	one(t, b.run(), "mass-file-change")
}

func TestAProgramHiddenByAPathThatLooksLikeASystemOne(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.Exec, event.Event{PID: 1, User: "alice", Exe: "/usr/bin/../../tmp/evil", Cmd: "evil"})
	b.add(h(31), event.Exec, event.Event{PID: 2, User: "alice", Exe: "", Cmd: "/usr/bin/../../dev/shm/payload -x"})
	fs := only(b.run(), "exec-from-writable")
	dirs := map[string]bool{}
	for _, f := range fs {
		dirs[f.Attrs["dir"]] = true
	}
	if len(fs) != 2 || !dirs["/tmp"] || !dirs["/dev/shm"] {
		t.Fatalf("%v", dirs)
	}
}

func TestRansomwareSpreadOverWorkersOfOneProgram(t *testing.T) {
	b := newTB(t)
	for p := 0; p < 6; p++ {
		renames(b, h(30)+time.Duration(p*10)*time.Second, 10, 10+p, "/tmp/enc", ".docx", ".docx.locked")
	}
	f := one(t, b.run(), "mass-file-change")
	if f.Count != 60 {
		t.Fatalf("%d", f.Count)
	}
	// Different programs each doing a few are not one actor.
	b = newTB(t)
	for p := 0; p < 6; p++ {
		renames(b, h(30)+time.Duration(p*10)*time.Second, 10, 10+p, fmt.Sprintf("/tmp/enc%d", p), ".docx", ".docx.locked")
	}
	none(t, b.run(), "mass-file-change")
}

func TestManyIndicatorURLsDoNotSlowCommandMatching(t *testing.T) {
	b := newTB(t)
	for i := 0; i < 3000; i++ {
		ioc(b, "url", fmt.Sprintf("http://203.0.113.9/p%d", i), "x")
	}
	for i := 0; i < 3000; i++ {
		b.add(h(30)+time.Duration(i)*time.Second, event.Exec, event.Event{PID: 100 + i, Exe: "/usr/bin/curl", Cmd: fmt.Sprintf("curl -s http://example.com/%d", i)})
	}
	b.add(h(31), event.Exec, event.Event{PID: 9, Exe: "/usr/bin/curl", Cmd: "curl -s 'http://203.0.113.9/p2999' -o /tmp/x"})
	start := time.Now()
	fs := only(b.run(), "indicator-traffic")
	if len(fs) != 1 || time.Since(start) > 5*time.Second {
		t.Fatalf("%d findings in %v", len(fs), time.Since(start))
	}
}

func TestWithNoProgramNameTheProcessIsTheActor(t *testing.T) {
	b := newTB(t)
	for p := 0; p < 2; p++ {
		b.add(h(29)+time.Duration(p)*time.Second, event.Exec, event.Event{PID: 50 + p, User: "alice", Exe: "/tmp/x", Cmd: "x"})
	}
	for p := 0; p < 2; p++ {
		for i := 0; i < 30; i++ {
			b.add(h(30)+time.Duration(p*30+i)*time.Second, event.FileRename, event.Event{PID: 50 + p, User: "alice",
				Path: fmt.Sprintf("/srv/d/f%d_%d.docx", p, i), NewPath: fmt.Sprintf("/srv/d/f%d_%d.docx.locked", p, i)})
		}
	}
	none(t, b.run(), "mass-file-change") // two processes with 30 each, and no program name that says they are one
	b = newTB(t)
	for i := 0; i < 60; i++ {
		b.add(h(30)+time.Duration(i)*time.Second, event.FileRename, event.Event{User: "alice", Path: fmt.Sprintf("/srv/d/f%d.docx", i), NewPath: fmt.Sprintf("/srv/d/f%d.docx.locked", i)})
	}
	one(t, b.run(), "mass-file-change") // with neither, the user on the host is the actor
}
