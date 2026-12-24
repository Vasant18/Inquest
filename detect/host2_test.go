package detect

import (
	"testing"

	"github.com/Vasant18/inquest/event"
)

func TestPersistenceThroughChmodAndShellsThatCannotLogIn(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.FileChmod, event.Event{PID: 1, User: "root", Exe: "/bin/chmod", Path: "/etc/rc.local", Attrs: kv{"mode": "0755"}})
	b.add(h(31), event.AccountCreate, event.Event{User: "a", Attrs: kv{"shell": "/bin/false"}})
	b.add(h(31), event.AccountCreate, event.Event{Host: "db1", User: "b", Attrs: kv{"shell": "/bin/sh"}})
	fs := only(b.run(), "persistence")
	if len(fs) != 3 {
		t.Fatalf("%d", len(fs))
	}
	for _, f := range fs {
		if f.Technique == "T1136.001" && f.Host == "web1" && f.Severity != Medium {
			t.Fatalf("an account that cannot log in is a notice: %+v", f)
		}
	}
}

func TestOnlyAdminGroupsAreAGrant(t *testing.T) {
	b := newTB(t)
	b.add(h(32), event.AccountModify, event.Event{User: "eve", Attrs: kv{"action": "add-to-group", "group": "sudo"}})
	b.add(h(33), event.AccountModify, event.Event{User: "bob", Attrs: kv{"action": "add-to-group", "group": "staff"}})
	f := one(t, b.run(), "persistence")
	if f.Count != 1 || f.Attrs["accounts"] != "" {
		t.Fatalf("%+v", f)
	}
}

func TestCredentialsNamedOnACommandLine(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.Exec, event.Event{PID: 1, User: "alice", Exe: "/bin/cat", Cmd: "cat .aws/credentials", Attrs: kv{"cwd": "/home/bob"}})
	b.add(h(30), event.Exec, event.Event{PID: 2, User: "alice", Exe: "/bin/cat", Cmd: "cat ../bob/.ssh/id_rsa", Attrs: kv{"cwd": "/home/alice"}})
	b.add(h(30), event.Exec, event.Event{PID: 3, User: "alice", Exe: "/bin/cat", Cmd: "cat .aws/credentials"})   // no directory known
	b.add(h(30), event.Exec, event.Event{PID: 4, User: "alice", Exe: "/bin/cat", Cmd: "/etc/shadow"})            // the program's own name is not an argument
	b.add(h(30), event.Exec, event.Event{PID: 5, User: "alice", Exe: "/bin/cat", Cmd: "cat /tmp/../etc/shadow"}) // cleaned
	fs := only(b.run(), "credential-access")
	by := map[string]Finding{}
	for _, f := range fs {
		by[f.Attrs["secret"]] = f
	}
	if len(fs) != 3 || by["cloud and tool credentials"].Count != 1 || by["private SSH keys"].Count != 1 || by["password hashes"].Count != 1 {
		t.Fatalf("%d findings: %+v", len(fs), by)
	}
}

func TestCredentialConfidence(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.FileRead, event.Event{PID: 1, Exe: "/bin/cat", Path: "/etc/shadow"})
	if f := one(t, b.run(), "credential-access"); f.Confidence != 0.85 {
		t.Fatalf("%+v", f)
	}
}

func TestLogAndHistoryRemovalBothByDeleteAndByRename(t *testing.T) {
	for kind, e := range map[string]event.Event{
		"delete": {Path: "/var/log/auth.log"},
		"rename": {Path: "/var/log/auth.log", NewPath: "/tmp/a"},
	} {
		b := newTB(t)
		k := event.FileDelete
		if kind == "rename" {
			k = event.FileRename
		}
		e.PID, e.Exe, e.User = 1, "/bin/mv", "alice"
		b.add(h(30), k, e)
		f := one(t, b.run(), "defense-evasion")
		if f.Attrs["how"] != "log or history removed" {
			t.Fatalf("%s: %+v", kind, f)
		}
	}
	b := newTB(t)
	b.add(h(30), event.FileWrite, event.Event{PID: 1, Exe: "/bin/sh", Path: "/var/log/app.log"}) // writing a log is what logs are for
	none(t, b.run(), "defense-evasion")
}

func TestEachWayOfHidingBeingLogged(t *testing.T) {
	flagged := map[string]string{
		"auditctl -e 0":                           "auditing turned off",
		"auditctl -D":                             "auditing turned off",
		"systemctl stop auditd":                   "logging service stopped by command",
		"systemctl disable rsyslog":               "logging service stopped by command",
		"systemctl mask systemd-journald.service": "logging service stopped by command",
		"service rsyslog stop":                    "logging service stopped by command",
		"shred -u /var/log/syslog":                "log or history destroyed by command",
		"truncate -s 0 /var/log/auth.log":         "log or history destroyed by command",
		"rm -f /var/log/../log/auth.log":          "log or history destroyed by command",
		"unlink /home/a/.bash_history":            "log or history destroyed by command",
	}
	for cmd, how := range flagged {
		prog := firstWordOf(cmd)
		if got := hidingCommand(&event.Event{Exe: "/usr/bin/" + prog, Cmd: cmd}); got != how {
			t.Errorf("%q: %q, want %q", cmd, got, how)
		}
	}
	for _, sh := range []string{"bash", "sh", "zsh", "dash"} {
		for _, c := range []string{sh + " -c 'history -c'", sh + " -c 'unset HISTFILE'", sh + " -c 'export HISTFILE=/dev/null'", sh + " -c 'HISTSIZE=0'"} {
			if got := hidingCommand(&event.Event{Exe: "/bin/" + sh, Cmd: c}); got != "shell history turned off or cleared" {
				t.Errorf("%q: %q", c, got)
			}
		}
	}
	for _, cmd := range []string{"auditctl -e 1", "auditctl -e", "auditctl -l", "systemctl start auditd", "systemctl status rsyslog", "systemctl stop nginx", "service nginx stop",
		"rm /tmp/x", "rm var/log/x", "shred /tmp/x", "bash -c ls", "ksh -c 'history -c'"} {
		if got := hidingCommand(&event.Event{Exe: "/usr/bin/" + firstWordOf(cmd), Cmd: cmd}); got != "" {
			t.Errorf("%q: %q", cmd, got)
		}
	}
}
