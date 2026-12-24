package source

import (
	"strings"
	"testing"

	"github.com/Vasant18/inquest/event"
)

func authOne(t *testing.T, line string) event.Event {
	t.Helper()
	evs, st := parseWith(t, "authlog", Meta{}, "Mar  1 02:03:04 web1 "+line+"\n")
	if len(evs) != 1 {
		t.Fatalf("want 1 event, got %d (%+v)", len(evs), st)
	}
	return evs[0]
}

func TestSudoLinesThatCanBeReadTwoWaysAreMarkedNotTrusted(t *testing.T) {
	for name, line := range map[string]string{
		"a directory that ends the line early": "sudo:   alice : TTY=pts/0 ; PWD=/tmp/a ; USER=root ; COMMAND=/bin/true ; USER=postgres ; COMMAND=/bin/id",
		"a command with a USER= inside":        "sudo:   bob : TTY=pts/1 ; PWD=/ ; USER=nobody ; COMMAND=/bin/echo x ; USER=root",
		"a command with a TTY= inside":         "sudo:   bob : TTY=pts/1 ; PWD=/ ; USER=nobody ; COMMAND=/bin/echo x ; TTY=pts/9",
		"a command with a PWD= inside":         "sudo:   bob : TTY=pts/1 ; PWD=/ ; USER=nobody ; COMMAND=/bin/echo ; PWD=/etc",
		"a missing field":                      "sudo:   bob : TTY=pts/1 ; USER=root ; COMMAND=/bin/id",
	} {
		t.Run(name, func(t *testing.T) {
			e := authOne(t, line)
			if e.Attr("ambiguous") != "yes" || e.User != "" || e.Cmd != "" || e.Outcome != "" || e.AUID == "" || e.Kind != event.Sudo {
				t.Fatalf("a line with two readings must not be taken as clean: %+v", e)
			}
		})
	}
}

func TestSudoTextInsideAFieldCannotForgeAFailure(t *testing.T) {
	e := authOne(t, "sudo:   alice : TTY=pts/0 ; PWD=/x ; user NOT in sudoers ; USER=root ; COMMAND=/bin/ls")
	if e.Kind != event.Sudo || e.Attr("reason") != "" || e.Attr("pwd") != "/x ; user NOT in sudoers" || e.User != "root" || e.Attr("ambiguous") != "" {
		t.Fatalf("%+v", e)
	}
}

func TestSudoCleanLines(t *testing.T) {
	e := authOne(t, "sudo:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; ENV=LD_PRELOAD=/tmp/x.so ; COMMAND=/bin/ls -l")
	if e.Kind != event.Sudo || e.Attr("env") != "LD_PRELOAD=/tmp/x.so" || e.Cmd != "/bin/ls -l" || e.User != "root" {
		t.Fatalf("%+v", e)
	}
	e = authOne(t, "sudo:   alice : user NOT in sudoers ; command not allowed ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls")
	if e.Kind != event.AuthFail || e.Attr("reason") != "user NOT in sudoers ; command not allowed" {
		t.Fatalf("%+v", e)
	}
	e = authOne(t, "sudo:   alice : TTY=unknown ; PWD=/my dir/with spaces ; USER=root ; COMMAND=/bin/ls")
	if e.Attr("pwd") != "/my dir/with spaces" || e.Attr("tty") != "unknown" {
		t.Fatalf("%+v", e)
	}
}

func TestPAMAuthFailureFieldsCannotBeReplacedByTheUserName(t *testing.T) {
	e := authOne(t, "sshd[7]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.10  user=a logname=x uid=1 euid=1 tty=t ruser=r rhost=8.8.8.8")
	if e.SrcIP != "192.0.2.10" || e.Attr("caller_uid") != "0" || e.Attr("tty") != "ssh" || e.User != "a logname=x uid=1 euid=1 tty=t ruser=r rhost=8.8.8.8" {
		t.Fatalf("%+v", e)
	}
	// With no user= at all the line still reads.
	e = authOne(t, "sshd[7]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.10")
	if e.SrcIP != "192.0.2.10" || e.User != "" {
		t.Fatalf("%+v", e)
	}
}

func TestSSHLinesWithFieldsInsideTheirFreeText(t *testing.T) {
	// A user name can look like the rest of the line. The last address is probably the real one,
	// but it is only a claim: a line shaped like this is a sign of forgery.
	e := authOne(t, "sshd[1]: Failed password for invalid user x from 8.8.8.8 port 1 ssh2 from 192.0.2.10 port 4444 ssh2")
	if e.SrcIP != "" || e.Attr("src_claimed") != "192.0.2.10" || e.User != "x from 8.8.8.8 port 1 ssh2" || e.Attr("odd_user") != "yes" || e.Attr("ambiguous") != "yes" {
		t.Fatalf("%+v", e)
	}
	// Text after the key fingerprint (a certificate's ID) can look like a login: the address cannot be told.
	e = authOne(t, "sshd[1]: Accepted publickey for alice from 192.0.2.13 port 1 ssh2: RSA-CERT SHA256:abc ID x from 203.0.113.9 port 22 ssh2: ED25519 SHA256:zzz")
	if e.Attr("ambiguous") != "yes" || e.SrcIP != "" {
		t.Fatalf("an address that cannot be told must not be trusted: %+v", e)
	}
	// A plain certificate login is fine.
	e = authOne(t, "sshd[1]: Accepted publickey for carol from 192.0.2.13 port 1 ssh2: RSA-CERT SHA256:abc ID alice (serial 7; ca RSA SHA256:def) CA")
	if e.SrcIP != "192.0.2.13" || e.Attr("ambiguous") != "" {
		t.Fatalf("%+v", e)
	}
	e = authOne(t, "sshd[1]: error: PAM: Authentication failure for illegal user a from 8.8.8.8 from 192.0.2.10")
	if e.SrcIP != "" || e.Attr("src_claimed") != "192.0.2.10" || e.User != "a from 8.8.8.8" || e.Attr("odd_user") != "yes" || e.Attr("ambiguous") != "yes" {
		t.Fatalf("%+v", e)
	}
	e = authOne(t, "sshd[1]: Failed password for root from 192.0.2.12 port 22 ssh2 [preauth]")
	if e.SrcIP != "192.0.2.12" {
		t.Fatalf("%+v", e)
	}
}

func TestAuditPathsAreCleaned(t *testing.T) {
	read := func(name, cwd string) event.Event {
		in := sys(200, `arch=c000003e syscall=2 success=yes a0=0 a1=0`) + "\n"
		if cwd != "" {
			in += rec("CWD", 200, `cwd="`+cwd+`"`) + "\n"
		}
		return one(t, in+rec("PATH", 200, `item=0 name="`+name+`" nametype=NORMAL`))
	}
	if e := read("/tmp/../etc/shadow", ""); e.Path != "/etc/shadow" {
		t.Fatalf("%q", e.Path)
	}
	if e := read("/etc//./passwd", ""); e.Path != "/etc/passwd" {
		t.Fatalf("%q", e.Path)
	}
	if e := read("../../../etc/shadow", "/home/a/b"); e.Path != "/etc/shadow" || e.Attr("path_unresolved") != "" {
		t.Fatalf("%+v", e)
	}
	if e := read("secret", ""); e.Path != "secret" || e.Attr("path_unresolved") != "yes" {
		t.Fatalf("a relative path with no working directory is left unresolved: %+v", e)
	}
}

func TestAuditPathsRelativeToADirectoryDescriptor(t *testing.T) {
	open := func(dirfd, parent string) event.Event {
		in := sys(210, `arch=c000003e syscall=257 success=yes a0=`+dirfd+` a1=1 a2=0`) + "\n" +
			rec("CWD", 210, `cwd="/home/alice"`) + "\n"
		if parent != "" {
			in += rec("PATH", 210, `item=0 name="`+parent+`" nametype=PARENT`) + "\n"
		}
		return one(t, in+rec("PATH", 210, `item=1 name="shadow" nametype=NORMAL`))
	}
	for _, fdcwd := range []string{"ffffff9c", "ffffffffffffff9c"} {
		if e := open(fdcwd, ""); e.Path != "/home/alice/shadow" || e.Attr("path_unresolved") != "" {
			t.Fatalf("AT_FDCWD %s: %+v", fdcwd, e)
		}
	}
	if e := open("5", ""); e.Path != "shadow" || e.Attr("path_unresolved") != "yes" || e.Attr("path_relative_to_fd") != "yes" {
		t.Fatalf("a name relative to some other descriptor must not be joined with the working directory: %+v", e)
	}
	if e := open("5", "/etc/"); e.Path != "/etc/shadow" || e.Attr("path_unresolved") != "" {
		t.Fatalf("the parent record names the directory: %+v", e)
	}
	if e := open("5", "relative/dir"); e.Path != "shadow" || e.Attr("path_unresolved") != "yes" {
		t.Fatalf("a parent that is not absolute does not help: %+v", e)
	}
	del := one(t, sys(211, `arch=c000003e syscall=263 success=yes a0=7`)+"\n"+rec("CWD", 211, `cwd="/srv"`)+"\n"+rec("PATH", 211, `item=0 name="auth.log" nametype=DELETE`))
	if del.Path != "auth.log" || del.Attr("path_relative_to_fd") != "yes" {
		t.Fatalf("%+v", del)
	}
	chm := one(t, sys(212, `arch=c000003e syscall=268 success=yes a0=7 a1=1 a2=1ed`)+"\n"+rec("CWD", 212, `cwd="/srv"`)+"\n"+rec("PATH", 212, `item=0 name="x" nametype=NORMAL`))
	if chm.Path != "x" || chm.Attr("path_relative_to_fd") != "yes" {
		t.Fatalf("%+v", chm)
	}
	ren := one(t, sys(213, `arch=c000003e syscall=316 success=yes a0=ffffff9c a1=1 a2=9 a3=1`)+"\n"+
		rec("CWD", 213, `cwd="/cwd"`)+"\n"+
		rec("PATH", 213, `item=0 name="/srv/" nametype=PARENT`)+"\n"+
		rec("PATH", 213, `item=1 name="/var/spool/" nametype=PARENT`)+"\n"+
		rec("PATH", 213, `item=2 name="a" nametype=DELETE`)+"\n"+
		rec("PATH", 213, `item=3 name="b" nametype=CREATE`))
	if ren.Path != "/cwd/a" || ren.NewPath != "/var/spool/b" || ren.Attr("path_unresolved") != "" {
		t.Fatalf("each side of a rename uses its own directory descriptor and parent: %+v", ren)
	}
}

func TestAuditRecordsOfDifferentHostsDoNotMerge(t *testing.T) {
	a := "node=hostA "
	b := "node=hostB "
	in := strings.Join([]string{
		a + sys(7, `arch=c000003e syscall=87 success=yes`),
		b + sys(7, `arch=c000003e syscall=87 success=yes`),
		a + rec("PATH", 7, `item=0 name="/tmp/from-a" nametype=DELETE`),
		b + rec("PATH", 7, `item=0 name="/tmp/from-b" nametype=DELETE`),
		a + rec("EOE", 7, ""),
		b + rec("EOE", 7, ""),
	}, "\n")
	evs, st := parseWith(t, "auditd", Meta{}, in)
	if len(evs) != 2 || st.Events != 2 {
		t.Fatalf("%d events, %+v", len(evs), st)
	}
	got := map[string]string{evs[0].Host: evs[0].Path, evs[1].Host: evs[1].Path}
	if got["hostA"] != "/tmp/from-a" || got["hostB"] != "/tmp/from-b" {
		t.Fatalf("records of two hosts were mixed: %v", got)
	}
}

func TestSudoLookalikesWithAnInvalidUserAreNotSudoLines(t *testing.T) {
	evs, st := parseWith(t, "authlog", Meta{}, "Mar  1 02:00:00 h sudo:   not a user : TTY=pts/0 ; COMMAND=x\nMar  1 02:00:01 h sudo:   : TTY=pts/0 ; COMMAND=x\n")
	if len(evs) != 0 || st.Ignored != 2 {
		t.Fatalf("%d events, %+v", len(evs), st)
	}
}

func TestSudoLinesWithRepeatedEnvOrPlainText(t *testing.T) {
	e := authOne(t, "sudo:   alice : TTY=pts/0 ; PWD=/ ; USER=root ; ENV=A=1 ; COMMAND=/bin/echo ; ENV=B=2")
	if e.Attr("ambiguous") != "yes" || e.Cmd != "" {
		t.Fatalf("%+v", e)
	}
	if evs, _ := parseWith(t, "authlog", Meta{}, "Mar  1 02:03:04 h sudo:   alice : just some text\n"); len(evs) != 0 {
		t.Fatalf("text that is not a sudo command line was read as one: %+v", evs)
	}
}

func TestACertificateIDThatReadsLikeALoginIsNotTrusted(t *testing.T) {
	e := authOne(t, "sshd[1]: Accepted publickey for carol from 192.0.2.13 port 1 ssh2: RSA-CERT SHA256:abc ID x from 203.0.113.9 port 22 more text")
	if e.Attr("ambiguous") != "yes" || e.SrcIP != "" {
		t.Fatalf("%+v", e)
	}
}

func TestRenameRelativeToTwoDescriptors(t *testing.T) {
	ren := one(t, sys(214, `arch=c000003e syscall=316 success=yes a0=7 a1=1 a2=9 a3=1`)+"\n"+
		rec("CWD", 214, `cwd="/cwd"`)+"\n"+
		rec("PATH", 214, `item=0 name="/srv/" nametype=PARENT`)+"\n"+
		rec("PATH", 214, `item=1 name="/var/spool/" nametype=PARENT`)+"\n"+
		rec("PATH", 214, `item=2 name="a" nametype=DELETE`)+"\n"+
		rec("PATH", 214, `item=3 name="b" nametype=CREATE`))
	if ren.Path != "/srv/a" || ren.NewPath != "/var/spool/b" {
		t.Fatalf("%+v", ren)
	}
}

// Every line here puts text a hostile user chose in front of, or behind, the
// fields the parser trusts. The forged value must never come out as evidence.
func TestFreeTextCannotForgeTrustedFields(t *testing.T) {
	const forged = "203.0.113.9"
	cases := []struct {
		name  string
		line  string
		check func(t *testing.T, evs []event.Event)
	}{
		{"failed publickey, user stuffed with a whole login", "sshd[1]: Failed publickey for invalid user x from 203.0.113.9 port 22 ssh2: ED25519 SHA256:abc from 192.0.2.10 port 4444 ssh2: ED25519 SHA256:real", notEvidence},
		{"failed password, user stuffed with an address", "sshd[1]: Failed password for invalid user x from 203.0.113.9 port 22 ssh2 from 192.0.2.10 port 4444 ssh2", notEvidence},
		{"failed password, user stuffed with the address only", "sshd[1]: Failed password for x from 203.0.113.9 port 22 from 192.0.2.10 port 4444 ssh2", notEvidence},
		{"accepted password, user stuffed", "sshd[1]: Accepted password for x from 203.0.113.9 port 22 ssh2 from 192.0.2.10 port 4444 ssh2", notEvidence},
		{"failed, certificate ID stuffed after the fingerprint", "sshd[1]: Failed publickey for root from 192.0.2.10 port 4444 ssh2: RSA-CERT SHA256:abc ID x from 203.0.113.9 port 22 ssh2: RSA SHA256:def", notEvidence},
		{"failed, text after the fingerprint that does not end the line", "sshd[1]: Failed publickey for root from 192.0.2.10 port 4444 ssh2: RSA-CERT SHA256:abc ID x from 203.0.113.9 port 22 and more", notEvidence},
		{"user text that reads like a login but with no numeric port", "sshd[1]: Failed password for x from 203.0.113.9 port zz from 192.0.2.10 port 4444 ssh2", notEvidence},
		{"certificate ID that reads like a login but with no numeric port", "sshd[1]: Failed publickey for root from 192.0.2.10 port 4444 ssh2: RSA-CERT SHA256:abc ID x from 203.0.113.9 port zz", notEvidence},
		{"PAM error, user stuffed with an address", "sshd[1]: error: PAM: Authentication failure for illegal user a from 203.0.113.9 from 192.0.2.10", notEvidence},
		{"PAM failure, user= stuffed with the fields before it", "sshd[1]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.10  user=a logname=x uid=1 euid=1 tty=t ruser=r rhost=203.0.113.9", func(t *testing.T, evs []event.Event) {
			if len(evs) != 1 || evs[0].SrcIP != "192.0.2.10" || evs[0].Attr("caller_uid") != "0" {
				t.Fatalf("%+v", evs)
			}
		}},
		{"su, a second login after the first", "su[1]: (to root) alice on pts/0 (to root) mallory on pts/9", func(t *testing.T, evs []event.Event) {
			if len(evs) != 1 || evs[0].AUID != "alice" || evs[0].User != "root" || evs[0].Attr("tty") != "pts/0" {
				t.Fatalf("%+v", evs)
			}
		}},
		{"su failure, a second user after the first", "su[1]: FAILED su for root by alice FAILED su for root by mallory", func(t *testing.T, evs []event.Event) {
			if len(evs) != 1 || evs[0].AUID != "alice" {
				t.Fatalf("%+v", evs)
			}
		}},
		{"session, user and uid mixed into a name", "sshd[1]: pam_unix(sshd:session): session opened for user a by (uid=0) b(uid=1)", noEvent},
		{"session, a name that carries a uid", "sshd[1]: pam_unix(sshd:session): session opened for user a(uid=0) by (uid=0) extra", noEvent},
		{"cron, a command that contains the end of a cron line", "CRON[1]: (alice) CMD (echo x) CMD (rm -rf /)", func(t *testing.T, evs []event.Event) {
			if len(evs) != 1 || evs[0].User != "alice" || evs[0].Exe != "echo" {
				t.Fatalf("%+v", evs)
			}
		}},
		{"useradd, a name that carries more fields", "useradd[1]: new user: name=a UID=0, UID=1001, GID=1001, home=/h, shell=/bin/sh", func(t *testing.T, evs []event.Event) {
			for _, e := range evs {
				if e.UID == "0" {
					t.Fatalf("a uid came out of the name: %+v", e)
				}
			}
		}},
		{"lines about failed or closed connections are not read at all", "sshd[1]: Connection closed by invalid user x 203.0.113.9 port 22 from 192.0.2.10 port 4444 [preauth]", noEvent},
		{"disconnected", "sshd[1]: Disconnected from user x 203.0.113.9 port 22", noEvent},
		{"invalid user", "sshd[1]: Invalid user x from 203.0.113.9 port 22", noEvent},
		{"reset", "sshd[1]: Connection reset by authenticating user x 203.0.113.9 port 22 [preauth]", noEvent},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			evs, _ := parseWith(t, "authlog", Meta{}, "Mar  1 02:03:04 web1 "+c.line+"\n")
			for _, e := range evs {
				if e.SrcIP == forged && e.Attr("ambiguous") != "yes" {
					t.Fatalf("the forged address %s is evidence: %+v", forged, e)
				}
			}
			c.check(t, evs)
		})
	}
}

// notEvidence: the line is marked ambiguous, no address is taken from it, and
// the one that was read is only a claim.
func notEvidence(t *testing.T, evs []event.Event) {
	t.Helper()
	if len(evs) != 1 {
		t.Fatalf("%d events", len(evs))
	}
	e := evs[0]
	if e.Attr("ambiguous") != "yes" || e.SrcIP != "" || e.SrcPort != 0 {
		t.Fatalf("a login line with two possible addresses must not give one: %+v", e)
	}
	if e.Kind != event.AuthFail && e.Kind != event.AuthOK {
		t.Fatalf("it is still a login event: %+v", e)
	}
}

func noEvent(t *testing.T, evs []event.Event) {
	t.Helper()
	if len(evs) != 0 {
		t.Fatalf("a line that cannot be read in only one way gave %+v", evs)
	}
}

func TestAUserTextWithFromButNoPortIsStillOneReading(t *testing.T) {
	e := authOne(t, "sshd[1]: Failed password for joe from sales from 192.0.2.10 port 4444 ssh2")
	if e.SrcIP != "192.0.2.10" || e.User != "joe from sales" || e.Attr("ambiguous") != "" || e.Attr("odd_user") != "" {
		t.Fatalf("%+v", e)
	}
}
