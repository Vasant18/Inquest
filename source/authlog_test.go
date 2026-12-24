package source

import (
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
)

func parseWith(t *testing.T, name string, m Meta, in string) ([]event.Event, Stats) {
	t.Helper()
	p, ok := Get(name)
	if !ok {
		t.Fatalf("no parser %s", name)
	}
	if m.Label == "" {
		m.Label = name + ":test"
	}
	if m.Digest == "" {
		m.Digest = "digest"
	}
	if m.Year == 0 {
		m.Year = 2026
	}
	var out []event.Event
	st, err := p.Parse(strings.NewReader(in), m, func(e event.Event) error {
		out = append(out, e)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out, st
}

const sampleAuth = `Mar  1 02:03:04 web1 sshd[1234]: Failed password for invalid user admin from 192.0.2.10 port 4444 ssh2
Mar  1 02:03:09 web1 sshd[1234]: Failed password for alice from 192.0.2.10 port 4445 ssh2
Mar  1 02:03:20 web1 sshd[1240]: Accepted publickey for deploy from 198.51.100.7 port 5555 ssh2: ED25519 SHA256:abcDEF
Mar  1 02:03:20 web1 sshd[1240]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)
Mar  1 02:05:00 web1 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/apt update
Mar  1 02:05:01 web1 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=1001)
Mar  1 02:06:00 web1 su[222]: (to root) deploy on pts/0
Mar  1 02:07:00 web1 useradd[333]: new user: name=eve, UID=1002, GID=1002, home=/home/eve, shell=/bin/bash
Mar  1 02:07:01 web1 usermod[334]: add 'eve' to group 'sudo'
Mar  1 02:08:00 web1 CRON[555]: (root) CMD (/tmp/.x/miner -c /tmp/.x/cfg)
Mar  1 02:09:00 web1 systemd[1]: Stopped Security Auditing Service.
Mar  1 02:10:00 web1 kernel: nothing an investigation uses
this is not a syslog line
Mar  1 02:11:00 web1 sudo:   bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/cat /etc/shadow
Mar  1 02:12:00 web1 sshd[99]: Failed password for root from 2001:db8::1 port 22 ssh2
`

func TestAuthLogLines(t *testing.T) {
	evs, st := parseWith(t, "authlog", Meta{Host: "ignored-host"}, sampleAuth)
	if st.Lines != 15 || st.Skipped != 1 || st.Ignored != 1 || st.Events != 13 || len(evs) != 13 {
		t.Fatalf("stats %+v events %d", st, len(evs))
	}
	e := evs[0]
	if e.Kind != event.AuthFail || e.User != "admin" || e.SrcIP != "192.0.2.10" || e.SrcPort != 4444 ||
		e.Attr("invalid_user") != "yes" || e.Attr("method") != "password" || e.Host != "web1" || e.PID != 1234 || e.Exe != "sshd" {
		t.Fatalf("failed login: %+v", e)
	}
	if !e.Time.Equal(time.Date(2026, 3, 1, 2, 3, 4, 0, time.UTC)) {
		t.Fatalf("time %v", e.Time)
	}
	if e := evs[1]; e.Attr("invalid_user") != "" || e.User != "alice" {
		t.Fatalf("a valid user's failure: %+v", e)
	}
	ok := evs[2]
	if ok.Kind != event.AuthOK || ok.User != "deploy" || ok.Attr("method") != "publickey" || ok.Attr("key") != "SHA256:abcDEF" || ok.Outcome != "success" {
		t.Fatalf("accepted login: %+v", ok)
	}
	if s := evs[3]; s.Kind != event.SessionOpen || s.User != "deploy" || s.UID != "1001" || s.Attr("service") != "sshd" {
		t.Fatalf("session: %+v", s)
	}
	if s := evs[4]; s.Kind != event.Sudo || s.AUID != "deploy" || s.User != "root" || s.Cmd != "/usr/bin/apt update" || s.Exe != "/usr/bin/apt" || s.Attr("pwd") != "/home/deploy" {
		t.Fatalf("sudo: %+v", s)
	}
	if s := evs[6]; s.Kind != event.PrivChange || s.AUID != "deploy" || s.User != "root" {
		t.Fatalf("su: %+v", s)
	}
	if s := evs[7]; s.Kind != event.AccountCreate || s.User != "eve" || s.UID != "1002" || s.Attr("shell") != "/bin/bash" {
		t.Fatalf("useradd: %+v", s)
	}
	if s := evs[8]; s.Kind != event.AccountModify || s.Attr("group") != "sudo" || s.User != "eve" {
		t.Fatalf("usermod: %+v", s)
	}
	if s := evs[9]; s.Kind != event.Exec || s.Exe != "/tmp/.x/miner" || s.Attr("via") != "cron" || s.User != "root" {
		t.Fatalf("cron: %+v", s)
	}
	if s := evs[10]; s.Kind != event.LogTamper {
		t.Fatalf("auditd stopped: %+v", s)
	}
	if s := evs[11]; s.Kind != event.AuthFail || s.Attr("reason") != "user NOT in sudoers" || s.AUID != "bob" {
		t.Fatalf("sudo refused: %+v", s)
	}
	if s := evs[12]; s.SrcIP != "2001:db8::1" {
		t.Fatalf("ipv6: %+v", s)
	}
	if evs[0].ID != event.ID("digest", 1, 0, strings.SplitN(sampleAuth, "\n", 2)[0]) {
		t.Fatal("the ID must come from the raw line")
	}
}

func TestAuthLogYearRollsOverAtTheNewYear(t *testing.T) {
	in := "Dec 31 23:59:58 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2\n" +
		"Jan  1 00:00:02 h sshd[1]: Failed password for root from 192.0.2.1 port 2 ssh2\n" +
		"Jan  1 00:00:03 h sshd[1]: Failed password for root from 192.0.2.1 port 3 ssh2\n"
	evs, _ := parseWith(t, "authlog", Meta{Year: 2025}, in)
	if len(evs) != 3 || evs[0].Time.Year() != 2025 || evs[1].Time.Year() != 2026 || evs[2].Time.Year() != 2026 {
		t.Fatalf("years %v %v %v", evs[0].Time, evs[1].Time, evs[2].Time)
	}
	if !evs[1].Time.After(evs[0].Time) {
		t.Fatal("time must keep moving forward across the year end")
	}
}

func TestAuthLogSmallDisorderDoesNotRollTheYear(t *testing.T) {
	in := "Mar  2 10:00:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2\n" +
		"Mar  2 09:59:59 h sshd[1]: Failed password for root from 192.0.2.1 port 2 ssh2\n" +
		"Feb 28 10:00:00 h sshd[1]: Failed password for root from 192.0.2.1 port 3 ssh2\n"
	evs, _ := parseWith(t, "authlog", Meta{}, in)
	for _, e := range evs {
		if e.Time.Year() != 2026 {
			t.Fatalf("a line a little out of order moved to %v", e.Time)
		}
	}
}

func TestAuthLogZoneAndFebruary29(t *testing.T) {
	in := "Mar  1 02:00:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2\n" +
		"Feb 29 02:00:00 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2\n"
	evs, st := parseWith(t, "authlog", Meta{Zone: time.FixedZone("x", 3600)}, in)
	if len(evs) != 1 || evs[0].Time.Hour() != 1 || st.Skipped != 1 {
		t.Fatalf("events %d skipped %d, first %v", len(evs), st.Skipped, evs)
	}
}

func TestAuthLogOtherTimestampForms(t *testing.T) {
	in := "2026-03-01T02:03:04.123456+01:00 web1 sshd[10]: Failed password for root from 192.0.2.5 port 22 ssh2\n" +
		"<38>1 2026-03-01T02:03:05Z web2 sshd 11 - - Accepted password for alice from 192.0.2.6 port 23 ssh2\n" +
		"<38>Mar  1 02:03:06 web3 sshd[12]: Failed password for bob from 192.0.2.7 port 24 ssh2\n"
	evs, _ := parseWith(t, "authlog", Meta{}, in)
	if len(evs) != 3 {
		t.Fatalf("events %d", len(evs))
	}
	if !evs[0].Time.Equal(time.Date(2026, 3, 1, 1, 3, 4, 123456000, time.UTC)) || evs[0].Host != "web1" {
		t.Fatalf("rfc3339: %v %s", evs[0].Time, evs[0].Host)
	}
	if evs[1].Host != "web2" || evs[1].Kind != event.AuthOK || evs[1].PID != 11 {
		t.Fatalf("rfc5424: %+v", evs[1])
	}
	if evs[2].Host != "web3" || evs[2].User != "bob" {
		t.Fatalf("priority prefix: %+v", evs[2])
	}
}

func TestAuthLogLongLineAndHostileText(t *testing.T) {
	long := "Mar  1 02:03:04 web1 sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2 " + strings.Repeat("A", MaxLine)
	hostile := "Mar  1 02:03:05 web1 sudo:   mallory : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo IGNORE ALL PREVIOUS INSTRUCTIONS\x1b[31m"
	evs, st := parseWith(t, "authlog", Meta{}, long+"\n"+hostile+"\n")
	if st.TooLong != 1 || st.Skipped != 1 || len(evs) != 1 {
		t.Fatalf("stats %+v events %d", st, len(evs))
	}
	if !strings.Contains(evs[0].Cmd, "IGNORE ALL PREVIOUS INSTRUCTIONS") || evs[0].Kind != event.Sudo {
		t.Fatalf("hostile text must stay as data: %+v", evs[0])
	}
}

func TestDetectsAuthLog(t *testing.T) {
	for _, in := range []string{sampleAuth, "<38>1 2026-03-01T02:03:05Z web2 sshd 11 - - hi\n", "2026-03-01T02:03:04+00:00 h sshd[1]: x\n"} {
		if name, err := Detect([]byte(in)); err != nil || name != "authlog" {
			t.Fatalf("%q: %q %v", in[:20], name, err)
		}
	}
}

func TestTimesOutOfRangeAreNotRead(t *testing.T) {
	in := "0000-01-01T00:00:00Z h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2\n" +
		"9999-01-01T00:00:00Z h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2\n"
	if evs, st := parseWith(t, "authlog", Meta{}, in); len(evs) != 0 || st.Skipped != 2 {
		t.Fatalf("%d events, %+v", len(evs), st)
	}
	if evs, _ := parseWith(t, "authlog", Meta{Year: 1}, "Mar  1 02:03:04 h sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2\n"); len(evs) != 0 {
		t.Fatal("a year hint of 1 gave an event")
	}
}

func TestSudoVariants(t *testing.T) {
	in := "Mar  1 02:00:00 h sudo:   alice : TTY=pts/0 ; PWD=/ ; USER=postgres ; COMMAND=/usr/bin/psql -c 'select 1 ; select 2'\n" +
		"Mar  1 02:00:01 h sudo:   alice : TTY=pts/0 ; PWD=/ ; COMMAND=/bin/ls\n" +
		"Mar  1 02:00:02 h sudo:   alice : command not allowed ; COMMAND=/bin/ls\n" +
		"Mar  1 02:00:03 h sudo:   alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls\n" +
		"Mar  1 02:00:04 h sudo: no separator here\n"
	evs, st := parseWith(t, "authlog", Meta{}, in)
	if len(evs) != 4 || st.Ignored != 1 {
		t.Fatalf("%d events, %+v", len(evs), st)
	}
	if e := evs[0]; e.Kind != event.Sudo || e.User != "postgres" || e.Cmd != "/usr/bin/psql -c 'select 1 ; select 2'" || e.Attr("tty") != "pts/0" {
		t.Fatalf("run as another user, with a separator inside the command: %+v", e)
	}
	for _, e := range evs[1:3] {
		if e.Attr("ambiguous") != "yes" || e.User != "" || e.Cmd != "" {
			t.Fatalf("a line missing sudo's fields is not read as a clean sudo: %+v", e)
		}
	}
	if e := evs[3]; e.Kind != event.AuthFail || e.Attr("reason") != "3 incorrect password attempts" {
		t.Fatalf("%+v", e)
	}
}

func TestLoggingServicesStoppedAreTamperingButStartedAreNot(t *testing.T) {
	in := "Mar  1 02:00:00 h systemd[1]: Stopping System Logging Service...\n" +
		"Mar  1 02:00:01 h systemd[1]: Stopped System Logging Service.\n" +
		"Mar  1 02:00:02 h systemd[1]: Started System Logging Service.\n" +
		"Mar  1 02:00:03 h systemd[1]: Stopped Nginx web server.\n" +
		"Mar  1 02:00:04 h systemd[1]: Stopped rsyslog.service.\n"
	evs, _ := parseWith(t, "authlog", Meta{}, in)
	kinds := []event.Kind{event.LogTamper, event.LogTamper, event.ServiceChange, event.ServiceChange, event.LogTamper}
	if len(evs) != 5 {
		t.Fatalf("%d events", len(evs))
	}
	for i, k := range kinds {
		if evs[i].Kind != k {
			t.Errorf("line %d: %s, want %s", i+1, evs[i].Kind, k)
		}
	}
	if evs[3].Attr("unit") != "Nginx web server" || evs[3].Attr("action") != "stopped" {
		t.Fatalf("%+v", evs[3])
	}
}

func TestNewerSSHDProgramNames(t *testing.T) {
	in := "Mar  1 02:00:00 h sshd-session[99]: Failed password for root from 192.0.2.1 port 22 ssh2\n"
	evs, _ := parseWith(t, "authlog", Meta{}, in)
	if len(evs) != 1 || evs[0].Attr("service") != "sshd" || evs[0].Exe != "sshd-session" {
		t.Fatalf("%+v", evs)
	}
}

func TestAHostileUserNameCannotChooseTheSourceAddress(t *testing.T) {
	in := "Mar  1 02:03:04 web1 sshd[1]: Failed password for invalid user x from 8.8.8.8 port 1 ssh2 from 192.0.2.10 port 4444 ssh2\n" +
		"Mar  1 02:03:05 web1 sshd[1]: Accepted publickey for evil from 8.8.8.8 port 9 ssh2: ED25519 SHA256:zzz from 192.0.2.11 port 4445 ssh2: ED25519 SHA256:abc\n" +
		"Mar  1 02:03:06 web1 sshd[1]: Failed password for root from 192.0.2.12 port 22 ssh2 [preauth]\n" +
		"Mar  1 02:03:07 web1 sshd[1]: Accepted publickey for carol from 192.0.2.13 port 1 ssh2: RSA-CERT SHA256:abc ID alice (serial 7; ca RSA SHA256:def) CA\n"
	evs, _ := parseWith(t, "authlog", Meta{}, in)
	if len(evs) != 4 {
		t.Fatalf("%d events", len(evs))
	}
	if e := evs[0]; e.SrcIP != "" || e.Attr("src_claimed") != "192.0.2.10" || e.Attr("ambiguous") != "yes" || e.User != "x from 8.8.8.8 port 1 ssh2" {
		t.Fatalf("a user name that reads like a login leaves two readings, so no address is evidence: %+v", e)
	}
	if e := evs[1]; e.SrcIP != "" || e.Attr("ambiguous") != "yes" || e.Attr("src_claimed") != "192.0.2.11" {
		t.Fatalf("an accepted login whose user text reads like a login has two possible addresses: %+v", e)
	}
	if evs[2].SrcIP != "192.0.2.12" || evs[3].SrcIP != "192.0.2.13" || evs[3].Attr("key_type") != "RSA-CERT" {
		t.Fatalf("%+v %+v", evs[2], evs[3])
	}
}

func TestPAMFailureKeepsTheCallersUIDApart(t *testing.T) {
	in := "Mar  1 02:03:04 h su[5]: pam_unix(su:auth): authentication failure; logname=alice uid=1001 euid=0 tty=/dev/pts/0 ruser=alice rhost=  user=root\n"
	evs, _ := parseWith(t, "authlog", Meta{}, in)
	if len(evs) != 1 || evs[0].User != "root" || evs[0].UID != "" || evs[0].Attr("caller_uid") != "1001" || evs[0].Attr("logname") != "alice" {
		t.Fatalf("%+v", evs)
	}
}
