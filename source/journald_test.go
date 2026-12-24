package source

import (
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
)

const sampleJournal = `{"__REALTIME_TIMESTAMP":"1772330584123456","_HOSTNAME":"web1","_PID":"1234","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Failed password for alice from 192.0.2.10 port 4445 ssh2"}
{"__REALTIME_TIMESTAMP":"1772330600000000","_HOSTNAME":"web1","_PID":"1240","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted password for alice from 192.0.2.10 port 4446 ssh2"}
{"__REALTIME_TIMESTAMP":"1772330610000000","_HOSTNAME":"web1","_PID":"1","SYSLOG_IDENTIFIER":"systemd","MESSAGE":"Stopped Journal Service."}
{"__REALTIME_TIMESTAMP":"1772330620000000","_HOSTNAME":"web1","_PID":"7","_COMM":"sudo","MESSAGE":"   alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/id"}
{"__REALTIME_TIMESTAMP":"1772330630000000","_HOSTNAME":"web1","SYSLOG_IDENTIFIER":"sshd","MESSAGE":[70,97,105,108,101,100,32,112,97,115,115,119,111,114,100,32,102,111,114,32,98,111,98,32,102,114,111,109,32,49,57,56,46,53,49,46,49,48,48,46,49,32,112,111,114,116,32,49,32,115,115,104,50]}
{"__REALTIME_TIMESTAMP":"1772330640000000","_HOSTNAME":"web1","SYSLOG_IDENTIFIER":"kernel","MESSAGE":"unrelated"}
{"_HOSTNAME":"web1","MESSAGE":"no timestamp"}
not json
`

func TestJournaldLines(t *testing.T) {
	evs, st := parseWith(t, "journald", Meta{}, sampleJournal)
	if st.Lines != 8 || st.Skipped != 2 || st.Ignored != 1 || len(evs) != 5 {
		t.Fatalf("stats %+v events %d", st, len(evs))
	}
	if e := evs[0]; e.Kind != event.AuthFail || e.User != "alice" || e.Host != "web1" || e.PID != 1234 ||
		!e.Time.Equal(time.Unix(1772330584, 123456000).UTC()) {
		t.Fatalf("%+v", e)
	}
	if evs[1].Kind != event.AuthOK || evs[2].Kind != event.LogTamper {
		t.Fatalf("%+v %+v", evs[1], evs[2])
	}
	if e := evs[3]; e.Kind != event.Sudo || e.AUID != "alice" || e.Cmd != "/bin/id" {
		t.Fatalf("a program named only by _COMM: %+v", e)
	}
	if e := evs[4]; e.Kind != event.AuthFail || e.User != "bob" || e.SrcIP != "198.51.100.1" {
		t.Fatalf("a message given as bytes: %+v", e)
	}
}

func TestJournaldBadByteArray(t *testing.T) {
	// 326 is 70 ('F') plus 256: a value outside a byte must not be taken for one.
	msg := "[326,97,105,108,101,100,32,112,97,115,115,119,111,114,100,32,102,111,114,32,98,111,98,32,102,114,111,109,32,49,57,56,46,53,49,46,49,48,48,46,49,32,112,111,114,116,32,49,32,115,115,104,50]"
	in := `{"__REALTIME_TIMESTAMP":"1772330584000000","SYSLOG_IDENTIFIER":"sshd","MESSAGE":` + msg + "}\n"
	evs, st := parseWith(t, "journald", Meta{}, in)
	if len(evs) != 0 || st.Ignored != 1 {
		t.Fatalf("%d events, %+v", len(evs), st)
	}
}

func TestDetectsJournald(t *testing.T) {
	if name, err := Detect([]byte(sampleJournal)); err != nil || name != "journald" {
		t.Fatalf("%q %v", name, err)
	}
	_ = strings.TrimSpace
}
