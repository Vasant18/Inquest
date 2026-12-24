package incident

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
)

func bruteLogin(b *tb, host, ip, user string, at time.Duration, pid int, ses string) {
	for i := 0; i < 12; i++ {
		b.add(at+time.Duration(i)*s(10), event.AuthFail, event.Event{Host: host, User: "root", SrcIP: ip})
	}
	attrs := kv{}
	if ses != "" {
		attrs["ses"] = ses
	}
	b.add(at+m(4), event.AuthOK, event.Event{Host: host, User: user, SrcIP: ip, PID: pid, Attrs: attrs})
	b.add(at+m(4)+s(1), event.SessionOpen, event.Event{Host: host, User: user, SrcIP: ip, PID: pid, Attrs: attrs})
}

func hasProc(ps []string, host string, pid int) bool {
	return slices.ContainsFunc(ps, func(id string) bool { return strings.HasPrefix(id, fmt.Sprintf("process:%s:%d:", host, pid)) })
}

func TestALoginWithNothingRunIsStillASessionAndAUser(t *testing.T) {
	b := newTB(t)
	baseline(b)
	bruteLogin(b, "web1", "198.51.100.7", "root", h(30), 77, "9")
	p := b.result().Incidents[0].Principals
	if !slices.Contains(p.Users, "user:root@web1") || !slices.Contains(p.Sessions, "session:web1:9") || len(p.Processes) != 0 {
		t.Fatalf("%+v", p)
	}
}

func TestChildrenOfWhatTheAttackerRanAreTheirsToo(t *testing.T) {
	b := newTB(t)
	baseline(b)
	intrusion(b)
	// The miner starts a helper, which starts another; none of them is in a finding.
	b.add(h(30)+m(9), event.Exec, event.Event{PID: 1304, PPID: 1303, UID: "1001", AUID: "1001", Exe: "/usr/bin/helper", Cmd: "helper", Attrs: kv{"euid": "1001"}})
	b.add(h(30)+m(9)+s(1), event.Exec, event.Event{PID: 1305, PPID: 1304, UID: "1001", Exe: "/usr/bin/helper2", Cmd: "helper2", Attrs: kv{"euid": "1001"}})
	b.add(h(30)+m(9), event.Exec, event.Event{PID: 2000, PPID: 1, UID: "1001", Exe: "/usr/bin/unrelated", Cmd: "unrelated", Attrs: kv{"euid": "1001"}})
	p := b.result().Incidents[0].Principals
	if !hasProc(p.Processes, "web1", 1304) || !hasProc(p.Processes, "web1", 1305) || hasProc(p.Processes, "web1", 2000) {
		t.Fatalf("%v", p.Processes)
	}
}

func TestSudoHandsTheAttackerTheRootAccount(t *testing.T) {
	b := newTB(t)
	baseline(b)
	bruteLogin(b, "web1", "198.51.100.7", "deploy", h(30), 77, "9")
	b.add(h(30)+m(10), event.Sudo, event.Event{AUID: "deploy", User: "root", Cmd: "/bin/bash", Outcome: "success", Attrs: kv{"ses": "9"}})
	p := b.result().Incidents[0].Principals
	if !slices.Contains(p.Users, "user:root@web1") {
		t.Fatalf("%v", p.Users)
	}
}

func TestAHopTheCompromisedUserMadeBeforeTheOnsetIsNotTheAttackers(t *testing.T) {
	b := newTB(t)
	baseline(b)
	b.add(h(5), event.PrivChange, event.Event{AUID: "deploy", User: "dbadmin", Outcome: "success"}) // an ordinary su, long before
	bruteLogin(b, "web1", "198.51.100.7", "deploy", h(30), 77, "9")
	b.add(h(30)+m(10), event.Sudo, event.Event{AUID: "deploy", User: "root", Cmd: "/bin/bash", Outcome: "success", Attrs: kv{"ses": "9"}})
	p := b.result().Incidents[0].Principals
	if slices.Contains(p.Users, "user:dbadmin@web1") || !slices.Contains(p.Users, "user:root@web1") {
		t.Fatalf("%v", p.Users)
	}
}

func TestAnAddressOfOneOfOurHostsIsNeverTheAttackers(t *testing.T) {
	b := newTB(t)
	baseline(b)
	bruteLogin(b, "web1", "10.0.0.13", "root", h(30), 77, "9")
	inc := b.result().Incidents[0]
	if len(inc.Principals.Addresses) != 0 {
		t.Fatalf("%v", inc.Principals.Addresses)
	}
	for _, st := range inc.Remediation {
		if strings.Contains(st.Action, "10.0.0.13") && strings.HasPrefix(st.Action, "Block") {
			t.Fatalf("%s", st.Action)
		}
	}
}

func TestAnIndicatorAddressIsTheAttackers(t *testing.T) {
	b := newTB(t)
	baseline(b)
	b.add(h(1), event.IOC, event.Event{Host: "-", Attrs: kv{"ioc_type": "ip", "ioc_value": "203.0.113.9", "label": "c2"}}).Time = time.Unix(0, 0).UTC()
	b.add(h(30), event.NetConn, event.Event{PID: 5, DstIP: "203.0.113.9", DstPort: 443})
	inc := b.result().Incidents[0]
	if !slices.Equal(inc.Principals.Addresses, []string{"203.0.113.9"}) {
		t.Fatalf("%v", inc.Principals.Addresses)
	}
}

func TestASessionOfALegitimateLoginIsNotMadeTheAttackersByAWeakFinding(t *testing.T) {
	b := newTB(t)
	baseline(b)
	// admin logs in from a new address (a weak finding) in a session that runs ordinary programs.
	b.add(h(28), event.AuthOK, event.Event{User: "admin", SrcIP: "203.0.113.77", PID: 40, Attrs: kv{"ses": "4"}})
	b.add(h(28)+s(1), event.SessionOpen, event.Event{User: "admin", SrcIP: "203.0.113.77", PID: 40, Attrs: kv{"ses": "4"}})
	b.add(h(28)+m(1), event.Exec, event.Event{PID: 41, PPID: 40, UID: "1000", AUID: "1000", Exe: "/usr/bin/vim", Cmd: "vim", Attrs: kv{"ses": "4", "euid": "1000"}})
	bruteLogin(b, "web1", "198.51.100.7", "deploy", h(30), 77, "9")
	b.add(h(30)+m(5), event.FileRead, event.Event{PID: 90, User: "deploy", Exe: "/bin/cat", Path: "/etc/shadow", Attrs: kv{"ses": "9"}})
	inc := b.result().Incidents[0]
	if slices.Contains(inc.Principals.Sessions, "session:web1:4") || slices.Contains(inc.Principals.Users, "user:admin@web1") || hasProc(inc.Principals.Processes, "web1", 41) {
		t.Fatalf("%+v", inc.Principals)
	}
	if !slices.Contains(inc.Principals.Sessions, "session:web1:9") {
		t.Fatalf("%+v", inc.Principals)
	}
}

func TestASessionTheFindingsEventsRanInIsTheAttackersEvenWithNoKnownAddress(t *testing.T) {
	b := newTB(t)
	baseline(b)
	b.add(h(30), event.AuthOK, event.Event{User: "carol", SrcIP: "192.0.2.1", PID: 60, Attrs: kv{"ses": "5"}})
	b.add(h(30)+s(1), event.SessionOpen, event.Event{User: "carol", SrcIP: "192.0.2.1", PID: 60, Attrs: kv{"ses": "5"}})
	b.add(h(30)+m(1), event.Exec, event.Event{PID: 61, PPID: 60, UID: "1002", AUID: "1002", User: "carol", Exe: "/home/carol/.hidden/tool", Cmd: "tool", Attrs: kv{"ses": "5", "euid": "1002"}})
	inc := b.result().Incidents[0]
	if !slices.Contains(inc.Principals.Sessions, "session:web1:5") || !hasProc(inc.Principals.Processes, "web1", 61) {
		t.Fatalf("%+v", inc.Principals)
	}
}

func TestASessionOnTheHostReachedBeforeTheHopIsNotTheAttackers(t *testing.T) {
	b := newTB(t)
	baseline(b)
	// An administrator's ordinary login from web1 to db1 the day before.
	b.add(h(5), event.AuthOK, event.Event{Host: "db1", User: "admin", SrcIP: "10.0.0.11", PID: 31, Attrs: kv{"ses": "2"}})
	b.add(h(5)+s(1), event.SessionOpen, event.Event{Host: "db1", User: "admin", SrcIP: "10.0.0.11", PID: 31, Attrs: kv{"ses": "2"}})
	intrusion(b)
	p := b.result().Incidents[0].Principals
	if slices.Contains(p.Sessions, "session:db1:2") || !slices.Contains(p.Sessions, "session:db1:3") {
		t.Fatalf("%v", p.Sessions)
	}
}

func TestAProcessThatBecameAnotherProgramIsTheAttackersToo(t *testing.T) {
	b := newTB(t)
	baseline(b)
	intrusion(b)
	// The miner replaces itself with another program a few seconds later; no finding names it.
	b.add(h(30)+m(8)+s(5), event.Exec, event.Event{PID: 1303, PPID: 1, UID: "1001", AUID: "1001", Exe: "/usr/bin/payload", Cmd: "payload", Attrs: kv{"euid": "1001"}})
	p := b.result().Incidents[0].Principals
	became := slices.ContainsFunc(p.Processes, func(id string) bool { return strings.HasPrefix(id, "process:web1:1303:") && id != "" })
	count := 0
	for _, id := range p.Processes {
		if strings.HasPrefix(id, "process:web1:1303:") {
			count++
		}
	}
	if !became || count != 2 {
		t.Fatalf("both programs of pid 1303: %v", p.Processes)
	}
}
