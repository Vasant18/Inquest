package detect

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/graph"
)

// quiet is three days of ordinary life on two hosts.
func quiet(b *tb) {
	// People log in from where they always do, and use sudo.
	for d := 0; d < 3; d++ {
		for _, u := range []string{"admin", "dev"} {
			b.add(h(24*d+9), event.AuthOK, event.Event{User: u, SrcIP: "192.0.2.1", PID: 100 + d, Attrs: kv{"service": "sshd"}})
		}
		b.add(h(24*d+9)+m(1), event.Sudo, event.Event{AUID: "admin", User: "root", Cmd: "apt update", Outcome: "success"})
	}
	// Scanners fail and never get in.
	for d := 0; d < 3; d++ {
		for i := 0; i < 8; i++ {
			b.add(h(24*d+i), event.AuthFail, event.Event{User: "root", SrcIP: "198.51.100.77", Attrs: kv{"service": "sshd"}})
		}
	}
	for i := 0; i < 40; i++ {
		b.add(h(i)+m(3), event.AuthFail, event.Event{User: "admin", SrcIP: fmt.Sprintf("198.51.100.%d", 100+i%5), Attrs: kv{"service": "sshd"}})
	}
	// Cron, a developer building in /tmp, package updates, log rotation.
	for i := 0; i < 70; i++ {
		b.add(h(i), event.Exec, event.Event{PID: 1000 + i, User: "root", Exe: "/usr/local/bin/backup.sh", Cmd: "/usr/local/bin/backup.sh", Attrs: kv{"via": "cron"}})
		b.add(h(i)+m(5), event.Exec, event.Event{PID: 2000 + i, User: "dev", Exe: "/tmp/build/test", Cmd: "test"})
	}
	b.add(h(40), event.FileWrite, event.Event{PID: 3, Exe: "/usr/bin/dpkg", Path: "/etc/cron.d/logrotate"})
	b.add(h(40), event.FileCreate, event.Event{PID: 3, Exe: "/usr/bin/dpkg", Path: "/etc/systemd/system/app.service"})
	for i := 0; i < 90; i++ {
		b.add(h(30)+time.Duration(i)*s(1), event.FileRename, event.Event{PID: 4, Exe: "/usr/sbin/logrotate", Path: fmt.Sprintf("/var/log/a%d.log", i), NewPath: fmt.Sprintf("/var/log/a%d.log.1", i)})
		b.add(h(30)+time.Duration(i)*s(1), event.FileDelete, event.Event{PID: 4, Exe: "/usr/sbin/logrotate", Path: fmt.Sprintf("/var/log/a%d.log.9.gz", i)})
	}
	// A deploy rewrites 300 files.
	for i := 0; i < 300; i++ {
		b.add(h(50)+time.Duration(i)*100*time.Millisecond, event.FileWrite, event.Event{PID: 5, Exe: "/usr/bin/rsync", Path: fmt.Sprintf("/srv/app/f%d", i)})
	}
	// Regular traffic to the same few places from the first day on.
	for i := 0; i < 400; i++ {
		b.add(h(0)+time.Duration(i)*10*time.Minute, event.NetConn, event.Event{DstIP: "203.0.113.80", DstPort: 443, BytesOut: 3 << 20, Attrs: kv{"direction": "out"}})
		b.add(h(0)+time.Duration(i)*10*time.Minute, event.NetConn, event.Event{DstIP: "10.0.0.2", DstPort: 53, Attrs: kv{"direction": "out"}})
		b.add(h(0)+time.Duration(i)*10*time.Minute, event.DNSQuery, event.Event{Domain: "updates.example.net", SrcIP: "10.0.0.11"})
	}
	// Backups every six hours, all clean.
	for i := 0; i < 12; i++ {
		b.add(h(6*i), event.BackupSnapshot, event.Event{Attrs: kv{"id": fmt.Sprint("s", i), "verdict": "clean", "asset": "/srv"}})
	}
	// Admins read their own keys and the password database through the usual programs.
	b.add(h(10), event.FileRead, event.Event{PID: 6, Exe: "/usr/sbin/sshd", Path: "/etc/shadow"})
	b.add(h(10), event.FileRead, event.Event{PID: 7, Exe: "/usr/bin/ssh", Path: "/home/admin/.ssh/id_ed25519"})
	b.add(h(10), event.FileDelete, event.Event{PID: 8, Exe: "/bin/rm", Path: "/tmp/scratch"})
}

func TestAQuietCaseHasNoFindings(t *testing.T) {
	b := newTB(t)
	quiet(b)
	b.add(0, event.IOC, event.Event{Attrs: kv{"ioc_type": "ip", "ioc_value": "203.0.113.200"}}).Time = time.Unix(0, 0).UTC()
	if fs := b.run(); len(fs) != 0 {
		for _, f := range fs {
			t.Logf("%s: %s", f.Rule, f.Summary)
		}
		t.Fatalf("%d findings in a quiet case", len(fs))
	}
}

func TestAnAttackInTheMiddleOfQuietIsFound(t *testing.T) {
	b := newTB(t)
	quiet(b)
	fails(b, h(50), 15, "192.0.2.10", s(5))
	b.add(h(50)+m(3), event.AuthOK, event.Event{User: "dev", SrcIP: "192.0.2.10", PID: 900})
	b.add(h(50)+m(4), event.FileRead, event.Event{PID: 901, User: "dev", Exe: "/bin/cat", Path: "/etc/shadow"})
	fs := b.run()
	for _, want := range []string{"brute-force-then-login", "credential-access"} {
		one(t, fs, want)
	}
	if len(fs) != 2 {
		t.Fatalf("%v", ruleNames(fs))
	}
}

func TestTheSameEventsInAnyOrderGiveTheSameFindings(t *testing.T) {
	b := newTB(t)
	quiet(b)
	fails(b, h(50), 15, "192.0.2.10", s(5))
	b.add(h(50)+m(3), event.AuthOK, event.Event{User: "dev", SrcIP: "192.0.2.10", PID: 900})
	b.add(h(51), event.FileCreate, event.Event{PID: 9, Exe: "/usr/bin/curl", Path: "/tmp/.x/m"})
	b.add(h(51)+s(5), event.Exec, event.Event{PID: 10, User: "dev", Exe: "/tmp/.x/m", Cmd: "/tmp/.x/m"})
	want := render(b.run())
	for seed := int64(1); seed <= 5; seed++ {
		c := &tb{t: t, evs: slices.Clone(b.evs)}
		rand.New(rand.NewSource(seed)).Shuffle(len(c.evs), func(i, j int) { c.evs[i], c.evs[j] = c.evs[j], c.evs[i] })
		if got := render(c.run()); got != want {
			t.Fatalf("seed %d:\n%s\nwant\n%s", seed, got, want)
		}
	}
}

func render(fs []Finding) string {
	var sb strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&sb, "%s %s %s %d %v %s %s\n", f.ID, f.Rule, f.Summary, f.Count, f.Events, f.First, f.Entities)
	}
	return sb.String()
}

func TestRulesCanBeTurnedOff(t *testing.T) {
	b := newTB(t)
	fails(b, h(30), 12, "192.0.2.10", s(10))
	b.add(h(30)+m(5), event.AuthOK, event.Event{User: "u1", SrcIP: "192.0.2.10"})
	one(t, b.run(), "brute-force-then-login")
	none(t, b.run(Config{Disable: map[string]bool{"brute-force-then-login": true}}), "brute-force-then-login")
	if !slices.Contains(Rules(), "lateral-movement") || !slices.Contains(Rules(), "ambiguous-log-line") || len(Rules()) != 17 {
		t.Fatalf("%v", Rules())
	}
	for _, r := range Rules() {
		if r == "" {
			t.Fatal("a rule with no name")
		}
	}
}

func TestFindingsAreIdentifiedByWhatTheyRestOn(t *testing.T) {
	mk := func() Finding {
		b := newTB(t)
		fails(b, h(30), 12, "192.0.2.10", s(10))
		b.add(h(30)+m(5), event.AuthOK, event.Event{User: "u1", SrcIP: "192.0.2.10"})
		return one(t, b.run(), "brute-force-then-login")
	}
	a, c := mk(), mk()
	if a.ID != c.ID || !strings.HasPrefix(a.ID, "brute-force-then-login-") {
		t.Fatalf("%s %s", a.ID, c.ID)
	}
	b := newTB(t)
	b.add(h(1), event.AuthFail, event.Event{User: "x", SrcIP: "192.0.2.99"}) // moves every ID along, as different evidence would
	fails(b, h(31), 12, "192.0.2.10", s(10))
	b.add(h(31)+m(5), event.AuthOK, event.Event{User: "u1", SrcIP: "192.0.2.10"})
	if other := one(t, b.run(), "brute-force-then-login"); other.ID == a.ID {
		t.Fatal("another burst has another ID")
	}
}

func TestSummariesAreCleanedAndShort(t *testing.T) {
	b := newTB(t)
	hostile := "\x1b[31mred\u202e" + strings.Repeat("A", 500)
	b.add(h(30), event.Sudo, event.Event{AUID: hostile, User: "root", Cmd: hostile, Outcome: "success"})
	f := one(t, b.run(), "privilege-escalation")
	if strings.ContainsAny(f.Summary, "\x1b\u202e") || len(f.Summary) > 520 {
		t.Fatalf("%q", f.Summary)
	}
	if got := Severity(0).String(); got != "unknown" || Critical.String() != "critical" || Low.String() != "low" {
		t.Fatal("severity names")
	}
}

func TestEntitiesNameWhatAFindingIsAbout(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.FileRead, event.Event{PID: 1, User: "alice", Exe: "/bin/cat", Path: "/etc/shadow"})
	f := one(t, b.run(), "credential-access")
	if !slices.Contains(f.Entities, graph.FileID("web1", "/etc/shadow")) || !slices.Contains(f.Entities, graph.HostID("web1")) {
		t.Fatalf("%v", f.Entities)
	}
	if !slices.IsSorted(f.Entities) {
		t.Fatal("entities are sorted so a finding is the same every time")
	}
}

func TestTheBaselineDefaultsToTheFirstDayOrAThirdOfAShortCase(t *testing.T) {
	r := &run{cfg: Config{}.withDefaults(), g: graph.Build(nil, nil)}
	r.events = []event.Event{{ID: "a", Time: t0, Kind: event.AuthOK}, {ID: "b", Time: t0.Add(h(90)), Kind: event.AuthOK}}
	r.prepare()
	if r.cut != t0.Add(h(24)) {
		t.Fatalf("%v", r.cut)
	}
	r = &run{cfg: Config{}.withDefaults(), g: graph.Build(nil, nil)}
	r.events = []event.Event{{ID: "a", Time: t0, Kind: event.AuthOK}, {ID: "b", Time: t0.Add(h(30)), Kind: event.AuthOK}}
	r.prepare()
	if r.cut != t0.Add(h(10)) {
		t.Fatalf("a case shorter than three days uses a third of it: %v", r.cut)
	}
	set := t0.Add(h(5))
	r = &run{cfg: Config{BaselineUntil: set}.withDefaults(), g: graph.Build(nil, nil)}
	r.events = []event.Event{{ID: "a", Time: t0, Kind: event.AuthOK}}
	r.prepare()
	if r.cut != set {
		t.Fatal("a baseline that is given is used")
	}
	// An indicator dated at the epoch must not become the start of the case.
	r = &run{cfg: Config{}.withDefaults(), g: graph.Build(nil, nil)}
	r.events = []event.Event{{ID: "i", Time: time.Unix(0, 0), Kind: event.IOC}, {ID: "a", Time: t0, Kind: event.AuthOK}, {ID: "b", Time: t0.Add(h(90)), Kind: event.AuthOK}}
	r.prepare()
	if r.start != t0 || r.cut != t0.Add(h(24)) {
		t.Fatalf("%v %v", r.start, r.cut)
	}
}

func TestGlobs(t *testing.T) {
	s := paths("/etc/cron.d/*", "**/.ssh/authorized_keys", "/var/spool/cron/**", "/home/*/.bashrc", "/etc/rc?.d/*")
	for p, want := range map[string]bool{
		"/etc/cron.d/x": true, "/etc/cron.d/a/b": false, "/etc/cron.d": false,
		"/home/alice/.ssh/authorized_keys": true, "/.ssh/authorized_keys": true, "/a/b/c/.ssh/authorized_keys": true, "/a/.ssh/authorized_keys2": false,
		"/var/spool/cron/crontabs/alice": true, "/var/spool/cron": false, "/var/spool/cronx/a": false,
		"/home/alice/.bashrc": true, "/home/a/b/.bashrc": false,
		"/etc/rc2.d/S01x": true, "/etc/rc10.d/S01x": false,
	} {
		if got := s.match(p, false); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
	// A name with no directory is matched by its last element, but only by a pattern that names one.
	for p, want := range map[string]bool{"authorized_keys": true, ".bashrc": true, "x": false, "authorized_keys2": false} {
		if got := s.match(p, true); got != want {
			t.Errorf("unresolved %s: %v, want %v", p, got, want)
		}
	}
	if s.match("", false) {
		t.Error("an empty path matches nothing")
	}
}

func TestAFindingKeepsTheOldestAndNewestEvidence(t *testing.T) {
	b := newTB(t)
	renames(b, h(30), 80, 99, "/tmp/enc", ".docx", ".docx.locked")
	f := one(t, b.run(), "mass-file-change")
	if len(f.Events) != MaxEvents || f.Count != 80 {
		t.Fatalf("%d events, count %d", len(f.Events), f.Count)
	}
	if f.Events[0] != "e00000" || f.Events[MaxEvents-1] != "e00079" || f.Events[MaxEvents/2-1] != "e00024" || f.Events[MaxEvents/2] != "e00055" {
		t.Fatalf("%v", f.Events)
	}
}

func TestLateralMovementCanBeTurnedOff(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.Exec, event.Event{PID: 5, User: "alice", Exe: "/home/alice/.x/a", Cmd: "a"})
	hop(b, h(40))
	one(t, b.run(), "lateral-movement")
	none(t, b.run(Config{Disable: map[string]bool{"lateral-movement": true}}), "lateral-movement")
}

func TestDefaultConfidenceAndHostileHostNames(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.FileWrite, event.Event{Host: "web\x1b[31m1‮", PID: 1, Exe: "/bin/sh", Path: "/etc/cron.d/" + strings.Repeat("x", 600)})
	f := one(t, b.run(), "persistence")
	if f.Confidence != 0.8 {
		t.Fatalf("%v", f.Confidence)
	}
	if strings.ContainsAny(f.Summary, "\x1b‮") || len(f.Summary) > 450 {
		t.Fatalf("%q", f.Summary)
	}
}

func TestRunDoesNotNeedSortedEvents(t *testing.T) {
	b := newTB(t)
	quiet(b)
	fails(b, h(50), 15, "192.0.2.10", s(5))
	b.add(h(50)+m(3), event.AuthOK, event.Event{User: "dev", SrcIP: "192.0.2.10", PID: 900})
	evs := slices.Clone(b.evs)
	for i, at := range []time.Duration{0, h(72)} {
		evs = append(evs, event.Event{ID: fmt.Sprintf("pad%d", i), Time: t0.Add(at), Kind: event.BackupSnapshot, Host: "pad"})
	}
	want := render(Run(Input{Events: evs, Graph: graph.Build(evs, hosts)}))
	slices.Reverse(evs)
	if got := render(Run(Input{Events: evs, Graph: graph.Build(evs, hosts)})); got != want || want == "" {
		t.Fatalf("%s\nwant\n%s", got, want)
	}
}
