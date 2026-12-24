package incident

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/detect"
	"github.com/Vasant18/inquest/event"
)

func theIncident(t *testing.T) (Incident, Result, []detect.Finding) {
	t.Helper()
	b := newTB(t)
	baseline(b)
	intrusion(b)
	res, fs := b.assemble()
	if len(res.Incidents) != 1 {
		for _, f := range fs {
			t.Logf("%s %s %s", f.First.Format("15:04:05"), f.Rule, f.Summary)
		}
		t.Fatalf("%d incidents, %d notices", len(res.Incidents), len(res.Notices))
	}
	return res.Incidents[0], res, fs
}

func TestAnAttackAcrossTwoHostsIsOneIncident(t *testing.T) {
	inc, res, fs := theIncident(t)
	if !slices.Equal(inc.Hosts, []string{"db1", "web1"}) {
		t.Fatalf("hosts %v", inc.Hosts)
	}
	if len(res.Notices) != 0 {
		t.Fatalf("notices %v", res.Notices)
	}
	for _, rule := range []string{"brute-force-then-login", "download-and-run", "credential-access", "persistence", "beaconing", "lateral-movement", "mass-file-change"} {
		found := false
		for _, f := range fs {
			if f.Rule == rule && slices.Contains(inc.Findings, f.ID) {
				found = true
			}
		}
		if !found {
			t.Errorf("the incident lacks a %s finding", rule)
		}
	}
	if inc.Severity != detect.Critical || !strings.HasPrefix(inc.ID, "INC-") {
		t.Fatalf("%s %v", inc.ID, inc.Severity)
	}
	if !strings.Contains(inc.Summary, "db1, web1") || !strings.Contains(inc.Summary, "brute-force-then-login") || !strings.Contains(inc.Summary, "reached 2 hosts") {
		t.Fatalf("%q", inc.Summary)
	}
}

func TestOnsetAndInitialAccess(t *testing.T) {
	b := newTB(t)
	baseline(b)
	intrusion(b)
	res, _ := b.assemble()
	inc := res.Incidents[0]
	if inc.Onset != t0.Add(h(30)) {
		t.Fatalf("the onset is the first failed login: %v", inc.Onset)
	}
	in := inc.Initial
	if !in.Seen || in.Rule != "brute-force-then-login" || in.Host != "web1" {
		t.Fatalf("%+v", in)
	}
	var login *event.Event
	for i := range b.evs {
		if b.evs[i].ID == in.Event {
			login = &b.evs[i]
		}
	}
	if login == nil || login.Kind != event.AuthOK || login.User != "deploy" || in.Time != login.Time || !in.Time.After(inc.Onset) {
		t.Fatalf("a guessing run got in at the login that worked, not at its first guess: %+v", in)
	}
}

func TestThePrincipalsAreWhatTheAttackerControlled(t *testing.T) {
	inc, _, _ := theIncident(t)
	p := inc.Principals
	for _, want := range []string{"user:deploy@web1", "user:root@web1", "user:deploy@db1"} {
		if !slices.Contains(p.Users, want) {
			t.Errorf("users lack %s: %v", want, p.Users)
		}
	}
	if slices.Contains(p.Users, "user:admin@web1") {
		t.Errorf("an administrator who did nothing wrong is not a principal: %v", p.Users)
	}
	if !slices.Contains(p.Sessions, "session:web1:7") || !slices.Contains(p.Sessions, "session:db1:3") {
		t.Errorf("sessions %v", p.Sessions)
	}
	if !slices.Equal(p.Addresses, []string{"198.51.100.7", "203.0.113.9"}) {
		t.Errorf("addresses %v", p.Addresses)
	}
	var miner, ransom, root bool
	for _, id := range p.Processes {
		miner = miner || strings.HasPrefix(id, "process:web1:1303:")
		ransom = ransom || strings.HasPrefix(id, "process:db1:9000:")
		root = root || strings.HasPrefix(id, "process:web1:1400:")
	}
	if !miner || !ransom || !root {
		t.Errorf("processes %v", p.Processes)
	}
}

func itemFor(items []Item, node string) (Item, bool) {
	for _, it := range items {
		if it.Node == node {
			return it, true
		}
	}
	return Item{}, false
}

func TestTheBlastRadiusInThreeRings(t *testing.T) {
	inc, _, _ := theIncident(t)
	r := inc.Radius
	if it, ok := itemFor(r.Direct, "file:web1:/tmp/.x/miner"); !ok || !strings.Contains(it.What, "created") || len(it.Events) == 0 {
		t.Errorf("the dropped program: %+v", it)
	}
	if it, ok := itemFor(r.Direct, "file:web1:/etc/cron.d/miner"); !ok || !strings.Contains(it.What, "wrote") {
		t.Errorf("the cron file: %+v", it)
	}
	if _, ok := itemFor(r.Direct, "ip:203.0.113.9"); !ok {
		t.Errorf("the address the miner talked to")
	}
	if it, ok := itemFor(r.Direct, "file:db1:/srv/data/f007.db"); !ok || !strings.Contains(it.What, "renamed") {
		t.Errorf("an encrypted file: %+v", it)
	}
	if it, ok := itemFor(r.Direct, "file:db1:/srv/data/f007.db.locked"); !ok || !strings.Contains(it.What, "renamed from f007.db") {
		t.Errorf("its new name: %+v", it)
	}
	if _, ok := itemFor(r.Direct, "file:db1:/srv/data/HOW_TO_DECRYPT.txt"); !ok {
		t.Errorf("the note")
	}
	if it, ok := itemFor(r.Reached, "host:db1"); !ok || !strings.Contains(it.What, "logged in as deploy from web1") {
		t.Errorf("the host reached: %+v", it)
	}
	if _, ok := itemFor(r.Reached, "host:web1"); ok {
		t.Errorf("the host the attack began on was not reached from another")
	}
	if it, ok := itemFor(r.Exposed, "file:web1:/etc/shadow"); !ok || it.Kind != "credential" || !strings.Contains(it.What, "password hashes") {
		t.Errorf("the hashes: %+v", it)
	}
	for _, it := range r.Direct {
		if it.First.Before(inc.Onset) {
			t.Errorf("%s was touched before the onset", it.Node)
		}
		if strings.Contains(it.Node, "/etc/passwd") {
			t.Errorf("something the attack did not touch: %s", it.Node)
		}
	}
}

func TestManyFilesAreGroupedByDirectory(t *testing.T) {
	b := newTB(t)
	baseline(b)
	intrusion(b)
	res := b.result(Config{MaxItems: 20})
	inc := res.Incidents[0]
	var grouped *Item
	for i := range inc.Radius.Direct {
		it := &inc.Radius.Direct[i]
		if it.Grouped && it.Node == "file:db1:/srv/data/" {
			grouped = it
		}
	}
	if grouped == nil || grouped.Kind != "directory" || grouped.Count < 120 || !strings.Contains(grouped.What, "120 files") && !strings.Contains(grouped.What, "files:") {
		t.Fatalf("the files of one directory should be one item: %+v", grouped)
	}
	if len(inc.Radius.Direct) > 20 {
		t.Fatalf("%d items", len(inc.Radius.Direct))
	}
}

func TestEachHostGetsItsOwnRecoveryPoint(t *testing.T) {
	inc, _, _ := theIncident(t)
	by := map[string]RecoveryPoint{}
	for _, rp := range inc.Recovery {
		by[rp.Host] = rp
	}
	web := by["web1"]
	if web.Rebuild || web.Snapshot != "web-24" || web.Verdict != "clean" || web.Asset != "/srv" || web.Onset != t0.Add(h(30)) {
		t.Fatalf("web1: the newest snapshot before the onset minus the margin: %+v", web)
	}
	text := strings.Join(web.Rejected, "|")
	for _, older := range []string{"web-00", "web-06", "web-12", "web-18"} {
		if strings.Contains(text, older) {
			t.Fatalf("a snapshot older than the one chosen is not a rejection: %v", web.Rejected)
		}
	}
	if !strings.Contains(text, "web-late: taken after the onset, not trusted although the backup system called it clean") || !strings.Contains(text, "web-bad: marked suspect") {
		t.Fatalf("what was not trusted, and why: %v", web.Rejected)
	}
	db := by["db1"]
	if db.Rebuild || db.Snapshot != "db-24" || db.Asset != "/var/lib/db" {
		t.Fatalf("db1: %+v", db)
	}
	if db.Onset.Before(t0.Add(h(31))) || db.Onset.After(t0.Add(h(31)+m(5))) {
		t.Fatalf("db1's onset is when the attack got there, not when it began on web1: %v", db.Onset)
	}
	if !strings.Contains(strings.Join(db.Rejected, "|"), "db-30: taken less than 1h0m0s before the onset") || !strings.Contains(strings.Join(db.Rejected, "|"), "db-infected: marked infected") {
		t.Fatalf("%v", db.Rejected)
	}
}

func TestTheRemediationPlaybook(t *testing.T) {
	inc, _, _ := theIncident(t)
	var all []string
	phases := map[string]int{}
	last := -1
	order := map[string]int{"contain": 0, "accounts": 1, "malware": 2, "persistence": 3, "credentials": 4, "restore": 5, "logging": 6, "verify": 7}
	for i, st := range inc.Remediation {
		all = append(all, st.Action)
		phases[st.Phase]++
		if st.Order != i+1 || order[st.Phase] < last {
			t.Fatalf("steps are numbered and in phase order: %+v", st)
		}
		last = order[st.Phase]
		if st.Why == "" && st.Phase != "contain" && st.Phase != "verify" {
			t.Errorf("a step with no reason: %+v", st)
		}
	}
	text := strings.Join(all, "\n")
	for _, want := range []string{
		"Isolate web1", "Isolate db1", "Block 198.51.100.7", "Block 203.0.113.9",
		"Disable the account deploy on web1", "Disable the account deploy on db1",
		"Remove or restore /etc/cron.d/miner on web1", "delete it", "/tmp/.x/miner",
		"Reset the password of every local account on web1",
		"Restore /srv on web1 from snapshot web-24", "Restore /var/lib/db on db1 from snapshot db-24",
		"After the restore",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the playbook lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "account root") {
		t.Errorf("root is not disabled: %s", text)
	}
	for _, st := range inc.Remediation {
		if len(st.Events) > 5 {
			t.Errorf("%d events on a step", len(st.Events))
		}
	}
}

func TestUnrelatedAttacksAreSeparateIncidents(t *testing.T) {
	b := newTB(t)
	baseline(b)
	intrusion(b)
	// Three days later, another host, another address, another kind of attack.
	b.add(h(60), event.FileRead, event.Event{Host: "app1", PID: 5, User: "bob", Exe: "/bin/cat", Path: "/etc/shadow"})
	b.add(h(60)+m(1), event.FileRead, event.Event{Host: "app1", PID: 6, User: "bob", Exe: "/bin/cat", Path: "/home/bob/.ssh/id_rsa"})
	res := b.result()
	if len(res.Incidents) != 2 {
		t.Fatalf("%d incidents", len(res.Incidents))
	}
	if !res.Incidents[0].Onset.Before(res.Incidents[1].Onset) || !slices.Equal(res.Incidents[1].Hosts, []string{"app1"}) {
		t.Fatalf("%v %v", res.Incidents[0].Hosts, res.Incidents[1].Hosts)
	}
	if res.Incidents[1].Initial.Seen {
		t.Fatalf("no initial access was seen for it: %+v", res.Incidents[1].Initial)
	}
	if !strings.Contains(res.Incidents[1].Initial.Summary, "no initial-access finding came first; the earliest sign was") {
		t.Fatalf("%q", res.Incidents[1].Initial.Summary)
	}
}

func TestOnlyWeakFindingsAreNoticesNotIncidents(t *testing.T) {
	b := newTB(t)
	baseline(b)
	b.add(h(40), event.AuthOK, event.Event{User: "admin", SrcIP: "203.0.113.77", PID: 5}) // a new address: medium, 0.5
	b.add(h(41), event.AuthFail, event.Event{User: "x from 8.8.8.8 port 1", Attrs: kv{"ambiguous": "yes", "src_claimed": "192.0.2.50"}})
	res := b.result()
	if len(res.Incidents) != 0 || len(res.Notices) != 2 {
		t.Fatalf("%d incidents, %d notices", len(res.Incidents), len(res.Notices))
	}
}

func TestAQuietCaseHasNoIncidentsAndNoNotices(t *testing.T) {
	b := newTB(t)
	baseline(b)
	res := b.result()
	if len(res.Incidents) != 0 || len(res.Notices) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestAssemblyIsTheSameInAnyOrder(t *testing.T) {
	b := newTB(t)
	baseline(b)
	intrusion(b)
	want := render(b.result())
	evs := b.padded()
	for i, j := 0, len(evs)-1; i < j; i, j = i+1, j-1 {
		evs[i], evs[j] = evs[j], evs[i]
	}
	c := &tb{t: t, evs: evs}
	if got := render(c.resultFrom(evs)); got != want {
		t.Fatalf("a reversed case gave another result:\n%s\nwant\n%s", got, want)
	}
}

func (b *tb) resultFrom(evs []event.Event) Result {
	sorted := append([]event.Event(nil), evs...)
	event.Sort(sorted)
	fs := detect.Run(detect.Input{Events: evs})
	_ = fs
	g := buildGraph(sorted)
	return Assemble(Input{Events: evs, Graph: g, Findings: detect.Run(detect.Input{Events: evs, Graph: g})})
}

func render(r Result) string {
	var sb strings.Builder
	for _, inc := range r.Incidents {
		sb.WriteString(inc.ID + " " + inc.Summary + " " + inc.Onset.String() + "\n")
		for _, rp := range inc.Recovery {
			sb.WriteString(rp.Host + rp.Asset + rp.Snapshot + rp.Reason + "\n")
		}
		for _, st := range inc.Remediation {
			sb.WriteString(st.Action + "\n")
		}
		for _, it := range inc.Radius.Direct {
			sb.WriteString(it.Node + it.What + "\n")
		}
		sb.WriteString(strings.Join(inc.Principals.Processes, ",") + "\n")
	}
	return sb.String()
}

func TestAnIncidentKeepsOnlyWhatItsFindingsRestOn(t *testing.T) {
	inc, _, fs := theIncident(t)
	ids := map[string]bool{}
	for _, f := range fs {
		ids[f.ID] = true
	}
	for _, id := range inc.Findings {
		if !ids[id] {
			t.Fatalf("a finding that does not exist: %s", id)
		}
	}
	if !slices.IsSorted(inc.Rules) || inc.First.After(inc.Onset) || inc.Last.Before(inc.First) {
		t.Fatalf("%v %v %v %v", inc.Rules, inc.First, inc.Onset, inc.Last)
	}
	_ = time.Second
}
