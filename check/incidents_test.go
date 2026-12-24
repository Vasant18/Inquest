package check

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/inquest/agent"
	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/incident"
	"github.com/Vasant18/inquest/internal/fixture"
	"github.com/Vasant18/inquest/query"
)

// twoIncidents is the fixture's intrusion and a copy of it on other hosts, by
// another attacker, a day and a quarter later.
func twoIncidents(t *testing.T) (*query.Engine, incident.Incident, incident.Incident) {
	t.Helper()
	evs, _ := fixture.Case()
	hosts := map[string][]string{"web1": {"10.0.0.11"}, "db1": {"10.0.0.12"}, "app1": {"10.0.0.13"}, "files1": {"10.0.0.14"}}
	swap := strings.NewReplacer("deploy", "carol", "1001", "1002", "198.51.100.7", "198.51.100.77", "10.0.0.11", "10.0.0.13", "10.0.0.12", "10.0.0.14", "web1", "app1", "db1", "files1")
	for _, e := range slices.Clone(evs) {
		if e.Time.Before(fixture.Start.Add(fixture.H(29))) || e.Time.After(fixture.Start.Add(fixture.H(41))) || e.Kind == event.BackupSnapshot || e.Kind == event.IOC {
			continue
		}
		c := e
		c.ID += "-b"
		c.Time = e.Time.Add(fixture.H(30))
		for _, f := range []*string{&c.Host, &c.User, &c.UID, &c.AUID, &c.Exe, &c.Cmd, &c.Path, &c.NewPath, &c.SrcIP, &c.DstIP} {
			*f = swap.Replace(*f)
		}
		if c.PID > 0 {
			c.PID += 20000
		}
		if c.PPID > 0 {
			c.PPID += 20000
		}
		c.Attrs = map[string]string{}
		for k, v := range e.Attrs {
			if k == "ses" {
				n, _ := strconv.Atoi(v)
				v = strconv.Itoa(n + 11)
			}
			c.Attrs[k] = swap.Replace(v)
		}
		evs = append(evs, c)
	}
	e := query.New(evs, hosts, query.Config{})
	var a, b incident.Incident
	for _, br := range e.Incidents() {
		inc, _ := e.Incident(br.ID)
		switch {
		case slices.Contains(inc.Hosts, "web1"):
			a = inc
		case slices.Contains(inc.Hosts, "app1"):
			b = inc
		}
	}
	if a.ID == "" || b.ID == "" || a.ID == b.ID {
		t.Fatalf("%d incidents: %v", len(e.Incidents()), e.Incidents())
	}
	return e, a, b
}

func TestAClaimRestsOnOneIncident(t *testing.T) {
	e, a, b := twoIncidents(t)
	userA, userB := "user:deploy@web1", "user:carol@app1"
	if _, ok := actorIn(a, userA); !ok {
		t.Fatalf("incident A holds %v", a.Principals.Users)
	}
	if _, ok := actorIn(b, userB); !ok {
		t.Fatalf("incident B holds %v", b.Principals.Users)
	}
	if _, ok := actorIn(a, userB); ok {
		t.Fatal("incident A does not hold B's attacker")
	}
	if _, ok := actorIn(b, userA); ok {
		t.Fatal("incident B does not hold A's attacker")
	}
	ev := func(inc incident.Incident, subject string) string {
		p, _ := e.Events(query.EventFilter{Node: subject, Limit: 1})
		if len(p.Events) == 0 {
			t.Fatalf("no event about %s", subject)
		}
		return p.Events[0].ID
	}
	aboutB := ev(b, userB)
	f := &facts{e: e, incidents: []incident.Incident{a, b}, events: map[string]*query.EventView{}}
	// A's way in, with an event about B's attacker to pass the gate that some cited event is about the subject.
	if s, why := f.initial(a, claim("initial_access", userB, "x", a.Initial.Event, aboutB)); why == "" || !strings.Contains(why, "does not hold it as the attacker's") {
		t.Errorf("B's attacker named against A's way in: %q %q", s, why)
	}
	if s, why := f.initial(a, claim("initial_access", userA, "x", a.Initial.Event)); why != "" || !strings.Contains(s, a.ID) {
		t.Errorf("A's attacker against A's way in: %q %q", s, why)
	}
	if s, why := f.initial(b, claim("initial_access", userB, "x", b.Initial.Event)); why != "" || !strings.Contains(s, b.ID) {
		t.Errorf("%q %q", s, why)
	}
	// Whole claims.
	judgeOne := func(c agent.Claim) Outcome { return one(t, judge(e, c)) }
	if o := judgeOne(claim("initial_access", userA, "x", a.Initial.Event)); o.Status != Accepted || !strings.Contains(o.Statement, a.ID) {
		t.Errorf("%+v", o)
	}
	if o := judgeOne(claim("initial_access", userB, "x", b.Initial.Event)); o.Status != Accepted || !strings.Contains(o.Statement, b.ID) {
		t.Errorf("%+v", o)
	}
	// Cited events that span the two incidents are refused for every kind.
	for _, kind := range []string{"actor", "initial_access", "affected", "lateral", "exfiltration", "persistence"} {
		o := judgeOne(claim(kind, userA, "x", a.Initial.Event, b.Initial.Event, aboutB))
		if o.Status != Rejected || !strings.Contains(strings.Join(o.Reasons, "|"), "more than one incident") {
			t.Errorf("%s: %+v", kind, o)
		}
	}
	// B's attacker, with A's way in and an event about B's attacker that is in no incident's evidence: not accepted.
	if o := judgeOne(claim("actor", userB, "x", a.Initial.Event, aboutB)); o.Status == Accepted && !strings.Contains(o.Statement, b.ID) {
		t.Errorf("an actor of B accepted on A: %+v", o)
	}
	// An actor claim about A's attacker is judged on A.
	if o := judgeOne(claim("actor", userA, "x", a.Initial.Event)); o.Status != Accepted || !strings.Contains(o.Statement, a.ID) || strings.Contains(o.Statement, b.ID) {
		t.Errorf("%+v", o)
	}
	// The blast radius, hosts and reached ring are each incident's own.
	if s, why := f.affected(a, "host:app1"); why == "" {
		t.Errorf("B's host is not in A's incident: %q", s)
	}
	if _, why := f.affected(b, "host:app1"); why != "" {
		t.Errorf("%q", why)
	}
	if s, why := f.lateral(a, "host:files1"); why == "" {
		t.Errorf("B's reached host: %q", s)
	}
	if _, why := f.lateral(b, "host:files1"); why != "" {
		t.Errorf("%q", why)
	}
}

func TestAFindingOfAnotherIncidentIsNotThisOnes(t *testing.T) {
	e, a, b := twoIncidents(t)
	f := &facts{e: e, incidents: []incident.Incident{a, b}, events: map[string]*query.EventView{}}
	// Persistence about B's cron file, judged against A, finds no finding of A's.
	cron := "file:app1:/etc/cron.d/miner"
	p, _ := e.Events(query.EventFilter{Node: cron, Limit: 1})
	if len(p.Events) == 0 {
		t.Fatal("no cron write on app1")
	}
	c := claim("persistence", cron, "x", p.Events[0].ID)
	if s, why := f.stage(b, c, "persistence"); why != "" || !strings.Contains(s, b.ID) {
		t.Errorf("%q %q", s, why)
	}
	if s, why := f.stage(a, c, "persistence"); why == "" {
		t.Errorf("a finding in B was taken for one in A: %q", s)
	}
	if o := one(t, judge(e, c)); o.Status != Accepted || !strings.Contains(o.Statement, b.ID) {
		t.Errorf("%+v", o)
	}
}

func TestARecoveryPointIsAgreedByEveryIncidentThatHoldsTheAsset(t *testing.T) {
	e, a, b := twoIncidents(t)
	_ = b
	snap := ""
	for _, rp := range a.Recovery {
		if rp.Host == "web1" {
			snap = rp.Snapshot
		}
	}
	for _, bk := range e.Backups("web1") {
		if bk.ID == snap {
			if o := one(t, judge(e, claim("recovery_point", "snapshot:"+snap, "x", bk.Event))); o.Status != Accepted || !strings.Contains(o.Statement, "engine's recovery point") {
				t.Errorf("%+v", o)
			}
		}
	}
}
