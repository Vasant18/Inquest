package check

import (
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/incident"
	"github.com/Vasant18/inquest/query"
)

var at = time.Date(2026, 3, 2, 6, 0, 0, 0, time.UTC)

func holding(inc incident.Incident) *facts {
	inc.ID = "INC-1"
	return &facts{e: query.New(nil, nil, query.Config{}), incidents: []incident.Incident{inc}, events: map[string]*query.EventView{}}
}

func TestWhoTheEngineHoldsAsTheAttacker(t *testing.T) {
	f := holding(incident.Incident{Principals: incident.Principals{
		Users: []string{"user:deploy@web1"}, Sessions: []string{"session:web1:7"}, Processes: []string{"process:web1:1300:1"}, Addresses: []string{"198.51.100.7"}}})
	for _, held := range []string{"user:deploy@web1", "session:web1:7", "process:web1:1300:1", "ip:198.51.100.7"} {
		if s, why := f.actor(f.incidents[0], held); why != "" || !strings.Contains(s, "INC-1") || !strings.Contains(s, held) {
			t.Errorf("%s: %q %q", held, s, why)
		}
	}
	for _, not := range []string{"user:alice@web1", "session:web1:8", "process:web1:1301:1", "ip:198.51.100.8", "198.51.100.7", "host:web1"} {
		if _, why := f.actor(f.incidents[0], not); why == "" || !strings.Contains(why, "user:deploy@web1") {
			t.Errorf("%s: %q", not, why)
		}
	}
}

func TestTheBlastRadiusIsReadRingByRing(t *testing.T) {
	f := holding(incident.Incident{Hosts: []string{"web1", "db1"}, Radius: incident.Radius{
		Direct:  []incident.Item{{Node: "file:web1:/tmp/x"}, {Node: "file:files1:/srv/data", Grouped: true}},
		Reached: []incident.Item{{Node: "host:db1"}},
		Exposed: []incident.Item{{Node: "file:web1:/etc/shadow"}},
	}})
	for subject, ring := range map[string]string{
		"file:web1:/tmp/x": "direct", "file:files1:/srv/data/a.doc": "direct", "file:web1:/etc/shadow": "exposed", "host:db1": "one of the hosts",
	} {
		if s, why := f.affected(f.incidents[0], subject); why != "" || !strings.Contains(s, ring) {
			t.Errorf("%s: %q %q", subject, s, why)
		}
	}
	// A directory the engine grouped stands for what is under it, and not for a neighbour.
	for _, subject := range []string{"file:files1:/srv/database/a", "file:files1:/srv", "file:web1:/tmp/y", "host:app1"} {
		if _, why := f.affected(f.incidents[0], subject); why == "" {
			t.Errorf("%s is not in the blast radius", subject)
		}
	}
	// A host the attack reached is in the reached ring even when it is not listed among the incident's hosts.
	g := holding(incident.Incident{Hosts: []string{"web1"}, Radius: incident.Radius{Reached: []incident.Item{{Node: "host:db1"}}}})
	if s, why := g.affected(g.incidents[0], "host:db1"); why != "" || !strings.Contains(s, "reached ring") {
		t.Errorf("%q %q", s, why)
	}
	if s, why := g.lateral(g.incidents[0], "host:db1"); why != "" || !strings.Contains(s, "reached host:db1") {
		t.Errorf("%q %q", s, why)
	}
	if _, why := g.lateral(g.incidents[0], "host:web1"); why == "" {
		t.Error("the host the attack came from was not reached")
	}
}

func TestAWayInThatWasNotSeenIsNotClaimedAsOne(t *testing.T) {
	seen := holding(incident.Incident{Initial: incident.Initial{Seen: true, Event: "e1", Rule: "brute-force-then-login"}, Principals: incident.Principals{Users: []string{"user:x@h"}}})
	if s, why := seen.initial(seen.incidents[0], claim("initial_access", "user:x@h", "y", "e0", "e1")); why != "" || !strings.Contains(s, "e1") || !strings.Contains(s, "brute-force-then-login") {
		t.Errorf("%q %q", s, why)
	}
	if _, why := seen.initial(seen.incidents[0], claim("initial_access", "user:x@h", "y", "e0")); !strings.Contains(why, "is the way in of incident INC-1: event e1") {
		t.Errorf("%q", why)
	}
	// Event e1 is not in this case, so the way in is about nobody; a subject that is not the attacker's is refused.
	if _, why := seen.initial(seen.incidents[0], claim("initial_access", "user:y@h", "y", "e1")); !strings.Contains(why, "which is not about user:y@h") {
		t.Errorf("%q", why)
	}
	unseen := holding(incident.Incident{Initial: incident.Initial{Seen: false, Event: "e1", Summary: "the earliest sign was a miner"}})
	if _, why := unseen.initial(unseen.incidents[0], claim("initial_access", "x", "y", "e1")); !strings.Contains(why, "the way in was not seen") || !strings.Contains(why, "a miner") {
		t.Errorf("even the engine's own event is not a way in if the engine did not see one: %q", why)
	}
}

func TestRecoveryIsHeldToTheEnginesChoiceHostAndAsset(t *testing.T) {
	rp := incident.RecoveryPoint{Host: "web1", Asset: "/srv", Snapshot: "web-24", Time: at}
	other := incident.RecoveryPoint{Host: "web1", Asset: "/var", Snapshot: "var-24", Time: at, Rebuild: false}
	rebuild := incident.RecoveryPoint{Host: "db1", Asset: "/data", Rebuild: true, Reason: "no snapshot before the attack"}
	f := holding(incident.Incident{Recovery: []incident.RecoveryPoint{rp, other, rebuild}})
	snap := func(id, host, asset, verdict string, ago time.Duration) *query.BackupView {
		return &query.BackupView{ID: id, Host: host, Asset: asset, Verdict: verdict, Time: query.TimeText(at.Add(-ago))}
	}
	for name, c := range map[string]struct {
		b      *query.BackupView
		accept string
		refuse string
	}{
		"the engine's choice":               {snap("web-24", "web1", "/srv", "clean", 0), "is the engine's recovery point", ""},
		"an earlier one, still clean":       {snap("web-18", "web1", "/srv", "clean", 6*time.Hour), "earlier than the engine's", ""},
		"an earlier one, marked suspect":    {snap("web-18", "web1", "/srv", "suspect", 6*time.Hour), "", `marked "suspect"`},
		"an earlier one, with no verdict":   {snap("web-18", "web1", "/srv", "", 6*time.Hour), "", "marked"},
		"a later one, called clean":         {snap("web-30", "web1", "/srv", "clean", -6*time.Hour), "", "at or after the choice of incident"},
		"one taken at the same moment":      {snap("web-24b", "web1", "/srv", "clean", 0), "", "at or after"},
		"another asset's snapshot":          {snap("var-18", "web1", "/srv-other", "clean", 6*time.Hour), "", "does not hold"},
		"another host":                      {snap("app-18", "app1", "/srv", "clean", 6*time.Hour), "", "does not hold"},
		"a host the engine says to rebuild": {snap("db-1", "db1", "/data", "clean", 6*time.Hour), "", "no snapshot of db1 /data that can be trusted"},
	} {
		s, why := f.recovery(c.b)
		if (c.refuse == "") != (why == "") || !strings.Contains(s, c.accept) || !strings.Contains(why, c.refuse) {
			t.Errorf("%s: %q %q", name, s, why)
		}
	}
	// The asset is matched too: the engine holds web1 /srv and /var, so a snapshot of /var is judged against var-24.
	if s, why := f.recovery(snap("var-24", "web1", "/var", "clean", 0)); why != "" || !strings.Contains(s, "engine's recovery point") {
		t.Errorf("%q %q", s, why)
	}
}

func TestWhatHeldSays(t *testing.T) {
	f := holding(incident.Incident{Principals: incident.Principals{Users: []string{"user:deploy@web1"}}, Radius: incident.Radius{Direct: []incident.Item{{Node: "file:web1:/x"}}}})
	for subject, want := range map[string]string{"user:deploy@web1": "controlled by the attacker", "file:web1:/x": "in the blast radius", "user:alice@web1": ""} {
		if got := f.held(subject); got != want {
			t.Errorf("%s: %q", subject, got)
		}
	}
}
