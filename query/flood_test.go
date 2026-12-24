package query

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/detect"
	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/incident"
	"github.com/Vasant18/inquest/internal/fixture"
)

// floodEvents is a user with a normal history logging in from a new address, n
// times: each is a weak finding of its own.
func floodEvents(n int, at time.Duration) []event.Event {
	var evs []event.Event
	for i := 0; i < n; i++ {
		evs = append(evs, event.Event{ID: fmt.Sprintf("flood%07d", i), Kind: event.AuthOK, Host: "web1", Source: "flood", User: "admin", SrcIP: fmt.Sprintf("2001:db8::%x", i+1),
			Time: fixture.Start.Add(at + time.Duration(i)*time.Millisecond), PID: 1, Attrs: map[string]string{"service": "sshd"}, Raw: event.Raw{Source: "flood", Line: i + 1, Text: "flood"}})
	}
	return evs
}

func flooded(t *testing.T, n int, at time.Duration) (plain, hit *Engine) {
	t.Helper()
	evs, hosts := fixture.Case()
	plain = New(evs, hosts, Config{})
	hit = New(append(slices.Clone(evs), floodEvents(n, at)...), hosts, Config{})
	return
}

func floodSize() int {
	return map[bool]int{true: 20000, false: 100000}[testing.Short()]
}

func TestAFloodOfFindingsChangesNothingAnIncidentConcludes(t *testing.T) {
	n := floodSize()
	start := time.Now()
	plain, hit := flooded(t, n, fixture.H(45))
	t.Logf("%d events analysed in %v", len(hit.CaseEvents()), time.Since(start).Round(time.Millisecond))
	if time.Since(start) > 60*time.Second {
		t.Fatal("analysis is not in proportion to the findings")
	}
	a, _ := plain.Incident(plain.Incidents()[0].ID)
	b, err := hit.Incident(hit.Incidents()[0].ID)
	if err != nil || len(hit.Incidents()) != 1 {
		t.Fatalf("%d incidents: %v", len(hit.Incidents()), err)
	}
	if !reflect.DeepEqual([]any{a.Onset, a.Initial, a.Hosts, a.Principals, a.Radius, a.Recovery, a.Remediation}, []any{b.Onset, b.Initial, b.Hosts, b.Principals, b.Radius, b.Recovery, b.Remediation}) {
		t.Fatal("a flood of weak findings changed what the incident concludes")
	}
	if len(hit.AllFindings()) != len(plain.AllFindings())+n {
		t.Fatalf("every finding is held: %d", len(hit.AllFindings()))
	}
	// The incident absorbed the flood, so its view lists only what is bounded, strong ones first.
	if len(b.Findings) != MaxIncidentFindings || b.FindingsNotShown <= n/2 {
		t.Fatalf("%d listed, %d not shown", len(b.Findings), b.FindingsNotShown)
	}
	listed := map[string]bool{}
	for _, id := range b.Findings {
		listed[id] = true
	}
	strong := 0
	for _, f := range hit.AllFindings() {
		if hit.incidentOf[f.ID] == b.ID && f.Strong() {
			strong++
			if !listed[f.ID] {
				t.Fatalf("the strong finding %s is not listed", f.ID)
			}
		}
	}
	if strong < 8 || strong >= MaxIncidentFindings {
		t.Fatalf("%d strong findings", strong)
	}
	for i, id := range b.Findings {
		if (i < strong) != hit.strong(id) {
			t.Fatalf("strong findings come first: %s at %d", id, i)
		}
	}
	if !strings.Contains(FormatIncident(b), fmt.Sprintf("%d more findings are part of it", b.FindingsNotShown)) {
		t.Error("the text says what it cut")
	}
}

func TestFindingsPagesSayWhatTheyLeaveOut(t *testing.T) {
	n := floodSize()
	plain, hit := flooded(t, n, fixture.H(70))
	page, err := hit.Findings(FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Findings) != DefaultFindings || page.Total != len(hit.AllFindings()) || page.More != page.Total-DefaultFindings {
		t.Fatalf("%d shown, total %d, more %d", len(page.Findings), page.Total, page.More)
	}
	// The note about the flooded rule leads, and the real, strong findings come next.
	strong := 0
	notes := 0
	for i, f := range page.Findings {
		if f.Attrs["limited"] == "yes" && f.Rule == "first-seen-login" {
			notes++
			if i != 0 {
				t.Fatal("a note that a rule was cut comes first")
			}
		}
		if f.Severity == "high" || f.Severity == "critical" {
			strong++
			if i > strong {
				t.Fatal("strongest first, after the notes")
			}
		}
	}
	pp, _ := plain.Findings(FindingFilter{})
	want := 0
	for _, f := range pp.Findings {
		if f.Severity == "high" || f.Severity == "critical" {
			want++
		}
	}
	if strong != want || notes != 1 {
		t.Fatalf("%d strong of %d, %d notes", strong, want, notes)
	}
	if !strings.Contains(FormatFindings(page), fmt.Sprintf("%d more not shown", page.More)) {
		t.Error("the text says what it cut")
	}
	// A filter searches every finding, not only what was listed, and limits are bounded.
	byRule, _ := hit.Findings(FindingFilter{Rule: "first-seen-login", Limit: 100000})
	if byRule.Total != n || len(byRule.Findings) != MaxFindings || byRule.More != n-MaxFindings {
		t.Fatalf("%d shown, total %d, more %d", len(byRule.Findings), byRule.Total, byRule.More)
	}
	small, _ := hit.Findings(FindingFilter{Rule: "first-seen-login", Limit: 3})
	if len(small.Findings) != 3 || small.More != n-3 {
		t.Fatalf("%d shown, more %d", len(small.Findings), small.More)
	}
	// A finding that was left out of the list can still be fetched, with its evidence.
	listed := map[string]bool{}
	for _, f := range page.Findings {
		listed[f.ID] = true
	}
	for _, f := range byRule.Findings {
		if !listed[f.ID] {
			v, err := hit.Finding(f.ID)
			if err != nil || len(v.Events) == 0 {
				t.Fatalf("%s: %v", f.ID, err)
			}
			return
		}
	}
	t.Fatal("every finding was listed")
}

func TestAnEntityListsItsStrongestFindingsAndCountsTheRest(t *testing.T) {
	n := floodSize()
	_, hit := flooded(t, n, fixture.H(70))
	v, err := hit.Entity("user:admin@web1")
	if err != nil {
		t.Fatal(err)
	}
	about, _ := hit.Findings(FindingFilter{Entity: "user:admin@web1", Limit: 1})
	if len(v.Findings) != MaxEntityFindings || v.FindingsMore != about.Total-MaxEntityFindings || about.Total < n {
		t.Fatalf("%d listed, %d more, %d about it", len(v.Findings), v.FindingsMore, about.Total)
	}
	if !strings.Contains(FormatEntity(v), fmt.Sprintf("%d more findings are about it", v.FindingsMore)) {
		t.Error("the text says what it cut")
	}
	// A small case lists everything and says nothing was cut.
	plain, _ := flooded(t, 10, fixture.H(70))
	if w, _ := plain.Entity("user:deploy@web1"); w.FindingsMore != 0 || len(w.Findings) == 0 {
		t.Fatalf("%+v", w)
	}
}

// withFindings adds weak findings about one entity, then one strong one, to an engine.
func withFindings(t *testing.T, weak int) (*Engine, string) {
	t.Helper()
	e := engine(t)
	node := "user:deploy@web1"
	base := len(e.findings)
	add := func(id string, sev detect.Severity, at time.Duration) {
		f := detect.Finding{ID: id, Rule: "synthetic", Severity: sev, Confidence: 0.9, Host: "web1", Entities: []string{node}, First: fixture.Start.Add(at), Last: fixture.Start.Add(at), Events: []string{"e00000"}}
		e.byFinding[id] = len(e.findings)
		e.aboutEntity[node] = append(e.aboutEntity[node], len(e.findings))
		e.findings = append(e.findings, f)
	}
	for i := 0; i < weak; i++ {
		add(fmt.Sprintf("weak-%03d", i), detect.Low, time.Duration(i)*time.Minute)
	}
	add("the-strong-one", detect.Critical, 100*time.Hour)
	if len(e.findings) != base+weak+1 {
		t.Fatal("the findings were not added")
	}
	return e, node
}

func TestAnIncidentViewCutsAtExactlyTwoHundredAndPutsStrongFindingsFirst(t *testing.T) {
	e, _ := withFindings(t, 250)
	mk := func(n int) incident.Incident {
		inc := incident.Incident{ID: "INC-x"}
		for i := 0; i < n-1; i++ {
			inc.Findings = append(inc.Findings, fmt.Sprintf("weak-%03d", i))
		}
		return incident.Incident{ID: inc.ID, Findings: append(inc.Findings, "the-strong-one")}
	}
	for n, want := range map[int]int{200: 0, 201: 1, 250: 50} {
		v := e.cloneIncident(mk(n))
		if v.FindingsNotShown != want || len(v.Findings) != n-want {
			t.Errorf("%d findings: %d listed, %d not shown", n, len(v.Findings), v.FindingsNotShown)
		}
		if n > 200 && v.Findings[0] != "the-strong-one" {
			t.Errorf("%d findings: the strong one, though last in time, comes first: %v", n, v.Findings[:2])
		}
	}
}

func TestAnEntityViewCutsAtExactlyFiftyAndPutsStrongFindingsFirst(t *testing.T) {
	before, _ := engine(t).Entity("user:deploy@web1")
	have := len(before.Findings)
	for weak, want := range map[int]int{MaxEntityFindings - have - 1: 0, MaxEntityFindings - have: 1, 80: 80 + have + 1 - MaxEntityFindings} {
		e, node := withFindings(t, weak)
		v, err := e.Entity(node)
		if err != nil {
			t.Fatal(err)
		}
		if v.FindingsMore != want || len(v.Findings) != min(MaxEntityFindings, have+weak+1) {
			t.Errorf("%d added: %d listed, %d more", weak, len(v.Findings), v.FindingsMore)
		}
		if !slices.Contains(v.Findings, "the-strong-one") || v.Findings[0] != "the-strong-one" {
			t.Errorf("%d added: the strongest finding, though latest, is listed first: %v", weak, v.Findings[:2])
		}
	}
}
