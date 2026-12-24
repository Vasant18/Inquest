package detect_test

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Vasant18/inquest/detect"
	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/graph"
	"github.com/Vasant18/inquest/incident"
	"github.com/Vasant18/inquest/internal/fixture"
)

type analysed struct {
	an  detect.Analysis
	res incident.Result
}

func analyse(evs []event.Event, hosts map[string][]string, cfg detect.Config) analysed {
	evs = slices.Clone(evs)
	event.Sort(evs)
	g := graph.Build(evs, hosts)
	an := detect.Analyse(detect.Input{Events: evs, Graph: g, Config: cfg})
	return analysed{an, incident.Assemble(incident.Input{Events: evs, Graph: g, Findings: an.All})}
}

// A flood: a user with a normal history logs in from a new address, over and
// over, each a finding of its own.
func flood(n int, at time.Duration) []event.Event {
	var evs []event.Event
	for i := 0; i < n; i++ {
		evs = append(evs, event.Event{ID: fmt.Sprintf("flood%07d", i), Kind: event.AuthOK, Host: "web1", Source: "flood", User: "admin", SrcIP: fmt.Sprintf("2001:db8::%x", i+1),
			Time: fixture.Start.Add(at + time.Duration(i)*time.Millisecond), PID: 1,
			Attrs: map[string]string{"service": "sshd"}, Raw: event.Raw{Source: "flood", Line: i + 1, Text: "flood"}})
	}
	return evs
}

// conclusion is everything an incident says about the attack: when it began,
// how it got in, who and what it reached, and what to restore. With names, it
// also holds the incident's own ID and the findings it is made of.
func conclusion(r incident.Result, withFindings bool) any {
	var out []any
	for _, inc := range r.Incidents {
		c := []any{inc.Onset, inc.Initial, inc.Hosts, inc.Principals, inc.Radius, inc.Recovery, inc.Remediation, inc.First}
		if withFindings {
			c = append(c, inc.ID, inc.Findings, inc.Rules, inc.Last, inc.Summary)
		}
		out = append(out, c)
	}
	return out
}

func TestAFloodOfFindingsChangesNoConclusion(t *testing.T) {
	n := 100000
	if testing.Short() {
		n = 5000
	}
	base, hosts := fixture.Case()
	plain := analyse(base, hosts, detect.Config{})
	for name, at := range map[string]time.Duration{"far from the attack": fixture.H(70), "inside the backup system's reach": fixture.H(45)} {
		flooded := analyse(append(slices.Clone(base), flood(n, at)...), hosts, detect.Config{})
		if len(flooded.an.All) != len(plain.an.All)+n {
			t.Fatalf("%s: every finding is kept for analysis: %d, want %d", name, len(flooded.an.All), len(plain.an.All)+n)
		}
		if len(flooded.an.Reported) >= len(flooded.an.All) || len(flooded.an.Reported) > len(plain.an.Reported)+1100 {
			t.Fatalf("%s: the report is cut: %d of %d", name, len(flooded.an.Reported), len(flooded.an.All))
		}
		// The incident, its onset, principals, blast radius and recovery points are what they were.
		if len(flooded.res.Incidents) != 1 || !reflect.DeepEqual(conclusion(plain.res, false), conclusion(flooded.res, false)) {
			t.Fatalf("%s: a flood of weak findings changed the conclusion:\n%v\n%v", name, conclusion(plain.res, false), conclusion(flooded.res, false))
		}
		if far := name == "far from the attack"; far != reflect.DeepEqual(conclusion(plain.res, true), conclusion(flooded.res, true)) {
			t.Errorf("%s: a flood far away leaves the incident as it was; one inside the linking window joins it", name)
		}
		// The lateral move is found, and the report says what it cut.
		lateral, notes := 0, 0
		for _, f := range flooded.an.Reported {
			switch {
			case f.Rule == "lateral-movement":
				lateral++
			case f.Attrs["limited"] == "yes" && f.Rule == "first-seen-login":
				notes++
				if f.Attrs["dropped"] == "" || f.Strong() || f.Severity != detect.Low {
					t.Errorf("%+v", f)
				}
			}
		}
		if lateral != 1 || notes != 1 {
			t.Fatalf("%s: %d lateral moves and %d cut notes in the report", name, lateral, notes)
		}
	}
	// Run is what a report lists.
	flooded := analyse(append(slices.Clone(base), flood(n, fixture.H(70))...), hosts, detect.Config{})
	evs := append(slices.Clone(base), flood(n, fixture.H(70))...)
	event.Sort(evs)
	if got := detect.Run(detect.Input{Events: evs, Graph: graph.Build(evs, hosts)}); len(got) != len(flooded.an.Reported) {
		t.Errorf("Run gives %d, the report has %d", len(got), len(flooded.an.Reported))
	}
}

func TestACapKeepsTheEarliestFindingOfEveryRuleAndHost(t *testing.T) {
	base, hosts := fixture.Case()
	// A cap of one keeps one finding a rule, but the earliest of each host is kept too.
	flooded := analyse(append(slices.Clone(base), flood(300, fixture.H(70))...), hosts, detect.Config{MaxFindings: 1})
	firstOn := map[string]detect.Finding{}
	strongOn := map[string]detect.Finding{}
	for _, f := range flooded.an.All {
		if f.Attrs["limited"] == "yes" {
			continue
		}
		if _, ok := firstOn[f.Host]; !ok {
			firstOn[f.Host] = f
		}
		if _, ok := strongOn[f.Host]; !ok && f.Strong() {
			strongOn[f.Host] = f
		}
	}
	listed := map[string]bool{}
	for _, f := range flooded.an.Reported {
		listed[f.ID] = true
	}
	for h, f := range firstOn {
		if !listed[f.ID] {
			t.Errorf("the earliest finding on %s, %s, was cut", h, f.Rule)
		}
	}
	for h, f := range strongOn {
		if !listed[f.ID] {
			t.Errorf("the earliest strong finding on %s, %s, was cut", h, f.Rule)
		}
	}
	// The earliest of a rule is kept though weaker and later ones are stronger.
	earliest := map[string]detect.Finding{}
	for _, f := range flooded.an.All {
		if _, ok := earliest[f.Rule]; !ok {
			earliest[f.Rule] = f
		}
	}
	for rule, f := range earliest {
		if !listed[f.ID] {
			t.Errorf("the earliest %s finding was cut", rule)
		}
	}
}

func TestAFindingsLimitOfOneStillReportsTheTruth(t *testing.T) {
	base, hosts := fixture.Case()
	small := analyse(base, hosts, detect.Config{MaxFindings: 1})
	full := analyse(base, hosts, detect.Config{})
	if !reflect.DeepEqual(conclusion(small.res, true), conclusion(full.res, true)) {
		t.Fatal("the report limit changed what the incident says")
	}
	if len(small.an.All) != len(full.an.All) {
		t.Fatalf("%d findings for analysis against %d", len(small.an.All), len(full.an.All))
	}
}
