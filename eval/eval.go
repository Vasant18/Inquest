// Package eval runs the engine over simulated scenarios and scores it against
// what really happened.
package eval

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/inquest/casefile"
	"github.com/Vasant18/inquest/incident"
	"github.com/Vasant18/inquest/query"
	"github.com/Vasant18/inquest/sim"
)

// Case is a scenario ingested and analysed.
type Case struct {
	Dir      string
	Result   *sim.Result
	Case     *casefile.Case
	Engine   *query.Engine
	Analysis time.Duration
	// Malicious maps event IDs the attacker caused.
	Malicious map[string]bool
	// Initial is the event ID of the way in, when there was one to see.
	Initial string
}

// Build generates a scenario, writes it under dir, ingests it as a case and analyses it.
func Build(dir, scenario string, seed uint64) (*Case, error) {
	res, err := sim.Generate(scenario, seed)
	if err != nil {
		return nil, err
	}
	if err := sim.Write(res, filepath.Join(dir, "evidence")); err != nil {
		return nil, err
	}
	c, err := casefile.Create(filepath.Join(dir, "case"), fmt.Sprintf("%s-%d", scenario, seed), sim.Hosts)
	if err != nil {
		return nil, err
	}
	for _, f := range res.Files {
		o := casefile.Options{Parser: f.Parser, Host: f.Host, Year: 2026, Zone: "UTC"}
		if _, err := c.Add(filepath.Join(dir, "evidence", f.Path), o); err != nil {
			return nil, fmt.Errorf("%s: %w", f.Path, err)
		}
	}
	if err := c.Save(); err != nil {
		return nil, err
	}
	out := &Case{Dir: dir, Result: res, Case: c, Malicious: map[string]bool{}}
	start := time.Now()
	out.Engine = query.New(c.Events, c.Meta.Hosts, query.Config{})
	out.Analysis = time.Since(start)
	at := map[sim.Ref]string{}
	for _, e := range c.Events {
		at[sim.Ref{Source: e.Raw.Source, Line: e.Raw.Line}] = e.ID
	}
	for _, r := range res.Truth.Malicious {
		if id, ok := at[r]; ok {
			out.Malicious[id] = true
		}
	}
	if res.Truth.Initial != nil {
		out.Initial = at[*res.Truth.Initial]
	}
	return out, nil
}

// Cleanup removes the files Build wrote.
func (c *Case) Cleanup() { os.RemoveAll(c.Dir) }

// PR is precision and recall over sets.
type PR struct {
	Want, Got, Hit int
	Precision      float64
	Recall         float64
}

func score(want, got int, hitWant, hitGot int) PR {
	p := PR{Want: want, Got: got, Hit: hitWant, Precision: 1, Recall: 1}
	if got > 0 {
		p.Precision = float64(hitGot) / float64(got)
	}
	if want > 0 {
		p.Recall = float64(hitWant) / float64(want)
	}
	return p
}

// Score is what the engine got right in one scenario.
type Score struct {
	Scenario string
	Seed     uint64
	Incident bool
	Detected bool
	// FalseIncidents counts incidents that involve nothing the attacker did.
	FalseIncidents int
	// StrongNoise counts strong findings that cite no attacker event.
	StrongNoise int
	Findings    int
	// InitialKnown is false when there was no way in to find.
	InitialKnown   bool
	InitialCorrect bool
	InitialNote    string
	Users          PR
	Addresses      PR
	Direct         PR
	Reached        PR
	Exposed        PR
	// Recovery counts exact matches and the number the truth lists, and unsafe picks.
	RecoveryWant, RecoveryExact, RecoveryUnsafe int
	Analysis                                    time.Duration
	Events                                      int
	Notes                                       []string
}

// Evaluate scores the engine's answer.
func Evaluate(c *Case) Score {
	tr := c.Result.Truth
	e := c.Engine
	s := Score{Scenario: tr.Scenario, Seed: tr.Seed, Incident: tr.Incident, Analysis: c.Analysis, Events: len(e.CaseEvents())}
	fs := e.AllFindings()
	s.Findings = len(fs)
	for _, f := range fs {
		if !f.Strong() {
			continue
		}
		if !slices.ContainsFunc(f.Events, func(id string) bool { return c.Malicious[id] }) {
			s.StrongNoise++
		}
	}
	var matched []incident.Incident
	for _, inc := range e.Result().Incidents {
		hit := false
		for _, fid := range inc.Findings {
			for _, f := range fs {
				if f.ID == fid && slices.ContainsFunc(f.Events, func(id string) bool { return c.Malicious[id] }) {
					hit = true
				}
			}
		}
		if hit {
			matched = append(matched, inc)
		} else {
			s.FalseIncidents++
		}
	}
	s.Detected = len(matched) > 0
	if !tr.Incident || !s.Detected {
		return s
	}
	slices.SortFunc(matched, func(a, b incident.Incident) int { return a.Onset.Compare(b.Onset) })
	if tr.Initial != nil {
		s.InitialKnown = true
		in := matched[0].Initial
		s.InitialCorrect = in.Seen && in.Event == c.Initial
		switch {
		case s.InitialCorrect:
		case !in.Seen:
			s.InitialNote = "the way in was not seen: " + in.Summary
		default:
			s.InitialNote = fmt.Sprintf("named %s, not the login that let the attacker in", in.Rule)
		}
	}
	var direct, reached, exposed []incident.Item
	var userIDs, addrIDs []string
	var rec []incident.RecoveryPoint
	for _, inc := range matched {
		userIDs = append(userIDs, inc.Principals.Users...)
		addrIDs = append(addrIDs, inc.Principals.Addresses...)
		direct = append(direct, inc.Radius.Direct...)
		reached = append(reached, inc.Radius.Reached...)
		exposed = append(exposed, inc.Radius.Exposed...)
		rec = append(rec, inc.Recovery...)
	}
	s.Users = sets(tr.Users, userIDs)
	for i, a := range addrIDs {
		if !strings.HasPrefix(a, "ip:") {
			addrIDs[i] = "ip:" + a
		}
	}
	s.Addresses = sets(tr.Addresses, addrIDs)
	s.Direct, s.Reached, s.Exposed = ring(tr.Direct, direct), ring(tr.Reached, reached), ring(tr.Exposed, exposed)
	unsafe := map[string]bool{}
	for _, id := range tr.Unsafe {
		unsafe[id] = true
	}
	got := map[string]string{}
	for _, r := range rec {
		v := r.Snapshot
		if r.Rebuild {
			v = "rebuild"
		}
		got[r.Host+" "+r.Asset] = v
		if unsafe[r.Snapshot] {
			s.RecoveryUnsafe++
		}
	}
	for k, want := range tr.Recovery {
		s.RecoveryWant++
		if got[k] == want {
			s.RecoveryExact++
		} else {
			s.Notes = append(s.Notes, fmt.Sprintf("recovery %s: engine %q, truth %q", k, got[k], want))
		}
	}
	return s
}

func sets(want, got []string) PR {
	hitWant, hitGot := 0, 0
	for _, w := range want {
		if slices.Contains(got, w) {
			hitWant++
		}
	}
	seen := map[string]bool{}
	n := 0
	for _, g := range got {
		if seen[g] {
			continue
		}
		seen[g] = true
		n++
		if slices.Contains(want, g) {
			hitGot++
		}
	}
	return score(len(want), n, hitWant, hitGot)
}

// covers is true when an engine item stands for a node of the truth: it is that
// node, or a directory the engine grouped it under.
func covers(it incident.Item, node string) bool {
	if it.Node == node {
		return true
	}
	return it.Grouped && strings.HasPrefix(node, strings.TrimSuffix(it.Node, "/")+"/")
}

func ring(want []string, got []incident.Item) PR {
	hitWant, hitGot := 0, 0
	for _, w := range want {
		if slices.ContainsFunc(got, func(it incident.Item) bool { return covers(it, w) }) {
			hitWant++
		}
	}
	for _, it := range got {
		if slices.ContainsFunc(want, func(w string) bool { return covers(it, w) }) {
			hitGot++
		}
	}
	return score(len(want), len(got), hitWant, hitGot)
}
