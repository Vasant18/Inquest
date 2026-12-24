// Package incident turns findings into incidents: which findings belong
// together, when the attack began and how it got in, who and what it
// controlled, what it touched, and which backup is the last clean one. All of
// it comes from the findings, the graph and the events; none of it from a model.
package incident

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Vasant18/inquest/detect"
	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/graph"
)

// Config sets how findings are grouped and how far back a backup must be.
type Config struct {
	// Gap is the longest time between two findings about the same thing
	// (an address, a process, a file) for them to be one incident.
	Gap time.Duration
	// HostGap is the same for two findings on one host that share nothing else.
	HostGap time.Duration
	// Margin is how long before the onset a backup must have been taken.
	Margin time.Duration
	// MaxItems bounds each ring of the blast radius; more files are grouped by directory.
	MaxItems int
}

func (c Config) withDefaults() Config {
	if c.Gap == 0 {
		c.Gap = 24 * time.Hour
	}
	if c.HostGap == 0 {
		c.HostGap = 6 * time.Hour
	}
	if c.Margin == 0 {
		c.Margin = time.Hour
	}
	if c.MaxItems == 0 {
		c.MaxItems = 200
	}
	return c
}

// Input is what assembly reads.
type Input struct {
	Events   []event.Event
	Graph    *graph.Graph
	Findings []detect.Finding
	Config   Config
}

// Result is the incidents, and the findings that did not become one.
type Result struct {
	Incidents []Incident
	// Notices are findings in no incident: groups with nothing strong in them.
	Notices []detect.Finding
}

// Initial is how the attacker got in.
type Initial struct {
	Finding string
	Rule    string
	Host    string
	Time    time.Time
	Event   string
	Summary string
	// Seen is false when the earliest strong finding is not an initial-access
	// one: the way in was not seen, and Summary says what was seen first.
	Seen bool
}

// Principals are what the attacker controlled, as graph node IDs.
type Principals struct {
	Users     []string
	Sessions  []string
	Processes []string
	Addresses []string
}

// Item is one thing in the blast radius.
type Item struct {
	Node   string
	Kind   string
	Host   string
	What   string
	Count  int
	First  time.Time
	Last   time.Time
	Events []string
	// Grouped means this stands for many files in one directory.
	Grouped bool
}

// Radius is everything the attack touched, in three rings.
type Radius struct {
	// Direct is what compromised processes and sessions changed, read or contacted.
	Direct []Item
	// Reached is the hosts the attack got to from others.
	Reached []Item
	// Exposed is credentials that were read: what they unlock is at risk even if nothing used them yet.
	Exposed []Item
	// Dropped counts items left out of a ring because it was full.
	Dropped map[string]int
}

// Incident is one attack, as far as the evidence shows it.
type Incident struct {
	ID          string
	Summary     string
	Severity    detect.Severity
	Findings    []string
	Rules       []string
	First       time.Time
	Last        time.Time
	Onset       time.Time
	Initial     Initial
	Hosts       []string
	Principals  Principals
	Radius      Radius
	Recovery    []RecoveryPoint
	Remediation []Step
}

type asm struct {
	cfg      Config
	g        *graph.Graph
	events   []event.Event
	byID     map[string]*event.Event
	findings []detect.Finding
}

// Assemble groups findings into incidents.
func Assemble(in Input) Result {
	a := &asm{cfg: in.Config.withDefaults(), g: in.Graph, events: in.Events, findings: slices.Clone(in.Findings), byID: map[string]*event.Event{}}
	for i := range a.events {
		a.byID[a.events[i].ID] = &a.events[i]
	}
	if a.g == nil {
		a.g = graph.Build(a.events, nil)
	}
	sort.SliceStable(a.findings, func(i, j int) bool {
		if !a.findings[i].First.Equal(a.findings[j].First) {
			return a.findings[i].First.Before(a.findings[j].First)
		}
		return a.findings[i].ID < a.findings[j].ID
	})
	var res Result
	for _, group := range a.cluster() {
		var fs []detect.Finding
		strong := false
		for _, i := range group {
			fs = append(fs, a.findings[i])
			strong = strong || a.findings[i].Strong()
		}
		if !strong {
			res.Notices = append(res.Notices, fs...)
			continue
		}
		res.Incidents = append(res.Incidents, a.build(fs))
	}
	sort.SliceStable(res.Incidents, func(i, j int) bool {
		if !res.Incidents[i].Onset.Equal(res.Incidents[j].Onset) {
			return res.Incidents[i].Onset.Before(res.Incidents[j].Onset)
		}
		return res.Incidents[i].ID < res.Incidents[j].ID
	})
	return res
}

// linkable says whether sharing this graph node ties two findings together.
// A host is too common, a root account and an address of one of our own hosts
// are too, and a file is shared by whoever reads it.
func (a *asm) linkable(n string) bool {
	switch {
	case strings.HasPrefix(n, "host:"):
		return false
	case strings.HasPrefix(n, "user:root@"):
		return false
	case strings.HasPrefix(n, "ip:"):
		return a.g.HostOf(strings.TrimPrefix(n, "ip:")) == ""
	}
	return true
}

// cluster groups finding indexes. Two findings are in one incident if they
// share a node that ties them and are close in time, if they are on one host
// close in time, or if one is the lateral move that connects them.
func (a *asm) cluster() [][]int {
	parent := make([]int, len(a.findings))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	union := func(i, j int) {
		if ri, rj := find(i), find(j); ri != rj {
			if ri < rj {
				parent[rj] = ri
			} else {
				parent[ri] = rj
			}
		}
	}
	near := func(i, j int, gap time.Duration) bool {
		x, y := a.findings[i], a.findings[j]
		if y.First.Before(x.First) {
			x, y = y, x
		}
		return y.First.Sub(x.Last) <= gap
	}
	// Findings are in time order, so each is compared with the ones before it
	// that share a node or a host.
	byNode := map[string][]int{}
	byHost := map[string][]int{}
	for i, f := range a.findings {
		seen := map[string]bool{}
		for _, n := range f.Entities {
			if !a.linkable(n) || seen[n] {
				continue
			}
			seen[n] = true
			for _, j := range byNode[n] {
				if near(i, j, a.cfg.Gap) {
					union(i, j)
				}
			}
			byNode[n] = append(byNode[n], i)
		}
		if f.Host != "" {
			for _, j := range byHost[f.Host] {
				// The backup system often notices long after the attack, so a verdict on a host joins
				// whatever happened there within the longer gap.
				gap := a.cfg.HostGap
				if f.Rule == "backup-verdict" || a.findings[j].Rule == "backup-verdict" {
					gap = a.cfg.Gap
				}
				if near(i, j, gap) {
					union(i, j)
				}
			}
			byHost[f.Host] = append(byHost[f.Host], i)
		}
	}
	// A lateral move joins the attack on the host it came from to the attack on the host it reached.
	for i, f := range a.findings {
		if f.Rule != "lateral-movement" {
			continue
		}
		from, to := f.Attrs["from"], f.Attrs["to"]
		for j, g := range a.findings {
			switch {
			case g.Host == from && g.Strong() && f.First.Sub(g.Last) <= a.cfg.Gap:
				union(i, j)
			case g.Host == to && !g.First.Before(f.First) && g.First.Sub(f.Last) <= a.cfg.HostGap:
				union(i, j)
			}
		}
	}
	groups := map[int][]int{}
	for i := range a.findings {
		groups[find(i)] = append(groups[find(i)], i)
	}
	var out [][]int
	for _, g := range groups {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

func (a *asm) build(fs []detect.Finding) Incident {
	inc := Incident{}
	h := sha256.New()
	for _, f := range fs {
		inc.Findings = append(inc.Findings, f.ID)
		h.Write([]byte(f.ID + "\x00"))
		if !slices.Contains(inc.Rules, f.Rule) {
			inc.Rules = append(inc.Rules, f.Rule)
		}
		if f.Severity > inc.Severity {
			inc.Severity = f.Severity
		}
		if inc.First.IsZero() || f.First.Before(inc.First) {
			inc.First = f.First
		}
		if f.Last.After(inc.Last) {
			inc.Last = f.Last
		}
	}
	inc.ID = "INC-" + hex.EncodeToString(h.Sum(nil)[:4])
	sort.Strings(inc.Rules)
	inc.Initial, inc.Onset = a.onset(fs)
	a.principals(&inc, fs)
	a.radius(&inc, fs)
	a.recovery(&inc, fs)
	a.remediate(&inc, fs)
	inc.Summary = a.summary(&inc, fs)
	return inc
}

// onset finds when the attack began and how it got in. The onset is the
// earliest strong finding; the initial access is the earliest strong
// initial-access finding, or, if there is none, what was seen first.
func (a *asm) onset(fs []detect.Finding) (Initial, time.Time) {
	// Findings are in time order, so the first of each kind is the earliest.
	var firstStrong, initial *detect.Finding
	for i := range fs {
		f := &fs[i]
		if !f.Strong() {
			continue
		}
		if firstStrong == nil {
			firstStrong = f
		}
		if initial == nil && f.Stage == detect.Initial {
			initial = f
		}
	}
	onset := firstStrong.First
	pick := initial
	seen := initial != nil && !initial.First.After(onset)
	if !seen {
		pick = firstStrong
	}
	in := Initial{Finding: pick.ID, Rule: pick.Rule, Host: pick.Host, Time: pick.First, Summary: pick.Summary, Seen: seen}
	if len(pick.Events) > 0 {
		in.Event = pick.Events[0]
	}
	// A guessing run is cited from its first attempt, but it got in at the login that worked.
	if pick.Stage == detect.Initial {
		for _, id := range pick.Events {
			if e := a.byID[id]; e != nil && e.Kind == event.AuthOK {
				in.Event, in.Time = id, e.Time
				break
			}
		}
	}
	if !seen {
		in.Summary = "no initial-access finding came first; the earliest sign was: " + pick.Summary
	}
	return in, onset
}

func (a *asm) summary(inc *Incident, fs []detect.Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: ", strings.Join(inc.Hosts, ", "))
	if inc.Initial.Seen {
		fmt.Fprintf(&b, "got in at %s (%s)", inc.Initial.Time.Format("2006-01-02 15:04"), inc.Initial.Rule)
	} else {
		fmt.Fprintf(&b, "first sign at %s (%s), way in not seen", inc.Initial.Time.Format("2006-01-02 15:04"), inc.Initial.Rule)
	}
	if len(inc.Hosts) > 1 {
		fmt.Fprintf(&b, ", reached %s", plural(len(inc.Hosts), "host"))
	}
	fmt.Fprintf(&b, "; %s", joinRules(inc.Rules, 6))
	return event.Cut(event.Printable(b.String()), 400)
}

func joinRules(rs []string, max int) string {
	if len(rs) > max {
		return strings.Join(rs[:max], ", ") + fmt.Sprintf(" and %d more", len(rs)-max)
	}
	return strings.Join(rs, ", ")
}

func plural(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %ss", n, one)
}
