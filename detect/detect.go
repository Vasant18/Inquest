// Package detect finds what is wrong in a case's events with fixed rules.
// Each rule says what it saw and which events show it; none uses a model, and
// the same case always gives the same findings.
package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/graph"
)

// Severity ranks a finding.
type Severity int

const (
	Low Severity = iota + 1
	Medium
	High
	Critical
)

func (s Severity) String() string {
	switch s {
	case Low:
		return "low"
	case Medium:
		return "medium"
	case High:
		return "high"
	case Critical:
		return "critical"
	}
	return "unknown"
}

// Stage is where in an attack a finding sits.
type Stage string

const (
	Initial     Stage = "initial-access"
	Execution   Stage = "execution"
	Persistence Stage = "persistence"
	Privilege   Stage = "privilege-escalation"
	Credential  Stage = "credential-access"
	Evasion     Stage = "defense-evasion"
	C2          Stage = "command-and-control"
	Exfil       Stage = "exfiltration"
	Impact      Stage = "impact"
	Lateral     Stage = "lateral-movement"
	Forgery     Stage = "evidence-forgery"
)

// MaxEvents bounds the event IDs a finding keeps; Count is the full number.
const MaxEvents = 50

// Finding is one thing a rule saw.
type Finding struct {
	ID        string
	Rule      string
	Severity  Severity
	Stage     Stage
	Technique string
	Summary   string
	Host      string
	// Entities are the graph nodes the finding is about.
	Entities []string
	// Events are the evidence, oldest first, at most MaxEvents.
	Events     []string
	Count      int
	First      time.Time
	Last       time.Time
	Confidence float64
	Attrs      map[string]string
}

// Config sets the thresholds. Zero fields take the defaults.
type Config struct {
	// BaselineUntil ends the period taken as normal. Zero means the first
	// day of the case, or a third of it if it is shorter than three days.
	BaselineUntil time.Time

	BruteFails  int           // failed logins from one address
	BruteWindow time.Duration // within this long
	BruteAfter  time.Duration // a login this soon after the last one

	DownloadWindow time.Duration // download, make executable, run

	MassFiles   int           // file changes by one actor
	MassWindow  time.Duration // within this long
	MassRenames int           // renames to a new name or extension
	MassDeletes int           // deletes, with no other sign

	BeaconMin         int
	BeaconCV          float64 // spread of the gaps, as a fraction of their mean
	BeaconMinInterval time.Duration
	BeaconMaxInterval time.Duration

	EgressBytes  int64
	EgressWindow time.Duration

	MaxFindings int // findings kept from one rule

	ArchiveFiles      int           // files an archiver reads
	ArchiveCandidates int           // archiver runs checked on one host
	UploadWindow      time.Duration // from the archive to its upload

	// Disable turns rules off by name.
	Disable map[string]bool
}

func (c Config) withDefaults() Config {
	def := func(p *int, v int) {
		if *p == 0 {
			*p = v
		}
	}
	defD := func(p *time.Duration, v time.Duration) {
		if *p == 0 {
			*p = v
		}
	}
	def(&c.BruteFails, 10)
	defD(&c.BruteWindow, 10*time.Minute)
	defD(&c.BruteAfter, time.Hour)
	defD(&c.DownloadWindow, 30*time.Minute)
	def(&c.MassFiles, 50)
	defD(&c.MassWindow, 2*time.Minute)
	def(&c.MassRenames, 20)
	def(&c.MassDeletes, 100)
	def(&c.BeaconMin, 8)
	if c.BeaconCV == 0 {
		c.BeaconCV = 0.25
	}
	defD(&c.BeaconMinInterval, 5*time.Second)
	defD(&c.BeaconMaxInterval, 6*time.Hour)
	if c.EgressBytes == 0 {
		c.EgressBytes = 50 << 20
	}
	defD(&c.EgressWindow, time.Hour)
	def(&c.MaxFindings, 1000)
	def(&c.ArchiveFiles, 10)
	def(&c.ArchiveCandidates, 2000)
	defD(&c.UploadWindow, 30*time.Minute)
	return c
}

// Input is what the rules read.
type Input struct {
	Events []event.Event
	Graph  *graph.Graph
	Config Config
}

// run is the state every rule shares.
type run struct {
	cfg    Config
	g      *graph.Graph
	events []event.Event
	// real excludes indicators, which are not dated.
	real  []int
	start time.Time
	end   time.Time
	cut   time.Time
	iocs  iocSet
	base  *baseline
}

type rule struct {
	name string
	fn   func(*run) []Finding
}

// firstStage rules read events; the second reads what the first found.
var firstStage = []rule{
	{"brute-force-then-login", (*run).bruteForce},
	{"login-from-indicator", (*run).loginFromIndicator},
	{"first-seen-login", (*run).firstSeenLogin},
	{"webserver-shell", (*run).webserverShell},
	{"privilege-escalation", (*run).privilegeEscalation},
	{"exec-from-writable", (*run).execFromWritable},
	{"download-and-run", (*run).downloadAndRun},
	{"persistence", (*run).persistence},
	{"credential-access", (*run).credentialAccess},
	{"defense-evasion", (*run).defenseEvasion},
	{"indicator-traffic", (*run).indicatorTraffic},
	{"beaconing", (*run).beaconing},
	{"large-egress", (*run).largeEgress},
	{"archive-and-upload", (*run).archiveAndUpload},
	{"mass-file-change", (*run).massFileChange},
	{"backup-verdict", (*run).backupVerdict},
	{"ambiguous-log-line", (*run).ambiguousLines},
}

// Rules lists the rule names.
func Rules() []string {
	out := []string{}
	for _, r := range firstStage {
		out = append(out, r.name)
	}
	return append(out, "lateral-movement")
}

// Analysis is the rules' answer in two forms. All is every finding, which is
// what lateral movement, incident assembly, onset, principals and the blast
// radius read: no limit on what is reported may change what is concluded.
// Reported is what a person is shown: a rule that fired more than MaxFindings
// times has its strongest kept, with the earliest finding of every rule and of
// every host, and one note saying how many were left out.
type Analysis struct {
	All      []Finding
	Reported []Finding
}

// Analyse applies every rule to the case.
func Analyse(in Input) Analysis {
	// The rules read events in time order, so they are put in it here.
	evs := slices.Clone(in.Events)
	event.Sort(evs)
	r := &run{cfg: in.Config.withDefaults(), g: in.Graph, events: evs}
	if r.g == nil {
		r.g = graph.Build(evs, nil)
	}
	r.prepare()
	var all []Finding
	for _, ru := range firstStage {
		if r.cfg.Disable[ru.name] {
			continue
		}
		all = append(all, finish(ru.name, ru.fn(r))...)
	}
	if !r.cfg.Disable["lateral-movement"] {
		// Lateral movement reads every first-stage finding, not a capped list.
		all = append(all, finish("lateral-movement", r.lateralMovement(all))...)
	}
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if !a.First.Equal(b.First) {
			return a.First.Before(b.First)
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.ID < b.ID
	})
	return Analysis{All: all, Reported: r.report(all)}
}

// Run applies every rule to the case and returns what a report lists.
func Run(in Input) []Finding { return Analyse(in).Reported }

// maxHostsKept bounds the hosts a report adds findings for.
var maxHostsKept = 2000

// report caps each rule's findings at MaxFindings, strongest first, but keeps
// the earliest finding of each rule and of each host, and the earliest strong
// one of each host, so a flood cannot cap away where an attack began. A note
// per rule says what was left out.
func (r *run) report(all []Finding) []Finding {
	byRule := map[string][]int{}
	var rules []string
	for i, f := range all {
		if _, ok := byRule[f.Rule]; !ok {
			rules = append(rules, f.Rule)
		}
		byRule[f.Rule] = append(byRule[f.Rule], i)
	}
	keep := make([]bool, len(all))
	capped := map[string]bool{}
	for _, rule := range rules {
		idx := byRule[rule]
		if len(idx) <= r.cfg.MaxFindings {
			for _, i := range idx {
				keep[i] = true
			}
			continue
		}
		capped[rule] = true
		keep[idx[0]] = true // the earliest of the rule: all is in time order
		strongest := slices.Clone(idx)
		sort.SliceStable(strongest, func(a, b int) bool {
			if all[strongest[a]].Severity != all[strongest[b]].Severity {
				return all[strongest[a]].Severity > all[strongest[b]].Severity
			}
			return all[strongest[a]].First.Before(all[strongest[b]].First)
		})
		for _, i := range strongest[:r.cfg.MaxFindings] {
			keep[i] = true
		}
	}
	// The earliest finding of each host, and its earliest strong one.
	firstOf, firstStrong := map[string]int{}, map[string]int{}
	for i, f := range all {
		if f.Attrs["limited"] == "yes" {
			continue
		}
		if _, ok := firstOf[f.Host]; !ok {
			firstOf[f.Host] = i
		}
		if _, ok := firstStrong[f.Host]; !ok && f.Strong() {
			firstStrong[f.Host] = i
		}
	}
	hosts := make([]string, 0, len(firstOf))
	for h := range firstOf {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for n, h := range hosts {
		if n >= maxHostsKept {
			break
		}
		keep[firstOf[h]] = true
		if i, ok := firstStrong[h]; ok {
			keep[i] = true
		}
	}
	var out []Finding
	for i, f := range all {
		if keep[i] {
			out = append(out, f)
		}
	}
	for _, rule := range rules {
		if !capped[rule] {
			continue
		}
		var left []Finding
		for _, i := range byRule[rule] {
			if !keep[i] {
				left = append(left, all[i])
			}
		}
		if len(left) == 0 {
			continue
		}
		note := Finding{
			Rule: rule, Severity: Low, Stage: left[0].Stage, Technique: left[0].Technique, Host: left[0].Host, Confidence: 1,
			Summary: fmt.Sprintf("%s produced %d findings; %d are listed and %d are not shown (every one is still used to assemble incidents)", rule, len(byRule[rule]), len(byRule[rule])-len(left), len(left)),
			First:   left[0].First, Last: left[len(left)-1].Last, Count: len(left),
			Events: slices.Clone(left[0].Events[:min(len(left[0].Events), 3)]),
			Attrs:  map[string]string{"limited": "yes", "dropped": fmt.Sprint(len(left))},
		}
		out = append(out, finish(rule, []Finding{note})...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if !a.First.Equal(b.First) {
			return a.First.Before(b.First)
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.ID < b.ID
	})
	return out
}

func finish(rule string, fs []Finding) []Finding {
	for i := range fs {
		f := &fs[i]
		f.Rule = rule
		// The oldest and the newest evidence matter most.
		if len(f.Events) > MaxEvents {
			f.Events = append(slices.Clone(f.Events[:MaxEvents/2]), f.Events[len(f.Events)-MaxEvents/2:]...)
		}
		h := sha256.New()
		h.Write([]byte(rule + "\x00" + f.Host + "\x00"))
		for _, id := range f.Events {
			h.Write([]byte(id + "\x00"))
		}
		f.ID = rule + "-" + hex.EncodeToString(h.Sum(nil)[:4])
		f.Summary = event.Cut(event.Printable(f.Summary), 400)
		if f.Confidence == 0 {
			f.Confidence = 0.8
		}
	}
	return fs
}

func (r *run) prepare() {
	for i := range r.events {
		if r.events[i].Kind == event.IOC {
			continue
		}
		r.real = append(r.real, i)
	}
	if len(r.real) > 0 {
		r.start, r.end = r.events[r.real[0]].Time, r.events[r.real[len(r.real)-1]].Time
		for _, i := range r.real {
			t := r.events[i].Time
			if t.Before(r.start) {
				r.start = t
			}
			if t.After(r.end) {
				r.end = t
			}
		}
	}
	r.cut = r.cfg.BaselineUntil
	if r.cut.IsZero() {
		span := r.end.Sub(r.start)
		d := 24 * time.Hour
		if span < 3*d {
			d = span / 3
		}
		r.cut = r.start.Add(d)
	}
	r.iocs = newIOCSet(r.events)
	r.base = newBaseline(r)
}

// each calls fn for every event that is not an indicator, in time order.
func (r *run) each(fn func(e *event.Event)) {
	for _, i := range r.real {
		fn(&r.events[i])
	}
}

// ofKind returns events of the given kinds, in time order.
func (r *run) ofKind(kinds ...event.Kind) []*event.Event {
	var out []*event.Event
	r.each(func(e *event.Event) {
		if slices.Contains(kinds, e.Kind) {
			out = append(out, e)
		}
	})
	return out
}

func (r *run) inBaseline(t time.Time) bool { return t.Before(r.cut) }

// ids returns event IDs.
func ids(es []*event.Event) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.ID
	}
	return out
}

// entities collects the graph nodes behind some events.
func (r *run) entities(es ...*event.Event) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range es {
		for _, n := range r.g.NodesOf(e.ID) {
			if !seen[n] && len(out) < 40 {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out
}

// span is the time the evidence covers. Indicators are not dated.
func span(es []*event.Event) (first, last time.Time) {
	for _, e := range es {
		if e.Kind == event.IOC {
			continue
		}
		if first.IsZero() || e.Time.Before(first) {
			first = e.Time
		}
		if e.Time.After(last) {
			last = e.Time
		}
	}
	return
}

// newFinding fills what every finding has from its evidence.
func (r *run) newFinding(sev Severity, stage Stage, technique, host, summary string, es []*event.Event) Finding {
	first, last := span(es)
	evs := slices.Clone(es)
	// Indicators go last: they say what a finding matched, not when.
	sort.SliceStable(evs, func(i, j int) bool {
		if (evs[i].Kind == event.IOC) != (evs[j].Kind == event.IOC) {
			return evs[j].Kind == event.IOC
		}
		return event.Compare(*evs[i], *evs[j]) < 0
	})
	return Finding{
		Severity: sev, Stage: stage, Technique: technique, Host: host, Summary: summary,
		Events: ids(evs), Count: len(es), Entities: r.entities(evs...), First: first, Last: last,
	}
}

// who is the user an event is about, by name.
func (r *run) who(e *event.Event) string { return r.g.Names.Effective(e) }

// login is the user who logged in, by name.
func (r *run) login(e *event.Event) string { return r.g.Names.Login(e) }

func q(s string) string { return fmt.Sprintf("%q", event.Cut(event.Printable(s), 120)) }

func plural(n int, one string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", one)
	}
	return fmt.Sprintf("%d %ss", n, one)
}

func joinNames(ss []string, max int) string {
	if len(ss) > max {
		return strings.Join(ss[:max], ", ") + fmt.Sprintf(" and %d more", len(ss)-max)
	}
	return strings.Join(ss, ", ")
}
