// Package query is the one read-only way to look at a case. The command
// line, the investigator's tools and the MCP server all go through it, so they
// see the same things in the same bounded, cleaned form. Nothing here changes
// the case.
package query

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Vasant18/inquest/detect"
	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/graph"
	"github.com/Vasant18/inquest/incident"
)

// Limits on what one answer holds.
const (
	DefaultLimit = 20
	MaxLimit     = 200
	// MaxRaw bounds the raw text of an event in an answer.
	MaxRaw = 2048
	// MaxField bounds any one text field of evidence in an answer.
	MaxField = 300
	// MaxLinks bounds the neighbours listed for an entity.
	MaxLinks = 50
)

// Errors a caller can tell apart.
var (
	ErrNotFound = errors.New("not found")
	ErrInvalid  = errors.New("invalid")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Config sets how the case is analysed.
type Config struct {
	Detect   detect.Config
	Incident incident.Config
}

// Engine answers questions about one case.
type Engine struct {
	events   []event.Event
	byID     map[string]int
	hosts    map[string][]string
	g        *graph.Graph
	findings []detect.Finding
	result   incident.Result

	nodeEvents map[string][]int
	citedBy    map[string][]string
	incidentOf map[string]string
	flagged    []string
}

// New analyses a case: it builds the graph, runs the rules and assembles
// incidents. Events must be in time order, as a case keeps them.
func New(events []event.Event, hosts map[string][]string, cfg Config) *Engine {
	evs := append([]event.Event(nil), events...)
	event.Sort(evs)
	e := &Engine{events: evs, hosts: hosts, byID: make(map[string]int, len(evs))}
	for i := range evs {
		e.byID[evs[i].ID] = i
	}
	e.g = graph.Build(evs, hosts)
	e.findings = detect.Run(detect.Input{Events: evs, Graph: e.g, Config: cfg.Detect})
	e.result = incident.Assemble(incident.Input{Events: evs, Graph: e.g, Findings: e.findings, Config: cfg.Incident})
	e.nodeEvents = map[string][]int{}
	for i := range evs {
		for _, n := range e.g.NodesOf(evs[i].ID) {
			e.nodeEvents[n] = append(e.nodeEvents[n], i)
		}
	}
	e.citedBy = map[string][]string{}
	for _, f := range e.findings {
		for _, id := range f.Events {
			e.citedBy[id] = append(e.citedBy[id], f.ID)
		}
	}
	e.incidentOf = map[string]string{}
	for _, inc := range e.result.Incidents {
		for _, id := range inc.Findings {
			e.incidentOf[id] = inc.ID
		}
	}
	for i := range evs {
		if InstructionLike(&evs[i]) {
			e.flagged = append(e.flagged, evs[i].ID)
		}
	}
	return e
}

// CaseEvents returns every event in time order.
func (e *Engine) CaseEvents() []event.Event { return e.events }

// Graph returns the entity graph.
func (e *Engine) Graph() *graph.Graph { return e.g }

// Hosts returns the inventory.
func (e *Engine) Hosts() map[string][]string { return e.hosts }

// AllFindings returns every finding.
func (e *Engine) AllFindings() []detect.Finding { return e.findings }

// Result returns the incidents and notices.
func (e *Engine) Result() incident.Result { return e.result }

// Flagged lists events whose text reads like an instruction to a reader.
func (e *Engine) Flagged() []string { return e.flagged }

// Span returns the first and last time of real (dated) events.
func (e *Engine) Span() (first, last time.Time) {
	for i := range e.events {
		if e.events[i].Kind == event.IOC {
			continue
		}
		t := e.events[i].Time
		if first.IsZero() || t.Before(first) {
			first = t
		}
		if t.After(last) {
			last = t
		}
	}
	return
}

// Counts says how many events there are of each kind.
func (e *Engine) Counts() map[string]int {
	out := map[string]int{}
	for i := range e.events {
		out[string(e.events[i].Kind)]++
	}
	return out
}

// cut only shortens: what a reader sees is made safe by sweep, at the boundary.
func cut(s string, max int) string { return event.Cut(s, max) }

// clean makes text safe and short; it is for text that does not pass through sweep, such as an error.
func clean(s string, max int) string {
	return event.Cut(event.Visible(s), max)
}

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(name, s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, invalid("%s %q is not an RFC 3339 time", name, clean(s, 40))
	}
	return t.UTC(), nil
}

func limitOf(n int) int {
	switch {
	case n <= 0:
		return DefaultLimit
	case n > MaxLimit:
		return MaxLimit
	}
	return n
}

// nodeIndex is the events each graph node is about, built in New so that
// concurrent queries only read it.
func (e *Engine) nodeIndex() map[string][]int { return e.nodeEvents }

func sortedUnique(ss []string) []string {
	sort.Strings(ss)
	out := ss[:0]
	for i, s := range ss {
		if i == 0 || s != ss[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func lower(s string) string { return strings.ToLower(s) }
