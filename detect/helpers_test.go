package detect

import (
	"fmt"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/graph"
)

var t0 = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

var hosts = map[string][]string{"web1": {"10.0.0.11"}, "db1": {"10.0.0.12"}, "app1": {"10.0.0.13"}}

type kv = map[string]string

// tb builds a three-day case. The first day is the baseline.
type tb struct {
	t   *testing.T
	evs []event.Event
}

func newTB(t *testing.T) *tb { return &tb{t: t} }

func h(n int) time.Duration { return time.Duration(n) * time.Hour }
func m(n int) time.Duration { return time.Duration(n) * time.Minute }
func s(n int) time.Duration { return time.Duration(n) * time.Second }

// add appends an event at an offset from the start of the case.
func (b *tb) add(at time.Duration, kind event.Kind, e event.Event) *event.Event {
	e.ID = fmt.Sprintf("e%05d", len(b.evs))
	e.Time, e.Kind = t0.Add(at), kind
	if e.Host == "" {
		e.Host = "web1"
	}
	e.Source = "test"
	b.evs = append(b.evs, e)
	return &b.evs[len(b.evs)-1]
}

func (b *tb) id() string { return b.evs[len(b.evs)-1].ID }

// run pads the case to three days and runs every rule.
func (b *tb) run(cfgs ...Config) []Finding {
	b.t.Helper()
	evs := append([]event.Event(nil), b.evs...)
	for i, at := range []time.Duration{0, h(72)} {
		evs = append(evs, event.Event{ID: fmt.Sprintf("pad%d", i), Time: t0.Add(at), Kind: event.BackupSnapshot, Host: "pad", Attrs: kv{"verdict": "clean"}})
	}
	var cfg Config
	if len(cfgs) > 0 {
		cfg = cfgs[0]
	}
	event.Sort(evs)
	return Run(Input{Events: evs, Graph: graph.Build(evs, hosts), Config: cfg})
}

func only(fs []Finding, rule string) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Rule == rule {
			out = append(out, f)
		}
	}
	return out
}

func ruleNames(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Rule)
	}
	return out
}

func one(t *testing.T, fs []Finding, rule string) Finding {
	t.Helper()
	got := only(fs, rule)
	if len(got) != 1 {
		t.Fatalf("want one %s finding, got %d (all findings: %v)", rule, len(got), ruleNames(fs))
	}
	return got[0]
}

func none(t *testing.T, fs []Finding, rule string) {
	t.Helper()
	if got := only(fs, rule); len(got) != 0 {
		t.Fatalf("want no %s finding, got %d: %+v", rule, len(got), got[0].Summary)
	}
}

func has(ids []string, id string) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}
