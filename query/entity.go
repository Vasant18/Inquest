package query

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Vasant18/inquest/graph"
)

// Link is one kind of connection between an entity and another.
type Link struct {
	Rel        string   `json:"rel"`
	Other      string   `json:"other"`
	OtherLabel string   `json:"other_label"`
	Count      int      `json:"count"`
	First      string   `json:"first"`
	Last       string   `json:"last"`
	Events     []string `json:"events,omitempty"`
}

// EntityView is a node of the graph with what it is connected to.
type EntityView struct {
	ID    string            `json:"id"`
	Kind  string            `json:"kind"`
	Label string            `json:"label"`
	Host  string            `json:"host,omitempty"`
	First string            `json:"first,omitempty"`
	Last  string            `json:"last,omitempty"`
	Attrs map[string]string `json:"attrs,omitempty"`
	// Out and In are the links that leave and arrive, the most used first.
	Out []Link `json:"out,omitempty"`
	In  []Link `json:"in,omitempty"`
	// More says how many links were left out of Out and In.
	More      int      `json:"more,omitempty"`
	Findings  []string `json:"findings,omitempty"`
	Incidents []string `json:"incidents,omitempty"`
	// Events is how many events are about this entity.
	Events int `json:"events"`
}

func (e *Engine) links(edges []*graph.Edge, outgoing bool) []Link {
	edges = slices.Clone(edges)
	sort.SliceStable(edges, func(i, j int) bool {
		if edges[i].Count != edges[j].Count {
			return edges[i].Count > edges[j].Count
		}
		return edges[i].To+edges[i].From < edges[j].To+edges[j].From
	})
	var out []Link
	for _, ed := range edges {
		other := ed.To
		if !outgoing {
			other = ed.From
		}
		label := other
		if n, ok := e.g.Node(other); ok {
			label = n.Label
		}
		l := Link{Rel: string(ed.Rel), Other: clean(other, MaxField), OtherLabel: clean(label, MaxField), Count: ed.Count, First: ts(ed.First), Last: ts(ed.Last)}
		for _, id := range ed.Events {
			if len(l.Events) < 3 {
				l.Events = append(l.Events, id)
			}
		}
		out = append(out, l)
	}
	return out
}

// Entity describes a graph node: what it is, and what it is connected to.
func (e *Engine) Entity(id string) (EntityView, error) {
	n, ok := e.g.Node(id)
	if !ok {
		return EntityView{}, fmt.Errorf("%w: no entity %q (an ID looks like user:alice@web1, host:web1, ip:203.0.113.9, process:web1:1303:…, file:web1:/etc/shadow, session:web1:7, domain:example.net)", ErrNotFound, clean(id, 120))
	}
	v := EntityView{ID: n.ID, Kind: string(n.Kind), Label: clean(n.Label, MaxField), Host: clean(n.Host, 64), First: ts(n.First), Last: ts(n.Last)}
	if len(n.Attrs) > 0 {
		v.Attrs = map[string]string{}
		for k, val := range n.Attrs {
			v.Attrs[clean(k, 40)] = clean(val, MaxField)
		}
	}
	out, in := e.links(e.g.Out(id), true), e.links(e.g.In(id), false)
	if len(out) > MaxLinks {
		v.More += len(out) - MaxLinks
		out = out[:MaxLinks]
	}
	if len(in) > MaxLinks {
		v.More += len(in) - MaxLinks
		in = in[:MaxLinks]
	}
	v.Out, v.In = out, in
	v.Events = len(e.nodeIndex()[id])
	incs := map[string]bool{}
	for _, f := range e.findings {
		for _, en := range f.Entities {
			if en == id {
				v.Findings = append(v.Findings, f.ID)
				if inc := e.incidentOf[f.ID]; inc != "" {
					incs[inc] = true
				}
				break
			}
		}
	}
	for inc := range incs {
		v.Incidents = append(v.Incidents, inc)
	}
	sort.Strings(v.Incidents)
	return v, nil
}

// Timeline lists the events about an entity, oldest first.
func (e *Engine) Timeline(id string, after, before string, limit int, cursor string) (EventPage, error) {
	if _, ok := e.g.Node(id); !ok {
		return EventPage{}, fmt.Errorf("%w: no entity %q", ErrNotFound, clean(id, 120))
	}
	return e.Events(EventFilter{Node: id, After: after, Before: before, Limit: limit, Cursor: cursor})
}

// Find looks for entities by a piece of their label: a user name, an address, a
// path. It returns up to limit, shortest labels first.
func (e *Engine) Find(text, kind string, limit int) []EntityView {
	text = strings.ToLower(strings.TrimSpace(text))
	if text == "" {
		return nil
	}
	var hits []*graph.Node
	for _, n := range e.g.Nodes() {
		if kind != "" && string(n.Kind) != kind {
			continue
		}
		if strings.Contains(strings.ToLower(n.Label), text) || strings.Contains(strings.ToLower(n.ID), text) {
			hits = append(hits, n)
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if len(hits[i].Label) != len(hits[j].Label) {
			return len(hits[i].Label) < len(hits[j].Label)
		}
		return hits[i].ID < hits[j].ID
	})
	limit = limitOf(limit)
	var out []EntityView
	for _, n := range hits {
		if len(out) >= limit {
			break
		}
		out = append(out, EntityView{ID: n.ID, Kind: string(n.Kind), Label: clean(n.Label, MaxField), Host: clean(n.Host, 64), First: ts(n.First), Last: ts(n.Last)})
	}
	return out
}
