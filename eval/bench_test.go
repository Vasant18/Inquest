package eval

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/Vasant18/inquest/detect"
	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/graph"
	"github.com/Vasant18/inquest/incident"
	"github.com/Vasant18/inquest/mcp"
	"github.com/Vasant18/inquest/query"
	"github.com/Vasant18/inquest/report"
	"github.com/Vasant18/inquest/sim"
	"github.com/Vasant18/inquest/source"
)

func benchCase(b *testing.B) *Case {
	b.Helper()
	dir := b.TempDir()
	c, err := Build(dir, "ransomware", 1)
	if err != nil {
		b.Fatal(err)
	}
	return c
}

// BenchmarkParse is each parser's speed on the simulated evidence.
func BenchmarkParse(b *testing.B) {
	res, _ := sim.Generate("ransomware", 1)
	for _, f := range res.Files {
		p, _ := source.Get(f.Parser)
		data := []byte(f.Text)
		name := f.Parser
		if f.Parser == "auditd" || f.Parser == "authlog" {
			if f.Host != "files1" {
				continue
			}
		}
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for i := 0; i < b.N; i++ {
				m := source.Meta{Label: "x", Digest: "d", Host: f.Host, Year: 2026}
				if _, err := p.Parse(bytes.NewReader(data), m, func(event.Event) error { return nil }); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// many is the case's events repeated under new IDs and later times, as if the logs were n times longer.
func many(evs []event.Event, n int) []event.Event {
	out := make([]event.Event, 0, len(evs)*n)
	span := evs[len(evs)-1].Time.Sub(evs[0].Time)
	for i := 0; i < n; i++ {
		for _, e := range evs {
			c := e
			if i > 0 {
				c.ID = e.ID + "-" + string(rune('a'+i%26)) + string(rune('a'+i/26%26))
				c.Time = e.Time.Add(span*time.Duration(i) + time.Duration(i)*time.Hour)
				c.PID += i * 100000
			}
			out = append(out, c)
		}
	}
	return out
}

func BenchmarkAnalysis(b *testing.B) {
	c := benchCase(b)
	evs := c.Case.Events
	big := many(evs, 33) // about 100,000 events
	for name, set := range map[string][]event.Event{"3k events": evs, "100k events": big} {
		sorted := append([]event.Event(nil), set...)
		event.Sort(sorted)
		var g *graph.Graph
		b.Run("graph/"+name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				g = graph.Build(sorted, c.Case.Meta.Hosts)
			}
		})
		var an detect.Analysis
		b.Run("rules/"+name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				an = detect.Analyse(detect.Input{Events: sorted, Graph: g})
			}
		})
		b.Run("incidents/"+name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				incident.Assemble(incident.Input{Events: sorted, Graph: g, Findings: an.All})
			}
		})
		b.Run("all/"+name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				query.New(set, c.Case.Meta.Hosts, query.Config{})
			}
		})
	}
}

func BenchmarkQueries(b *testing.B) {
	c := benchCase(b)
	e := c.Engine
	id := e.Incidents()[0].ID
	b.Run("overview", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			e.Overview()
		}
	})
	b.Run("events page", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			e.Events(query.EventFilter{Host: "files1", Limit: 50})
		}
	})
	b.Run("event", func(b *testing.B) {
		p, _ := e.Events(query.EventFilter{Limit: 1})
		for i := 0; i < b.N; i++ {
			e.Event(p.Events[0].ID)
		}
	})
	b.Run("entity", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			e.Entity("user:deploy@files1")
		}
	})
	b.Run("incident", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			e.Incident(id)
		}
	})
	b.Run("report", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			report.Build(e, "t", nil).Markdown()
		}
	})
	b.Run("graph", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			report.Graph(e, id, report.DOT)
		}
	})
	b.Run("mcp call", func(b *testing.B) {
		s := mcp.New(e, "t")
		in := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"findings"}}` + "\n"
		for i := 0; i < b.N; i++ {
			var out bytes.Buffer
			s.Serve(context.Background(), bytes.NewReader([]byte(in)), &out)
		}
	})
}

