package graph

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
)

// events decodes bytes into events drawn from small pools, so that fuzzing
// makes processes, sessions and files meet.
func events(data []byte) []event.Event {
	kinds := event.Kinds
	hostPool := []string{"web1", "db1", "a:b", "", "x@y"}
	userPool := []string{"alice", "root", "", "1001", "a@b", "bob:1"}
	ipPool := []string{"192.0.2.1", "10.0.0.11", "10.0.0.12", "", "::1", "203.0.113.9"}
	pathPool := []string{"/etc/passwd", "/tmp/x", "", "shadow", "/tmp/y"}
	var out []event.Event
	for len(data) >= 8 && len(out) < 400 {
		d := data[:8]
		data = data[8:]
		e := event.Event{
			ID:    fmt.Sprintf("e%04d", len(out)),
			Time:  t0.Add(time.Duration(int(d[7])*int(d[6])%500) * time.Second),
			Kind:  kinds[int(d[0])%len(kinds)],
			Host:  hostPool[int(d[1])%len(hostPool)],
			User:  userPool[int(d[2])%len(userPool)],
			AUID:  userPool[int(d[3])%len(userPool)],
			PID:   int(d[4] % 6),
			PPID:  int(d[5] % 6),
			Path:  pathPool[int(d[6])%len(pathPool)],
			SrcIP: ipPool[int(d[3])%len(ipPool)],
			DstIP: ipPool[int(d[2])%len(ipPool)],
		}
		if d[5]%3 == 0 {
			e.Attrs = map[string]string{"ses": fmt.Sprint(d[4] % 3), "direction": []string{"in", "out"}[d[2]%2], "ambiguous": []string{"", "yes"}[d[1]%2]}
		}
		if e.Kind == event.FileRename {
			e.NewPath = pathPool[int(d[7])%len(pathPool)]
		}
		if e.Kind == event.DNSQuery {
			e.Domain, e.Answers = "d.example.net", []string{ipPool[int(d[4])%len(ipPool)], "alias"}
		}
		out = append(out, e)
	}
	return out
}

func FuzzBuild(f *testing.F) {
	f.Add([]byte("0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz"))
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 1, 1, 1, 1, 1, 1, 1, 1, 9, 8, 7, 6, 5, 4, 3, 2})
	f.Fuzz(func(t *testing.T, data []byte) {
		evs := events(data)
		g := Build(evs, hosts)
		for _, e := range g.Edges() {
			if _, ok := g.Node(e.From); !ok {
				t.Fatalf("edge from a missing node: %+v", e)
			}
			if _, ok := g.Node(e.To); !ok {
				t.Fatalf("edge to a missing node: %+v", e)
			}
			if e.Count < 1 || len(e.Events) > MaxEdgeEvents || e.From == e.To {
				t.Fatalf("bad edge %+v", e)
			}
		}
		for _, e := range evs {
			for _, id := range g.NodesOf(e.ID) {
				if _, ok := g.Node(id); !ok {
					t.Fatalf("event %s points at a missing node %s", e.ID, id)
				}
			}
		}
		// Order does not matter: the same events reversed give the same graph.
		rev := slices.Clone(evs)
		slices.Reverse(rev)
		if dump(g) != dump(Build(rev, hosts)) {
			t.Fatal("the graph depends on the order the events came in")
		}
	})
}
