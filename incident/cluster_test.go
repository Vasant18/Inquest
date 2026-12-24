package incident

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/Vasant18/inquest/detect"
	"github.com/Vasant18/inquest/graph"
)

// referenceCluster is the plain, quadratic reading of the rules: every finding
// is compared with every earlier finding that shares a node or a host.
func referenceCluster(a *asm) [][]int {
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

func randomFindings(rng *rand.Rand, n int) []detect.Finding {
	hosts := []string{"web1", "db1", "app1", "files1"}
	nodes := []string{"user:alice@web1", "user:bob@db1", "ip:198.51.100.7", "ip:198.51.100.8", "ip:10.0.0.11", "user:root@web1", "file:web1:/x", "domain:example.net", "session:web1:7"}
	rules := []string{"brute-force-then-login", "backup-verdict", "beaconing", "persistence", "first-seen-login", "backup-verdict"}
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	var out []detect.Finding
	for i := 0; i < n; i++ {
		first := t0.Add(time.Duration(rng.IntN(60*60*24*6)) * time.Second)
		last := first.Add(time.Duration(rng.IntN(60*60*30)) * time.Second)
		if rng.IntN(3) == 0 {
			last = first
		}
		f := detect.Finding{ID: fmt.Sprintf("f%04d", i), Rule: rules[rng.IntN(len(rules))], Host: hosts[rng.IntN(len(hosts))], First: first, Last: last,
			Severity: detect.Severity(1 + rng.IntN(4)), Confidence: 0.5 + float64(rng.IntN(5))/10}
		if rng.IntN(12) == 0 {
			f.Host = ""
		}
		for k := rng.IntN(4); k > 0; k-- {
			f.Entities = append(f.Entities, nodes[rng.IntN(len(nodes))])
		}
		if rng.IntN(15) == 0 {
			from, to := hosts[rng.IntN(len(hosts))], hosts[rng.IntN(len(hosts))]
			f.Rule, f.Attrs, f.Host = "lateral-movement", map[string]string{"from": from, "to": to}, to
		}
		out = append(out, f)
	}
	return out
}

func TestClusteringMatchesThePlainReading(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 11))
	hosts := map[string][]string{"web1": {"10.0.0.11"}, "db1": {"10.0.0.12"}}
	trials, size := 3000, 70
	if testing.Short() {
		trials = 600
	}
	for trial := 0; trial < trials; trial++ {
		fs := randomFindings(rng, 1+rng.IntN(size))
		sort.SliceStable(fs, func(i, j int) bool {
			if !fs[i].First.Equal(fs[j].First) {
				return fs[i].First.Before(fs[j].First)
			}
			return fs[i].ID < fs[j].ID
		})
		a := &asm{cfg: Config{}.withDefaults(), g: graph.Build(nil, hosts), findings: fs}
		if got, want := a.cluster(), referenceCluster(a); !reflect.DeepEqual(got, want) {
			t.Fatalf("trial %d: %d findings\n got %v\nwant %v", trial, len(fs), got, want)
		}
	}
}

func TestClusteringTakesTimeInProportionToTheFindings(t *testing.T) {
	n := 100000
	if testing.Short() {
		n = 30000
	}
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	fs := make([]detect.Finding, n)
	for i := range fs {
		// Every finding is on one host and about one node, close in time to the rest.
		at := t0.Add(time.Duration(i) * time.Millisecond)
		fs[i] = detect.Finding{ID: fmt.Sprintf("f%07d", i), Rule: "first-seen-login", Host: "web1", Entities: []string{"user:admin@web1"}, First: at, Last: at, Severity: detect.Medium, Confidence: 0.5}
	}
	a := &asm{cfg: Config{}.withDefaults(), g: graph.Build(nil, nil), findings: fs}
	start := time.Now()
	groups := a.cluster()
	if d := time.Since(start); d > time.Duration(map[bool]int{true: 24, false: 2}[raceOn])*time.Second || len(groups) != 1 || len(groups[0]) != n {
		t.Fatalf("%d groups in %v", len(groups), d)
	}
}

func TestFindingsExactlyTheGapApartAreNear(t *testing.T) {
	cfg := Config{}.withDefaults()
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	groups := func(a, b detect.Finding) int {
		fs := []detect.Finding{a, b}
		x := &asm{cfg: cfg, g: graph.Build(nil, nil), findings: fs}
		return len(x.cluster())
	}
	mk := func(id, rule, host string, nodes []string, first, last time.Time) detect.Finding {
		return detect.Finding{ID: id, Rule: rule, Host: host, Entities: nodes, First: first, Last: last, Severity: detect.High, Confidence: 0.9}
	}
	end := t0.Add(time.Hour)
	for _, d := range []struct {
		over time.Duration
		want int
	}{{0, 1}, {time.Nanosecond, 2}} {
		// Sharing a node, with the second starting the gap after the first ends.
		a := mk("a", "beaconing", "web1", []string{"user:alice@web1"}, t0, end)
		b := mk("b", "beaconing", "db1", []string{"user:alice@web1"}, end.Add(cfg.Gap+d.over), end.Add(cfg.Gap+d.over))
		if got := groups(a, b); got != d.want {
			t.Errorf("a shared node, %v over the gap: %d groups, want %d", d.over, got, d.want)
		}
		// On one host, with no node in common.
		a = mk("a", "beaconing", "web1", nil, t0, end)
		b = mk("b", "persistence", "web1", nil, end.Add(cfg.HostGap+d.over), end.Add(cfg.HostGap+d.over))
		if got := groups(a, b); got != d.want {
			t.Errorf("one host, %v over the host gap: %d groups, want %d", d.over, got, d.want)
		}
		// A backup verdict reaches further.
		a = mk("a", "beaconing", "web1", nil, t0, end)
		b = mk("b", "backup-verdict", "web1", nil, end.Add(cfg.Gap+d.over), end.Add(cfg.Gap+d.over))
		if got := groups(a, b); got != d.want {
			t.Errorf("a backup verdict, %v over the gap: %d groups, want %d", d.over, got, d.want)
		}
		a = mk("a", "backup-verdict", "web1", nil, t0, end)
		b = mk("b", "beaconing", "web1", nil, end.Add(cfg.Gap+d.over), end.Add(cfg.Gap+d.over))
		if got := groups(a, b); got != d.want {
			t.Errorf("a backup verdict first, %v over the gap: %d groups, want %d", d.over, got, d.want)
		}
	}
}
