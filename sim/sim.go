// Package sim writes raw evidence for made-up intrusions and quiet days, in the
// formats real systems write, together with what really happened. The truth is
// produced by the same code that writes the attacker's actions, so it does not
// depend on what the engine finds.
package sim

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Start is the first moment of every scenario; the case runs for three days.
var Start = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

// Hosts is the inventory every scenario uses.
var Hosts = map[string][]string{
	"web1": {"10.0.0.11"}, "db1": {"10.0.0.12"}, "app1": {"10.0.0.13"}, "files1": {"10.0.0.14"},
}

// Scenarios lists the scenario names.
var Scenarios = []string{"ssh-bruteforce", "webshell", "stolen-key-lateral", "ransomware", "insider", "quiet"}

// Ref names a line of evidence: the source label a case gives it, and the
// number of the line (the first line, for an audit event of several).
type Ref struct {
	Source string `json:"source"`
	Line   int    `json:"line"`
}

// Truth is what really happened.
type Truth struct {
	Scenario string `json:"scenario"`
	Seed     uint64 `json:"seed"`
	// Incident is false when nothing malicious happened.
	Incident bool `json:"incident"`
	// Initial is the event that let the attacker in; nil when there was no way in to see.
	Initial *Ref `json:"initial_access,omitempty"`
	// Onset is the first malicious event on each host.
	Onset map[string]time.Time `json:"onset,omitempty"`
	// Users and Addresses are the principals the attacker controlled, as graph node IDs.
	Users     []string `json:"users,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	// Direct, Reached and Exposed are the three rings of the blast radius.
	Direct  []string `json:"direct,omitempty"`
	Reached []string `json:"reached,omitempty"`
	Exposed []string `json:"exposed,omitempty"`
	// Recovery maps "host asset" to the snapshot to restore, or "rebuild".
	Recovery map[string]string `json:"recovery,omitempty"`
	// Unsafe lists the snapshots that hold the attacker's damage, whatever the catalog says.
	Unsafe []string `json:"unsafe_snapshots,omitempty"`
	// Malicious lists every line an attacker wrote.
	Malicious []Ref `json:"malicious,omitempty"`
}

// File is one evidence file to hand to ingest.
type File struct {
	Path   string `json:"path"`
	Parser string `json:"parser"`
	Host   string `json:"host,omitempty"`
	// Label is the name a case gives the source, which Refs use.
	Label string `json:"label"`
	Text  string `json:"-"`
}

// Result is a scenario's evidence and truth.
type Result struct {
	Files []File
	Truth Truth
}

// Generate makes one scenario. The same name and seed give the same files.
func Generate(name string, seed uint64) (*Result, error) {
	run, ok := scenarios[name]
	if !ok {
		return nil, fmt.Errorf("no scenario %q (have %s)", name, strings.Join(Scenarios, ", "))
	}
	g := newGen(seed)
	g.truth.Scenario, g.truth.Seed = name, seed
	g.noise()
	run(g)
	g.finish()
	return g.result(), nil
}

// Write puts a result's files, a manifest, the inventory and truth.json in dir.
func Write(r *Result, dir string) error {
	for _, f := range r.Files {
		p := filepath.Join(dir, f.Path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(f.Text), 0o644); err != nil {
			return err
		}
	}
	for name, v := range map[string]any{"manifest.json": r.Files, "hosts.json": Hosts, "truth.json": r.Truth} {
		b, err := json.MarshalIndent(v, "", " ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), append(b, '\n'), 0o644); err != nil {
			return err
		}
	}
	return nil
}

type entry struct {
	t    time.Time
	text string
}

type file struct {
	f     File
	lines []entry
}

type gen struct {
	rng    *rand.Rand
	files  map[string]*file
	order  []string
	serial map[string]int
	pids   map[string]int
	truth  Truth
	// backups and the attacker's first and last moments, per host.
	snaps []snap
	touch map[string]bool
	first map[string]time.Time
	moved map[string][]int
	sesN  map[string]int
	// worker is the web server's worker process, and iocs are extra indicator rows.
	worker   actor
	iocs     []string
	corrupts bool
	ransom   bool
}

func newGen(seed uint64) *gen {
	return &gen{rng: rand.New(rand.NewPCG(seed, 0x1a2b3c4d)), files: map[string]*file{}, serial: map[string]int{}, pids: map[string]int{},
		touch: map[string]bool{}, first: map[string]time.Time{}, moved: map[string][]int{}, sesN: map[string]int{}}
}

func (g *gen) file(path, parser, host string) *file {
	if f, ok := g.files[path]; ok {
		return f
	}
	label := parser + ":"
	if host != "" {
		label += host + "/"
	}
	f := &file{f: File{Path: path, Parser: parser, Host: host, Label: label + filepath.Base(path)}}
	g.files[path] = f
	g.order = append(g.order, path)
	return f
}

// add appends a line and returns where it is for now; finish sorts each file by time and
// renumbers, and the truth is renumbered with it.
func (f *file) add(t time.Time, s string) Ref {
	f.lines = append(f.lines, entry{t, s})
	return Ref{f.f.Label, len(f.lines)}
}

func (g *gen) pid(host string) int {
	if g.pids[host] == 0 {
		g.pids[host] = 2000
	}
	g.pids[host] += 1 + g.rng.IntN(7)
	return g.pids[host]
}

func (g *gen) ser(host string) int {
	g.serial[host] += 1 + g.rng.IntN(3)
	return g.serial[host] + 1000
}

// jitter returns d changed by up to pct percent either way.
func (g *gen) jitter(d time.Duration, pct int) time.Duration {
	return d + time.Duration(float64(d)*float64(g.rng.IntN(2*pct+1)-pct)/100)
}

func (g *gen) at(h float64) time.Time { return Start.Add(time.Duration(h * float64(time.Hour))) }

func (g *gen) result() *Result {
	r := &Result{Truth: g.truth}
	paths := append([]string(nil), g.order...)
	sort.Strings(paths)
	for _, p := range paths {
		f := g.files[p]
		order := make([]int, len(f.lines))
		for i := range order {
			order[i] = i
		}
		sort.SliceStable(order, func(a, b int) bool { return f.lines[order[a]].t.Before(f.lines[order[b]].t) })
		moved := make([]int, len(f.lines))
		var text strings.Builder
		for newPos, old := range order {
			moved[old] = newPos + 1
			text.WriteString(f.lines[old].text + "\n")
		}
		f.f.Text = text.String()
		g.moved[f.f.Label] = moved
		r.Files = append(r.Files, f.f)
	}
	fix := func(ref Ref) Ref {
		if m := g.moved[ref.Source]; ref.Line >= 1 && ref.Line <= len(m) {
			ref.Line = m[ref.Line-1]
		}
		return ref
	}
	for i := range r.Truth.Malicious {
		r.Truth.Malicious[i] = fix(r.Truth.Malicious[i])
	}
	if r.Truth.Initial != nil {
		ref := fix(*r.Truth.Initial)
		r.Truth.Initial = &ref
	}
	return r
}
