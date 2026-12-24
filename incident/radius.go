package incident

import (
	"fmt"
	"hash/fnv"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/Vasant18/inquest/detect"
	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/graph"
)

const eventsPerItem = 10

// ring collects items by graph node and counts what was done to each. Once it
// holds more than maxFiles files it counts them by directory as they arrive, so
// a run that touched a million files does not need a million items.
type ring struct {
	items    map[string]*Item
	ops      map[string]map[string]int
	maxFiles int
	files    int
	grouped  bool
	// seen holds a hash of each file counted in a directory, so a file is counted once.
	seen map[uint64]struct{}
}

func newRing() *ring {
	return &ring{items: map[string]*Item{}, ops: map[string]map[string]int{}, maxFiles: 20000, seen: map[uint64]struct{}{}}
}

// dirOf is the directory item a file belongs to.
func dirOf(node, host string) string {
	_, p, _ := strings.Cut(strings.TrimPrefix(node, "file:"), ":")
	return graph.FileID(host, path.Dir(p)+"/")
}

func (r *ring) add(node, kind, host, op string, n int, first, last time.Time, events []string) {
	if kind == "file" {
		if r.grouped {
			r.addDirectory(node, host, op, n, first, last, events)
			return
		}
		if _, seen := r.items[node]; !seen {
			if r.files++; r.files > r.maxFiles {
				r.group()
				r.addDirectory(node, host, op, n, first, last, events)
				return
			}
		}
	}
	it, ok := r.items[node]
	if !ok {
		it = &Item{Node: node, Kind: kind, Host: host, First: first, Last: last}
		r.items[node] = it
		r.ops[node] = map[string]int{}
	}
	if first.Before(it.First) {
		it.First = first
	}
	if last.After(it.Last) {
		it.Last = last
	}
	r.ops[node][op] += n
	it.Count += n
	for _, id := range events {
		if len(it.Events) < eventsPerItem && !contains(it.Events, id) {
			it.Events = append(it.Events, id)
		}
	}
}

// group turns the files held so far into directory items.
func (r *ring) group() {
	r.grouped = true
	var files []Item
	for _, it := range r.items {
		if it.Kind == "file" {
			files = append(files, *it)
		}
	}
	for _, f := range files {
		for op, n := range r.ops[f.Node] {
			r.addDirectory(f.Node, f.Host, op, n, f.First, f.Last, f.Events)
		}
		delete(r.items, f.Node)
		delete(r.ops, f.Node)
	}
}

// addDirectory counts an operation on a file under its directory's item.
func (r *ring) addDirectory(node, host, op string, n int, first, last time.Time, events []string) {
	d := dirOf(node, host)
	it, ok := r.items[d]
	if !ok {
		it = &Item{Node: d, Kind: "directory", Host: host, First: first, Last: last, Grouped: true}
		r.items[d] = it
		r.ops[d] = map[string]int{}
	}
	h := fnv.New64a()
	h.Write([]byte(node))
	if _, counted := r.seen[h.Sum64()]; !counted {
		r.seen[h.Sum64()] = struct{}{}
		it.Count++
	}
	if first.Before(it.First) {
		it.First = first
	}
	if last.After(it.Last) {
		it.Last = last
	}
	r.ops[d][op] += n
	for _, id := range events {
		if len(it.Events) < eventsPerItem && !contains(it.Events, id) {
			it.Events = append(it.Events, id)
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// what describes the operations on an item: "created, wrote x3".
func what(ops map[string]int) string {
	names := make([]string, 0, len(ops))
	for op := range ops {
		names = append(names, op)
	}
	sort.Strings(names)
	var parts []string
	for _, op := range names {
		name := event.Cut(event.Printable(op), 100)
		if ops[op] > 1 {
			parts = append(parts, fmt.Sprintf("%s x%d", name, ops[op]))
		} else {
			parts = append(parts, name)
		}
	}
	return strings.Join(parts, ", ")
}

// finish turns a ring into a sorted list. Files beyond max are grouped by directory.
func (r *ring) finish(max int) (items []Item, dropped int) {
	var files, other []Item
	for node, it := range r.items {
		it.What = what(r.ops[node])
		if it.Grouped {
			it.What = fmt.Sprintf("%d files: %s", it.Count, it.What)
		}
		if it.Kind == "file" {
			files = append(files, *it)
		} else {
			other = append(other, *it)
		}
	}
	if len(files) > max {
		files = groupFiles(files, r.ops)
	}
	items = append(files, other...)
	sort.Slice(items, func(i, j int) bool {
		if !items[i].First.Equal(items[j].First) {
			return items[i].First.Before(items[j].First)
		}
		return items[i].Node < items[j].Node
	})
	if len(items) > max {
		sort.SliceStable(items, func(i, j int) bool { return items[i].Count > items[j].Count })
		dropped = len(items) - max
		items = items[:max]
		sort.Slice(items, func(i, j int) bool {
			if !items[i].First.Equal(items[j].First) {
				return items[i].First.Before(items[j].First)
			}
			return items[i].Node < items[j].Node
		})
	}
	return items, dropped
}

// groupFiles replaces many files by one item per directory.
func groupFiles(files []Item, ops map[string]map[string]int) []Item {
	type key struct{ host, dir string }
	groups := map[key]*Item{}
	counts := map[key]map[string]int{}
	for _, f := range files {
		// The host is escaped in a node ID, so it holds no colon: the path is everything after the first.
		_, p, _ := strings.Cut(strings.TrimPrefix(f.Node, "file:"), ":")
		k := key{f.Host, path.Dir(p)}
		g, ok := groups[k]
		if !ok {
			g = &Item{Node: graph.FileID(f.Host, k.dir+"/"), Kind: "directory", Host: f.Host, First: f.First, Last: f.Last, Grouped: true}
			groups[k] = g
			counts[k] = map[string]int{}
		}
		g.Count++
		if f.First.Before(g.First) {
			g.First = f.First
		}
		if f.Last.After(g.Last) {
			g.Last = f.Last
		}
		for op, n := range ops[f.Node] {
			counts[k][op] += n
		}
		for _, id := range f.Events {
			if len(g.Events) < eventsPerItem && !contains(g.Events, id) {
				g.Events = append(g.Events, id)
			}
		}
	}
	out := make([]Item, 0, len(groups))
	for k, g := range groups {
		g.What = fmt.Sprintf("%d files: %s", g.Count, what(counts[k]))
		out = append(out, *g)
	}
	return out
}

var fileRels = map[graph.Rel]string{graph.Created: "created", graph.Wrote: "wrote", graph.Read: "read", graph.Deleted: "deleted", graph.Chmod: "chmod", graph.Renamed: "renamed"}

// radius finds everything the attack touched.
func (a *asm) radius(inc *Incident, fs []detect.Finding) {
	direct, reached, exposed := newRing(), newRing(), newRing()
	// What compromised processes did.
	for _, pid := range inc.Principals.Processes {
		for _, ed := range a.g.Out(pid, graph.Created, graph.Wrote, graph.Read, graph.Deleted, graph.Chmod, graph.Renamed) {
			if ed.Last.Before(inc.Onset) {
				continue
			}
			n, ok := a.g.Node(ed.To)
			if !ok {
				continue
			}
			direct.add(ed.To, "file", n.Host, fileRels[ed.Rel], ed.Count, ed.First, ed.Last, ed.Events)
			for _, rn := range a.g.Out(ed.To, graph.RenamedTo) {
				if to, ok := a.g.Node(rn.To); ok {
					direct.add(rn.To, "file", to.Host, "renamed from "+path.Base(strings.TrimPrefix(n.Label, "file:")), rn.Count, rn.First, rn.Last, rn.Events)
				}
			}
		}
		for _, ed := range a.g.Out(pid, graph.Connected) {
			if ed.Last.Before(inc.Onset) {
				continue
			}
			if n, ok := a.g.Node(ed.To); ok {
				direct.add(ed.To, "address", n.Host, "connected", ed.Count, ed.First, ed.Last, ed.Events)
			}
		}
	}
	// What the findings cite, whoever did it.
	for _, f := range fs {
		for _, id := range f.Events {
			e := a.byID[id]
			if e == nil {
				continue
			}
			switch e.Kind {
			case event.FileCreate, event.FileWrite, event.FileRead, event.FileDelete, event.FileChmod, event.FileRename:
				direct.add(graph.FileID(e.Host, e.Path), "file", e.Host, strings.TrimPrefix(string(e.Kind), "file."), 1, e.Time, e.Time, []string{e.ID})
			case event.NetConn:
				ip := e.DstIP
				if e.Attr("direction") == "in" {
					ip = e.SrcIP
				}
				if ip != "" && a.g.HostOf(ip) == "" {
					direct.add(graph.IPID(ip), "address", "", "connected", 1, e.Time, e.Time, []string{e.ID})
				}
			case event.DNSQuery:
				direct.add(graph.DomainID(e.Domain), "domain", "", "queried", 1, e.Time, e.Time, []string{e.ID})
			}
		}
		if f.Rule == "lateral-movement" {
			reached.add(graph.HostID(f.Attrs["to"]), "host", f.Attrs["to"],
				fmt.Sprintf("logged in as %s from %s", cleanName(f.Attrs["user"]), f.Attrs["from"]), f.Count, f.First, f.Last, f.Events)
		}
	}
	// Credentials that were read.
	for _, f := range fs {
		for _, id := range f.Events {
			e := a.byID[id]
			if e == nil {
				continue
			}
			for _, c := range detect.CredentialFiles(e) {
				exposed.add(graph.FileID(e.Host, c.File), "credential", e.Host, c.Secret+" read", 1, e.Time, e.Time, []string{e.ID})
			}
		}
	}
	inc.Radius.Dropped = map[string]int{}
	var d int
	inc.Radius.Direct, d = direct.finish(a.cfg.MaxItems)
	inc.Radius.Dropped["direct"] = d
	inc.Radius.Reached, d = reached.finish(a.cfg.MaxItems)
	inc.Radius.Dropped["reached"] = d
	inc.Radius.Exposed, d = exposed.finish(a.cfg.MaxItems)
	inc.Radius.Dropped["exposed"] = d
	for k, v := range inc.Radius.Dropped {
		if v == 0 {
			delete(inc.Radius.Dropped, k)
		}
	}
}

func cleanName(s string) string { return event.Cut(event.Printable(s), 60) }
