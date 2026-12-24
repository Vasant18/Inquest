package incident

import (
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Vasant18/inquest/detect"
	"github.com/Vasant18/inquest/graph"
)

// nodeKind is the part of a graph node ID before its first colon.
func nodeKind(id string) string {
	k, _, _ := strings.Cut(id, ":")
	return k
}

// attackerAddresses are the addresses the findings name as the attacker's: where
// a login came from, where traffic went, what an indicator listed. An address
// that belongs to one of our own hosts is not one.
func (a *asm) attackerAddresses(strong []detect.Finding) []string {
	set := map[string]bool{}
	add := func(s string) {
		if p, err := netip.ParseAddr(s); err == nil {
			ip := p.Unmap().String()
			if a.g.HostOf(ip) == "" {
				set[ip] = true
			}
		}
	}
	for _, f := range strong {
		add(f.Attrs["src"])
		add(f.Attrs["dst"])
		add(f.Attrs["indicator"])
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func strongOf(fs []detect.Finding) []detect.Finding {
	var out []detect.Finding
	for _, f := range fs {
		if f.Strong() {
			out = append(out, f)
		}
	}
	return out
}

// principals follows the attack through the graph from where the strong
// findings put it: the sessions the attacker's addresses opened, the processes
// those ran and their descendants, the users they ran as, and the accounts
// those users became through sudo or su.
func (a *asm) principals(inc *Incident, fs []detect.Finding) {
	strong := strongOf(fs)
	seen := map[string]bool{}
	var queue []string
	push := func(id string) {
		if id != "" && !seen[id] {
			seen[id] = true
			queue = append(queue, id)
		}
	}
	addrs := a.attackerAddresses(strong)
	hosts := map[string]bool{}
	for _, f := range strong {
		if f.Host != "" {
			hosts[f.Host] = true
		}
		for _, id := range f.Events {
			e := a.byID[id]
			if e == nil {
				continue
			}
			for _, n := range a.g.NodesOf(e.ID) {
				if k := nodeKind(n); k == "process" || k == "session" {
					push(n)
				}
			}
		}
	}
	// What the attacker's addresses logged in to.
	for _, ip := range addrs {
		for _, ed := range a.g.Out(graph.IPID(ip), graph.Login) {
			if !ed.Last.Before(inc.Onset) {
				push(ed.To)
			}
		}
	}
	a.expand(&queue, seen, push, inc.Onset)
	var p Principals
	p.Addresses = addrs
	for id := range seen {
		n, ok := a.g.Node(id)
		if !ok {
			continue
		}
		switch n.Kind {
		case graph.User:
			p.Users = append(p.Users, id)
		case graph.Session:
			p.Sessions = append(p.Sessions, id)
		case graph.Process:
			p.Processes = append(p.Processes, id)
		}
	}
	sort.Strings(p.Users)
	sort.Strings(p.Sessions)
	sort.Strings(p.Processes)
	inc.Principals = p
	for h := range hosts {
		inc.Hosts = append(inc.Hosts, h)
	}
	sort.Strings(inc.Hosts)
}

// expand walks from what is queued. Edges from before the onset are not the attack's.
func (a *asm) expand(queue *[]string, seen map[string]bool, push func(string), onset time.Time) {
	for len(*queue) > 0 {
		id := (*queue)[0]
		*queue = (*queue)[1:]
		var next []*graph.Edge
		switch nodeKind(id) {
		case "session":
			next = append(a.g.Out(id, graph.Ran), a.g.Out(id, graph.As)...)
		case "process":
			next = append(a.g.Out(id, graph.Spawned, graph.Became), a.g.Out(id, graph.As)...)
		case "user":
			next = a.g.Out(id, graph.Became)
		}
		for _, ed := range next {
			if !ed.Last.Before(onset) {
				push(ed.To)
			}
		}
	}
}
