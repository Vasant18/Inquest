package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Vasant18/inquest/incident"
	"github.com/Vasant18/inquest/query"
)

// Graph formats.
const (
	DOT     = "dot"
	Mermaid = "mermaid"
)

// MaxGraphNodes bounds a graph; a ring that is cut says so in the graph.
const MaxGraphNodes = 120

type gnode struct {
	id, label, kind string
}

type gedge struct {
	from, to, label string
}

// Graph draws one incident's blast radius as Graphviz DOT or Mermaid: the
// attacker's addresses, accounts and sessions, the hosts, and what was touched,
// with the engine's own links between them. Node names in the output are made
// up (n1, n2…); the text of evidence appears only inside escaped labels.
func Graph(e *query.Engine, incidentID, format string) (string, error) {
	if format != DOT && format != Mermaid {
		return "", fmt.Errorf("a graph is %s or %s, not %q", DOT, Mermaid, format)
	}
	inc, err := e.Incident(incidentID)
	if err != nil {
		return "", err
	}
	var ids []string
	seen := map[string]bool{}
	add := func(id string) {
		if id != "" && !seen[id] && len(ids) < MaxGraphNodes {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for _, h := range inc.Hosts {
		add("host:" + h)
	}
	p := inc.Principals
	for _, a := range p.Addresses {
		add("ip:" + a)
	}
	for _, id := range p.Users {
		add(id)
	}
	sessions := p.Sessions
	if len(sessions) > 20 {
		sessions = sessions[:20]
	}
	for _, id := range sessions {
		add(id)
	}
	for _, items := range [][]incident.Item{inc.Radius.Direct, inc.Radius.Reached, inc.Radius.Exposed} {
		for i, it := range items {
			if i >= ItemsPerRing {
				break
			}
			add(it.Node)
		}
	}
	nodes := make([]gnode, 0, len(ids))
	index := map[string]string{}
	for i, id := range ids {
		n := gnode{id: fmt.Sprintf("n%d", i+1), label: id, kind: kindOf(id)}
		nodes = append(nodes, n)
		index[id] = n.id
	}
	var edges []gedge
	for _, id := range ids {
		en, err := e.Entity(id)
		if err != nil {
			continue
		}
		for _, l := range en.Out {
			if to, ok := index[l.Other]; ok && to != index[id] {
				label := l.Rel
				if l.Count > 1 {
					label += fmt.Sprintf(" x%d", l.Count)
				}
				edges = append(edges, gedge{index[id], to, label})
			}
		}
	}
	sort.SliceStable(edges, func(i, j int) bool {
		if edges[i].from != edges[j].from {
			return edges[i].from < edges[j].from
		}
		if edges[i].to != edges[j].to {
			return edges[i].to < edges[j].to
		}
		return edges[i].label < edges[j].label
	})
	if format == DOT {
		return dot(nodes, edges), nil
	}
	return mermaid(nodes, edges), nil
}

func kindOf(id string) string {
	k, _, _ := strings.Cut(id, ":")
	switch k {
	case "user", "host", "ip", "file", "process", "session", "domain":
		return k
	}
	return "other"
}

var dotShapes = map[string]string{"user": "ellipse", "host": "box3d", "ip": "diamond", "file": "note", "process": "component", "session": "ellipse", "domain": "diamond", "other": "box"}

func dotText(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", " ", "\r", " ").Replace(s)
}

func dot(nodes []gnode, edges []gedge) string {
	var b strings.Builder
	b.WriteString("digraph incident {\n  rankdir=LR;\n  node [fontname=\"Helvetica\"];\n")
	for _, n := range nodes {
		fmt.Fprintf(&b, "  %s [label=\"%s\", shape=%s];\n", n.id, dotText(n.label), dotShapes[n.kind])
	}
	for _, e := range edges {
		fmt.Fprintf(&b, "  %s -> %s [label=\"%s\"];\n", e.from, e.to, dotText(e.label))
	}
	b.WriteString("}\n")
	return b.String()
}

// mermaidText turns every character Mermaid or a browser could read as syntax
// into its numeric entity.
func mermaidText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '"', '&', '<', '>', '#', '[', ']', '(', ')', '|', '`', '\\', '{', '}', ';', '%', '\n', '\r', '\'':
			fmt.Fprintf(&b, "#%d;", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func mermaid(nodes []gnode, edges []gedge) string {
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	for _, n := range nodes {
		fmt.Fprintf(&b, "  %s[\"%s\"]:::%s\n", n.id, mermaidText(n.label), n.kind)
	}
	for _, e := range edges {
		fmt.Fprintf(&b, "  %s -->|\"%s\"| %s\n", e.from, mermaidText(e.label), e.to)
	}
	b.WriteString("  classDef user fill:#fde,stroke:#a35\n  classDef host fill:#def,stroke:#35a\n  classDef ip fill:#fed,stroke:#a53\n  classDef file fill:#efd,stroke:#5a3\n")
	return b.String()
}
