package graph

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Vasant18/inquest/event"
)

// Kind is a node's type.
type Kind string

const (
	User    Kind = "user"
	Host    Kind = "host"
	Process Kind = "process"
	File    Kind = "file"
	IP      Kind = "ip"
	Domain  Kind = "domain"
	Session Kind = "session"
)

// Rel is an edge's meaning.
type Rel string

const (
	Login       Rel = "login"        // ip to session
	FailedLogin Rel = "failed-login" // ip to user
	As          Rel = "as"           // session or process to the user it runs as
	Ran         Rel = "ran"          // session to a process it started
	Spawned     Rel = "spawned"      // process to its child
	Became      Rel = "became"       // user to user (sudo, su), process to the process that replaced it
	Created     Rel = "created"      // actor to a file it created, or to an account
	Wrote       Rel = "wrote"
	Read        Rel = "read"
	Deleted     Rel = "deleted"
	Chmod       Rel = "chmod"
	Renamed     Rel = "renamed"    // actor to the file's old name
	RenamedTo   Rel = "renamed-to" // old name to new name
	Connected   Rel = "connected"  // process or host to an address; an address to the host it reached
	Queried     Rel = "queried"    // host to a domain
	Resolves    Rel = "resolves"   // domain to an address
	Owns        Rel = "owns"       // host to an address in the inventory
	SSH         Rel = "ssh"        // host to a host it logged in to
)

// MaxEdgeEvents bounds the event IDs an edge keeps; Count is always the full number.
const MaxEdgeEvents = 50

// Node is a thing events talk about.
type Node struct {
	ID    string
	Kind  Kind
	Label string
	Host  string
	First time.Time
	Last  time.Time
	Attrs map[string]string
}

// Edge is one kind of link between two nodes, with the events behind it.
type Edge struct {
	From, To string
	Rel      Rel
	Count    int
	Events   []string
	First    time.Time
	Last     time.Time
}

// Graph is the built graph.
type Graph struct {
	Names *Names
	// Dropped counts nodes and edges that did not fit, so a reader knows the graph is partial.
	Dropped int

	nodes  map[string]*Node
	edges  map[edgeKey]*Edge
	out    map[string][]*Edge
	in     map[string][]*Edge
	events map[string][]string
	hostOf map[string]string
}

type edgeKey struct {
	from, to string
	rel      Rel
}

// maxEventNodes bounds the nodes one event is linked to.
const maxEventNodes = 16

// The graph is bounded, so evidence full of distinct names cannot grow it
// without limit. What does not fit is counted in Dropped.
var (
	maxNodes = 2_000_000
	maxEdges = 4_000_000
)

// sessionSlack is how far apart two records of one login may be.
const sessionSlack = 60 * time.Second

func (g *Graph) node(id string, kind Kind, label, host string, t time.Time) *Node {
	n, ok := g.nodes[id]
	if !ok {
		n = &Node{ID: id, Kind: kind, Label: label, Host: host, First: t, Last: t}
		if len(g.nodes) >= maxNodes {
			g.Dropped++
			return n
		}
		g.nodes[id] = n
		return n
	}
	if !t.IsZero() {
		if n.First.IsZero() || t.Before(n.First) {
			n.First = t
		}
		if t.After(n.Last) {
			n.Last = t
		}
	}
	return n
}

func (g *Graph) edge(from, to string, rel Rel, e *event.Event) {
	if from == "" || to == "" || from == to {
		return
	}
	if g.nodes[from] == nil || g.nodes[to] == nil {
		return
	}
	k := edgeKey{from, to, rel}
	ed, ok := g.edges[k]
	if !ok {
		if len(g.edges) >= maxEdges {
			g.Dropped++
			return
		}
		ed = &Edge{From: from, To: to, Rel: rel, First: e.Time, Last: e.Time}
		g.edges[k] = ed
		g.out[from] = append(g.out[from], ed)
		g.in[to] = append(g.in[to], ed)
	}
	ed.Count++
	ed.Last = e.Time
	if len(ed.Events) < MaxEdgeEvents && !slices.Contains(ed.Events, e.ID) {
		ed.Events = append(ed.Events, e.ID)
	}
}

func (g *Graph) touch(e *event.Event, ids ...string) {
	cur := g.events[e.ID]
	for _, id := range ids {
		if id != "" && g.nodes[id] != nil && len(cur) < maxEventNodes && !slices.Contains(cur, id) {
			cur = append(cur, id)
		}
	}
	g.events[e.ID] = cur
}

// Node returns a node by ID.
func (g *Graph) Node(id string) (*Node, bool) {
	n, ok := g.nodes[id]
	return n, ok
}

// Nodes lists every node, sorted by ID.
func (g *Graph) Nodes() []*Node {
	out := make([]*Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Edges lists every edge, sorted.
func (g *Graph) Edges() []*Edge {
	out := make([]*Edge, 0, len(g.edges))
	for _, e := range g.edges {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		return a.Rel < b.Rel
	})
	return out
}

func filter(es []*Edge, rels []Rel) []*Edge {
	if len(rels) == 0 {
		return es
	}
	var out []*Edge
	for _, e := range es {
		if slices.Contains(rels, e.Rel) {
			out = append(out, e)
		}
	}
	return out
}

// Out returns the edges leaving a node, optionally only of some kinds.
func (g *Graph) Out(id string, rels ...Rel) []*Edge { return filter(g.out[id], rels) }

// In returns the edges arriving at a node, optionally only of some kinds.
func (g *Graph) In(id string, rels ...Rel) []*Edge { return filter(g.in[id], rels) }

// NodesOf lists the nodes an event is about.
func (g *Graph) NodesOf(eventID string) []string { return g.events[eventID] }

// HostOf names the inventory host that owns an address, or "".
func (g *Graph) HostOf(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	return g.hostOf[a.Unmap().String()]
}

// ID helpers: the one place node IDs are made.

// A host or user name comes from a log line and may hold the characters that
// separate the parts of an ID, so those are escaped: two different things
// can never share an ID. The last part of an ID needs no escaping.

var idEscaper = strings.NewReplacer("%", "%25", ":", "%3A", "@", "%40")

func esc(s string) string { return idEscaper.Replace(event.IDText(s)) }

func UserID(host, name string) string { return "user:" + esc(name) + "@" + esc(host) }
func HostID(host string) string       { return "host:" + event.IDText(host) }
func IPID(ip string) string           { return "ip:" + event.IDText(ip) }
func DomainID(d string) string        { return "domain:" + event.IDText(d) }
func FileID(host, p string) string    { return "file:" + esc(host) + ":" + event.IDText(p) }
func sessionID(host, ses string) string {
	return "session:" + esc(host) + ":" + esc(ses)
}

type procRec struct {
	id    string
	start time.Time
}

type sshSess struct {
	id   string
	t    time.Time
	user string
}

type builder struct {
	g     *Graph
	procs map[string][]procRec
	ssh   map[string][]sshSess
	alias map[string]string
	// logins maps a login event to its session, for logs that carry no pid.
	logins map[string]string
}

// reexecWindow is how soon after an exec the same pid may exec again and
// still count as the same process becoming another program, not a reused pid.
const reexecWindow = 10 * time.Second

func hostPid(host string, pid int) string { return fmt.Sprintf("%s\x00%d", host, pid) }

// canon follows session aliases to the session's best name.
func (b *builder) canon(id string) string {
	for range 4 {
		next, ok := b.alias[id]
		if !ok {
			return id
		}
		id = next
	}
	return id
}

// sshSession finds or makes the session for a login seen in several logs.
func (b *builder) sshSession(host string, pid int, t time.Time, user string) string {
	key := hostPid(host, pid)
	if pid != 0 {
		for _, s := range b.ssh[key] {
			if s.user == user && absDur(t.Sub(s.t)) <= sessionSlack {
				return s.id
			}
		}
	}
	id := fmt.Sprintf("session:%s:ssh:%d:%d", esc(host), pid, t.Unix())
	b.ssh[key] = append(b.ssh[key], sshSess{id, t, user})
	return id
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// sessionIDs finds a session for sshd logins first, so records of one login
// in the auth log and in the audit log end up as one session.
func (b *builder) registerSessions(events []event.Event) {
	for i := range events {
		e := &events[i]
		if e.Kind != event.AuthOK || e.SrcIP == "" {
			continue
		}
		b.logins[e.ID] = b.sshSession(e.Host, e.PID, e.Time, e.User)
	}
	for i := range events {
		e := &events[i]
		ses := e.Attr("ses")
		if ses == "" || e.PID == 0 || (e.Kind != event.SessionOpen && e.Kind != event.AuthOK) {
			continue
		}
		for _, s := range b.ssh[hostPid(e.Host, e.PID)] {
			if s.user == e.User && absDur(e.Time.Sub(s.t)) <= sessionSlack {
				b.alias[s.id] = sessionID(e.Host, ses)
			}
		}
	}
}

// sessionFor names the session an event belongs to, or "".
func (b *builder) sessionFor(e *event.Event) string {
	if ses := e.Attr("ses"); ses != "" {
		return b.canon(sessionID(e.Host, ses))
	}
	if id, ok := b.logins[e.ID]; ok {
		return b.canon(id)
	}
	if e.PID != 0 && (e.Kind == event.AuthOK || e.Kind == event.SessionOpen || e.Kind == event.SessionClose) {
		for _, s := range slices.Backward(b.ssh[hostPid(e.Host, e.PID)]) {
			if absDur(e.Time.Sub(s.t)) <= sessionSlack && (s.user == e.User || e.Kind != event.AuthOK) {
				return b.canon(s.id)
			}
		}
	}
	return ""
}

// procAt is the latest process started with pid on host. Events are added in
// time order, so every process started so far began at or before the event.
func (b *builder) procAt(host string, pid int) (string, bool) {
	rs := b.procs[hostPid(host, pid)]
	if len(rs) == 0 {
		return "", false
	}
	return rs[len(rs)-1].id, true
}

func (b *builder) processFor(e *event.Event) string {
	if e.PID == 0 {
		return ""
	}
	if id, ok := b.procAt(e.Host, e.PID); ok {
		return id
	}
	id := fmt.Sprintf("process:%s:%d:?%s", esc(e.Host), e.PID, e.Time.Format("20060102"))
	n := b.g.node(id, Process, procLabel(e.Exe, "", e.PID), e.Host, e.Time)
	if n.Attrs == nil {
		n.Attrs = map[string]string{"exe": e.Exe, "seen": "no exec"}
	}
	return id
}

func procLabel(exe, cmd string, pid int) string {
	name := Base(exe)
	if name == "" {
		name = firstWord(cmd)
	}
	if name == "" {
		name = "?"
	}
	return fmt.Sprintf("%s (%d)", name, pid)
}

func firstWord(s string) string {
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i]
	}
	return s
}

// Build links events into a graph. hosts is the inventory: host name to addresses.
func Build(events []event.Event, hosts map[string][]string) *Graph {
	evs := slices.Clone(events)
	event.Sort(evs)
	g := &Graph{
		nodes: map[string]*Node{}, edges: map[edgeKey]*Edge{}, out: map[string][]*Edge{}, in: map[string][]*Edge{},
		events: map[string][]string{}, hostOf: map[string]string{},
		Names: NewNames(evs),
	}
	b := &builder{g: g, procs: map[string][]procRec{}, ssh: map[string][]sshSess{}, alias: map[string]string{}, logins: map[string]string{}}
	var hostNames []string
	for h := range hosts {
		hostNames = append(hostNames, h)
	}
	slices.Sort(hostNames)
	for _, h := range hostNames {
		for _, a := range hosts[h] {
			if p, err := netip.ParseAddr(a); err == nil {
				g.hostOf[p.Unmap().String()] = h
			}
		}
	}
	b.registerSessions(evs)
	for _, h := range hostNames {
		g.node(HostID(h), Host, h, h, time.Time{})
		for _, a := range hosts[h] {
			if p, err := netip.ParseAddr(a); err == nil {
				ip := p.Unmap().String()
				g.node(IPID(ip), IP, ip, "", time.Time{})
				g.edge(HostID(h), IPID(ip), Owns, &event.Event{ID: "inventory"})
			}
		}
	}
	for i := range evs {
		b.add(&evs[i])
	}
	b.lateral(evs)
	return g
}

func (b *builder) host(e *event.Event) string {
	if e.Host == "" {
		return ""
	}
	b.g.node(HostID(e.Host), Host, e.Host, e.Host, e.Time)
	return HostID(e.Host)
}

func (b *builder) user(host, name string, t time.Time) string {
	if name == "" {
		return ""
	}
	b.g.node(UserID(host, name), User, name+"@"+host, host, t)
	return UserID(host, name)
}

func (b *builder) ip(ip string, t time.Time) string {
	if ip == "" {
		return ""
	}
	b.g.node(IPID(ip), IP, ip, "", t)
	return IPID(ip)
}

func (b *builder) file(host, p string, t time.Time) string {
	if p == "" {
		return ""
	}
	b.g.node(FileID(host, p), File, p, host, t)
	return FileID(host, p)
}

// actor is the process behind an event, else the host.
func (b *builder) actor(e *event.Event) string {
	if p := b.processFor(e); p != "" {
		return p
	}
	return b.host(e)
}

func (b *builder) add(e *event.Event) {
	g := b.g
	host := b.host(e)
	switch e.Kind {
	case event.AuthFail:
		u := b.user(e.Host, e.User, e.Time)
		ip := b.ip(e.SrcIP, e.Time)
		g.edge(ip, u, FailedLogin, e)
		g.touch(e, host, u, ip)
	case event.AuthOK:
		u := b.user(e.Host, e.User, e.Time)
		ip := b.ip(e.SrcIP, e.Time)
		var s string
		if e.SrcIP != "" {
			s = b.sessionFor(e)
			b.sessionNode(s, e, ip)
			g.edge(ip, s, Login, e)
			g.edge(s, u, As, e)
		}
		g.touch(e, host, u, ip, s)
	case event.SessionOpen, event.SessionClose:
		u := b.user(e.Host, e.User, e.Time)
		ip := b.ip(e.SrcIP, e.Time)
		s := b.sessionFor(e)
		if s != "" {
			b.sessionNode(s, e, ip)
			g.edge(s, u, As, e)
			if ip != "" {
				g.edge(ip, s, Login, e)
			}
		}
		g.touch(e, host, u, ip, s)
	case event.Sudo, event.PrivChange:
		if e.Attr("ambiguous") == "yes" {
			g.touch(e, host, b.user(e.Host, g.Names.Name(e.Host, e.AUID), e.Time))
			return
		}
		login := e.AUID
		if login == "" {
			login = e.Attr("logname")
		}
		from := b.user(e.Host, g.Names.Name(e.Host, login), e.Time)
		to := b.user(e.Host, g.Names.Name(e.Host, e.User), e.Time)
		if e.User == "" {
			to = b.user(e.Host, "root", e.Time)
		}
		g.edge(from, to, Became, e)
		g.touch(e, host, from, to)
	case event.Exec:
		b.exec(e)
	case event.FileRead, event.FileWrite, event.FileCreate, event.FileDelete, event.FileChmod, event.FileRename:
		b.fileEvent(e)
	case event.NetConn:
		b.net(e)
	case event.DNSQuery:
		a := host
		if a == "" {
			a = b.ip(e.SrcIP, e.Time)
		}
		d := DomainID(e.Domain)
		g.node(d, Domain, e.Domain, "", e.Time)
		g.edge(a, d, Queried, e)
		ids := []string{a, d}
		for _, ans := range e.Answers {
			if p, err := netip.ParseAddr(ans); err == nil {
				ip := b.ip(p.Unmap().String(), e.Time)
				g.edge(d, ip, Resolves, e)
				ids = append(ids, ip)
			}
		}
		g.touch(e, ids...)
	case event.AccountCreate, event.AccountModify:
		target := b.user(e.Host, e.User, e.Time)
		login := b.user(e.Host, g.Names.Login(e), e.Time)
		if e.Kind == event.AccountCreate {
			g.edge(login, target, Created, e)
		}
		g.touch(e, host, target, login)
	case event.LogTamper, event.ServiceChange, event.BackupSnapshot:
		g.touch(e, host, b.user(e.Host, g.Names.Login(e), e.Time))
	}
}

func (b *builder) sessionNode(id string, e *event.Event, ip string) {
	if id == "" {
		return
	}
	n := b.g.node(id, Session, "login session on "+e.Host, e.Host, e.Time)
	if n.Attrs == nil {
		n.Attrs = map[string]string{}
	}
	if ip != "" && n.Attrs["src"] == "" {
		n.Attrs["src"] = strings.TrimPrefix(ip, "ip:")
	}
	if e.User != "" && n.Attrs["user"] == "" {
		n.Attrs["user"] = e.User
	}
}

func (b *builder) exec(e *event.Event) {
	g := b.g
	host := b.host(e)
	pid := e.PID
	if pid == 0 {
		g.touch(e, host)
		return
	}
	id := fmt.Sprintf("process:%s:%d:%d", esc(e.Host), pid, e.Time.UnixMilli())
	n := g.node(id, Process, procLabel(e.Exe, e.Cmd, pid), e.Host, e.Time)
	if n.Attrs == nil {
		n.Attrs = map[string]string{"exe": e.Exe, "cmd": e.Cmd}
	}
	if prev, ok := b.procAt(e.Host, pid); ok && prev != id {
		if pn := g.nodes[prev]; pn != nil && e.Time.Sub(pn.First) <= reexecWindow {
			g.edge(prev, id, Became, e)
		}
	}
	if e.PPID != 0 {
		if parent, ok := b.procAt(e.Host, e.PPID); ok && parent != id {
			g.edge(parent, id, Spawned, e)
		}
	}
	key := hostPid(e.Host, pid)
	if rs := b.procs[key]; len(rs) == 0 || rs[len(rs)-1].id != id {
		b.procs[key] = append(rs, procRec{id, e.Time})
	}
	eff := b.user(e.Host, g.Names.Effective(e), e.Time)
	g.edge(id, eff, As, e)
	n.Attrs["user"] = g.Names.Effective(e)
	if login := g.Names.Login(e); login != "" {
		n.Attrs["login"] = login
	}
	ids := []string{host, id, eff}
	if s := b.sessionFor(e); s != "" {
		b.sessionNode(s, e, "")
		g.edge(s, id, Ran, e)
		ids = append(ids, s)
	}
	g.touch(e, ids...)
}

func (b *builder) fileEvent(e *event.Event) {
	g := b.g
	host := b.host(e)
	a := b.actor(e)
	f := b.file(e.Host, e.Path, e.Time)
	if f != "" && e.Attr("path_unresolved") == "yes" {
		if n := g.nodes[f]; n.Attrs == nil {
			n.Attrs = map[string]string{"unresolved": "yes"}
		}
	}
	rel := map[event.Kind]Rel{event.FileRead: Read, event.FileWrite: Wrote, event.FileCreate: Created,
		event.FileDelete: Deleted, event.FileChmod: Chmod, event.FileRename: Renamed}[e.Kind]
	g.edge(a, f, rel, e)
	ids := []string{host, a, f}
	if e.Kind == event.FileRename {
		nf := b.file(e.Host, e.NewPath, e.Time)
		g.edge(f, nf, RenamedTo, e)
		ids = append(ids, nf)
	}
	g.touch(e, ids...)
}

func (b *builder) net(e *event.Event) {
	g := b.g
	host := b.host(e)
	dst, src := b.ip(e.DstIP, e.Time), b.ip(e.SrcIP, e.Time)
	if e.Attr("direction") == "in" {
		g.edge(src, host, Connected, e)
		g.touch(e, host, src)
		return
	}
	a := b.actor(e)
	if e.PID == 0 && a == "" {
		a = src
	}
	g.edge(a, dst, Connected, e)
	g.touch(e, host, a, dst)
}

// lateral links a host to the hosts it logged in to: a login on B from an
// address that belongs to host A.
func (b *builder) lateral(evs []event.Event) {
	g := b.g
	type hop struct {
		from, to string
		t        time.Time
	}
	var hops []hop
	for i := range evs {
		e := &evs[i]
		if e.Kind != event.AuthOK {
			continue
		}
		from := g.HostOf(e.SrcIP)
		if from == "" {
			continue
		}
		g.edge(HostID(from), HostID(e.Host), SSH, e)
		g.touch(e, HostID(from), HostID(e.Host))
		hops = append(hops, hop{from, e.Host, e.Time})
	}
	for i := range evs {
		e := &evs[i]
		if e.Kind != event.NetConn || e.DstPort != 22 {
			continue
		}
		to := g.HostOf(e.DstIP)
		if to == "" || to == e.Host {
			continue
		}
		for _, h := range hops {
			if h.from == e.Host && h.to == to && e.Time.After(h.t.Add(-30*time.Second)) && e.Time.Before(h.t.Add(5*time.Second)) {
				g.edge(HostID(h.from), HostID(h.to), SSH, e)
				g.touch(e, HostID(h.from), HostID(h.to))
				break
			}
		}
	}
}
