package detect

import (
	"strings"

	"github.com/Vasant18/inquest/event"
)

// baseline is what was normal before the cut: who logged in from where, who
// used sudo, who ran programs from writable directories, and which
// destinations a host talked to. Rules that ask "is this new?" read it.
type baseline struct {
	loginIPs map[string]map[string]bool // user on host to the addresses they logged in from
	logins   map[string]int
	sudoers  map[string]bool
	writable map[string]int // programs a user on a host ran from writable directories
	dsts     map[string]map[string]int
}

func key(host, name string) string { return host + "\x00" + name }

func newBaseline(r *run) *baseline {
	b := &baseline{
		loginIPs: map[string]map[string]bool{}, logins: map[string]int{}, sudoers: map[string]bool{},
		writable: map[string]int{}, dsts: map[string]map[string]int{},
	}
	r.each(func(e *event.Event) {
		if !r.inBaseline(e.Time) {
			return
		}
		switch e.Kind {
		case event.AuthOK:
			if e.SrcIP == "" {
				return
			}
			k := key(e.Host, e.User)
			if b.loginIPs[k] == nil {
				b.loginIPs[k] = map[string]bool{}
			}
			b.loginIPs[k][e.SrcIP] = true
			b.logins[k]++
		case event.Sudo, event.PrivChange:
			if e.Attr("ambiguous") != "yes" {
				b.sudoers[key(e.Host, r.login(e))] = true
			}
		case event.Exec:
			if isWritableExe(e) {
				b.writable[key(e.Host, r.who(e))]++
			}
		case event.NetConn:
			if b.dsts[e.Host] == nil {
				b.dsts[e.Host] = map[string]int{}
			}
			b.dsts[e.Host][e.DstIP]++
		}
	})
	return b
}

// iocSet is the indicators the case came with, each with the event that gave it.
type iocSet struct {
	ips, domains, hashes, names, urls map[string]*event.Event
}

func newIOCSet(events []event.Event) iocSet {
	s := iocSet{map[string]*event.Event{}, map[string]*event.Event{}, map[string]*event.Event{}, map[string]*event.Event{}, map[string]*event.Event{}}
	for i := range events {
		e := &events[i]
		if e.Kind != event.IOC {
			continue
		}
		v := e.Attr("ioc_value")
		switch e.Attr("ioc_type") {
		case "ip":
			s.ips[v] = e
		case "domain":
			s.domains[v] = e
		case "sha256":
			s.hashes[v] = e
		case "filename":
			s.names[v] = e
		case "url":
			s.urls[v] = e
		}
	}
	return s
}

// domain matches a name or any parent of it down to two labels.
func (s iocSet) domain(name string) (*event.Event, string) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for name != "" && strings.Contains(name, ".") {
		if ev, ok := s.domains[name]; ok {
			return ev, name
		}
		_, rest, _ := strings.Cut(name, ".")
		name = rest
	}
	return nil, ""
}
