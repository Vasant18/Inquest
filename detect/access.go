package detect

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/graph"
)

// loginIP is a login event worth counting: it names an address. An event
// whose address could not be told apart from text an attacker chose has none.
func loginAttempts(r *run, kind event.Kind) map[string][]*event.Event {
	out := map[string][]*event.Event{}
	for _, e := range r.ofKind(kind) {
		if e.SrcIP != "" {
			out[e.SrcIP] = append(out[e.SrcIP], e)
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// bruteForce: many failed logins from one address, then a login from it.
func (r *run) bruteForce() []Finding {
	fails, oks := loginAttempts(r, event.AuthFail), loginAttempts(r, event.AuthOK)
	var out []Finding
	for _, ip := range sortedKeys(fails) {
		fs := fails[ip]
		type burst struct {
			first, reached, last int
		}
		var bursts []burst
		start := 0
		for j := range fs {
			for fs[j].Time.Sub(fs[start].Time) > r.cfg.BruteWindow {
				start++
			}
			if j-start+1 < r.cfg.BruteFails {
				continue
			}
			// A run of failures each of which has enough before it is one burst.
			if n := len(bursts); n > 0 && bursts[n-1].last == j-1 {
				bursts[n-1].last = j
				continue
			}
			bursts = append(bursts, burst{first: start, reached: j, last: j})
		}
		// The first success on each host within reach of each burst, by binary search.
		byHost := map[string][]*event.Event{}
		for _, ok := range oks[ip] {
			byHost[ok.Host] = append(byHost[ok.Host], ok)
		}
		hostNames := sortedKeys(byHost)
		for _, b := range bursts {
			reached, last := fs[b.reached].Time, fs[b.last].Time
			var logins []*event.Event
			for _, host := range hostNames {
				list := byHost[host]
				i := sort.Search(len(list), func(i int) bool { return !list[i].Time.Before(reached) })
				if i < len(list) && !list[i].Time.After(last.Add(r.cfg.BruteAfter)) {
					logins = append(logins, list[i])
				}
			}
			sort.SliceStable(logins, func(i, j int) bool { return logins[i].Time.Before(logins[j].Time) })
			for _, ok := range logins {
				burstEvents := fs[b.first : b.last+1]
				users := map[string]bool{}
				for _, f := range burstEvents {
					users[f.User] = true
				}
				names := sortedKeys(users)
				f := r.newFinding(High, Initial, "T1110", ok.Host,
					fmt.Sprintf("%s from %s in %s, then a login as %s on %s", plural(len(burstEvents), "failed login"), ip,
						last.Sub(fs[b.first].Time).Round(time.Second), q(ok.User), ok.Host),
					append(slices.Clone(burstEvents), ok))
				f.Confidence = 0.9
				if users[ok.User] {
					f.Confidence = 0.95
				}
				f.Attrs = map[string]string{"src": ip, "user": ok.User, "targets": joinNames(names, 5)}
				out = append(out, f)
			}
		}
	}
	return out
}

// loginFromIndicator: a login from an address the case lists as bad.
func (r *run) loginFromIndicator() []Finding {
	type k struct{ host, ip, user string }
	groups := map[k][]*event.Event{}
	for _, e := range r.ofKind(event.AuthOK) {
		if _, bad := r.iocs.ips[e.SrcIP]; bad {
			groups[k{e.Host, e.SrcIP, e.User}] = append(groups[k{e.Host, e.SrcIP, e.User}], e)
		}
	}
	var out []Finding
	for _, g := range sortedGroups(groups, func(a, b k) int {
		return strings.Compare(a.host+a.ip+a.user, b.host+b.ip+b.user)
	}) {
		ind := r.iocs.ips[g.key.ip]
		f := r.newFinding(High, Initial, "T1078", g.key.host,
			fmt.Sprintf("login as %s on %s from %s, an address on the indicator list (%s)", q(g.key.user), g.key.host, g.key.ip, labelOf(ind)),
			append(slices.Clone(g.evs), ind))
		f.Attrs = map[string]string{"src": g.key.ip, "user": g.key.user}
		out = append(out, f)
	}
	return out
}

func labelOf(ind *event.Event) string {
	if l := ind.Attr("label"); l != "" {
		return event.Cut(event.Printable(l), 60)
	}
	if n := ind.Attr("name"); n != "" {
		return event.Cut(event.Printable(n), 60)
	}
	return "no label"
}

type group[K comparable] struct {
	key K
	evs []*event.Event
}

func sortedGroups[K comparable](m map[K][]*event.Event, cmp func(a, b K) int) []group[K] {
	out := make([]group[K], 0, len(m))
	for k, v := range m {
		out = append(out, group[K]{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return cmp(out[i].key, out[j].key) < 0 })
	return out
}

// firstSeenLogin: a user with an established pattern logs in from an address
// they never used before.
func (r *run) firstSeenLogin() []Finding {
	type k struct{ host, user, ip string }
	groups := map[k][]*event.Event{}
	for _, e := range r.ofKind(event.AuthOK) {
		if e.SrcIP == "" {
			continue
		}
		uk := key(e.Host, e.User)
		if r.base.logins[uk] < 3 || r.base.loginIPs[uk][e.SrcIP] || r.g.HostOf(e.SrcIP) != "" {
			continue
		}
		groups[k{e.Host, e.User, e.SrcIP}] = append(groups[k{e.Host, e.User, e.SrcIP}], e)
	}
	var out []Finding
	for _, g := range sortedGroups(groups, func(a, b k) int {
		return strings.Compare(a.host+"\x00"+a.user+"\x00"+a.ip, b.host+"\x00"+b.user+"\x00"+b.ip)
	}) {
		f := r.newFinding(Medium, Initial, "T1078", g.key.host,
			fmt.Sprintf("%s logged in on %s from %s, an address they did not use in the first %s", q(g.key.user), g.key.host, g.key.ip, r.cut.Sub(r.start).Round(time.Hour)),
			g.evs[:1])
		f.Count = len(g.evs)
		f.Confidence = 0.5
		f.Attrs = map[string]string{"src": g.key.ip, "user": g.key.user}
		out = append(out, f)
	}
	return out
}

var (
	webUsers   = map[string]bool{"www-data": true, "apache": true, "nginx": true, "httpd": true, "www": true, "tomcat": true, "wwwrun": true, "php-fpm": true}
	webServers = map[string]bool{"nginx": true, "apache2": true, "httpd": true, "php-fpm": true, "php-fpm8": true, "php-cgi": true, "tomcat": true, "gunicorn": true, "uwsgi": true, "lighttpd": true}
	shells     = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "csh": true, "tcsh": true, "ash": true}
	netTools   = map[string]bool{"nc": true, "ncat": true, "netcat": true, "socat": true, "curl": true, "wget": true}
)

// procNode returns the process node an event is about, or "".
func (r *run) procNode(e *event.Event) string {
	for _, id := range r.g.NodesOf(e.ID) {
		if strings.HasPrefix(id, "process:") {
			return id
		}
	}
	return ""
}

// parentExe is the program that started the process an exec event began.
func (r *run) parentExe(e *event.Event) string {
	p := r.procNode(e)
	if p == "" {
		return ""
	}
	for _, ed := range r.g.In(p, graph.Spawned) {
		if n, ok := r.g.Node(ed.From); ok {
			return baseName(n.Attrs["exe"])
		}
	}
	return ""
}

// webserverShell: a web server, or the user it runs as, starts a shell or a
// network tool. That is how a web shell shows.
func (r *run) webserverShell() []Finding {
	type k struct{ host, by string }
	groups := map[k][]*event.Event{}
	for _, e := range r.ofKind(event.Exec) {
		prog := baseName(e.Exe)
		if !shells[prog] && !netTools[prog] {
			continue
		}
		by := ""
		if pe := r.parentExe(e); webServers[pe] {
			by = pe
		} else if u := r.who(e); webUsers[u] {
			by = u
		}
		if by != "" {
			groups[k{e.Host, by}] = append(groups[k{e.Host, by}], e)
		}
	}
	var out []Finding
	for _, g := range sortedGroups(groups, func(a, b k) int { return strings.Compare(a.host+a.by, b.host+b.by) }) {
		cmds := map[string]bool{}
		for _, e := range g.evs {
			cmds[baseName(e.Exe)] = true
		}
		f := r.newFinding(High, Initial, "T1190", g.key.host,
			fmt.Sprintf("%s started by the web server %s on %s: %s", plural(len(g.evs), "program"), g.key.by, g.key.host, joinNames(sortedKeys(cmds), 4)),
			g.evs)
		f.Attrs = map[string]string{"by": g.key.by}
		out = append(out, f)
	}
	return out
}
