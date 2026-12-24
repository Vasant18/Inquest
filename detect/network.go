package detect

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/Vasant18/inquest/event"
)

// internal reports whether an address is one that never leaves a network.
func internal(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast()
}

// indicatorTraffic: a connection, a lookup, a file or a command matches an
// indicator the case came with.
func (r *run) indicatorTraffic() []Finding {
	type k struct{ host, what, value string }
	groups := map[k][]*event.Event{}
	hits := map[k]*event.Event{}
	add := func(e *event.Event, what, value string, ind *event.Event) {
		kk := k{e.Host, what, value}
		groups[kk] = append(groups[kk], e)
		hits[kk] = ind
	}
	r.each(func(e *event.Event) {
		switch e.Kind {
		case event.NetConn:
			if e.Attr("direction") == "in" {
				if ind, ok := r.iocs.ips[e.SrcIP]; ok {
					add(e, "connection from", e.SrcIP, ind)
				}
			} else if ind, ok := r.iocs.ips[e.DstIP]; ok && e.DstIP != "" {
				add(e, "connection to", e.DstIP, ind)
			}
		case event.DNSQuery:
			if ind, name := r.iocs.domain(e.Domain); ind != nil {
				add(e, "lookup of", name, ind)
			}
			for _, a := range e.Answers {
				if ind, ok := r.iocs.ips[a]; ok {
					add(e, "lookup resolving to", a, ind)
				}
			}
		case event.FileCreate, event.FileWrite, event.FileRename, event.FileRead, event.FileChmod:
			if h := e.Attr("sha256"); h != "" {
				if ind, ok := r.iocs.hashes[h]; ok {
					add(e, "file with the hash", h, ind)
				}
			}
			if ind, ok := r.iocs.names[baseName(e.Path)]; ok && e.Kind != event.FileRead {
				add(e, "file named", baseName(e.Path), ind)
			}
		case event.Exec:
			if ind, ok := r.iocs.names[baseName(exePath(e))]; ok {
				add(e, "program named", baseName(exePath(e)), ind)
			}
			for _, w := range shellSplit(e.Cmd) {
				if ind, ok := r.iocs.urls[w]; ok {
					add(e, "command using", w, ind)
				}
			}
		}
	})
	var out []Finding
	for _, g := range sortedGroups(groups, func(a, b k) int {
		return strings.Compare(a.host+"\x00"+a.what+"\x00"+a.value, b.host+"\x00"+b.what+"\x00"+b.value)
	}) {
		sev, stage, tech := High, C2, "T1071"
		switch g.key.what {
		case "connection from":
			sev = Medium
		case "file with the hash", "file named", "program named":
			stage, tech = Execution, "T1105"
			if g.key.what != "file with the hash" {
				sev = Medium
			}
		case "command using":
			stage, tech = Execution, "T1105"
		}
		f := r.newFinding(sev, stage, tech, g.key.host,
			fmt.Sprintf("%s %s on %s, on the indicator list (%s)", g.key.what, q(g.key.value), g.key.host, labelOf(hits[g.key])),
			append(g.evs, hits[g.key]))
		f.Attrs = map[string]string{"indicator": g.key.value}
		out = append(out, f)
	}
	return out
}

// beaconing: connections to one new destination at near-regular intervals.
func (r *run) beaconing() []Finding {
	type k struct {
		host, dst string
		port      int
	}
	groups := map[k][]*event.Event{}
	for _, e := range r.ofKind(event.NetConn) {
		if e.Attr("direction") == "in" || e.DstIP == "" || e.DstPort == 53 || e.DstPort == 123 {
			continue
		}
		if r.g.HostOf(e.DstIP) != "" || r.base.dsts[e.Host][e.DstIP] > 0 {
			continue
		}
		kk := k{e.Host, e.DstIP, e.DstPort}
		// Two logs may record one connection.
		if g := groups[kk]; len(g) > 0 && e.Time.Sub(g[len(g)-1].Time) < 2*time.Second {
			continue
		}
		groups[kk] = append(groups[kk], e)
	}
	var out []Finding
	for _, g := range sortedGroups(groups, func(a, b k) int {
		return strings.Compare(fmt.Sprintf("%s\x00%s\x00%05d", a.host, a.dst, a.port), fmt.Sprintf("%s\x00%s\x00%05d", b.host, b.dst, b.port))
	}) {
		n := len(g.evs)
		if n < r.cfg.BeaconMin {
			continue
		}
		gaps := make([]float64, 0, n-1)
		for i := 1; i < n; i++ {
			gaps = append(gaps, g.evs[i].Time.Sub(g.evs[i-1].Time).Seconds())
		}
		mean, sd := meanSD(gaps)
		if mean < r.cfg.BeaconMinInterval.Seconds() || mean > r.cfg.BeaconMaxInterval.Seconds() || sd/mean > r.cfg.BeaconCV {
			continue
		}
		f := r.newFinding(Medium, C2, "T1071", g.key.host,
			fmt.Sprintf("%d connections from %s to %s:%d about every %s (spread %.0f%%), a destination it had not contacted before", n, g.key.host, g.key.dst, g.key.port,
				time.Duration(mean*float64(time.Second)).Round(time.Second), 100*sd/mean), g.evs)
		f.Confidence = 0.7
		f.Attrs = map[string]string{"dst": g.key.dst, "interval": fmt.Sprintf("%.1fs", mean)}
		out = append(out, f)
	}
	return out
}

func meanSD(xs []float64) (mean, sd float64) {
	if len(xs) == 0 {
		return 0, 0
	}
	for _, x := range xs {
		mean += x
	}
	mean /= float64(len(xs))
	for _, x := range xs {
		sd += (x - mean) * (x - mean)
	}
	return mean, math.Sqrt(sd / float64(len(xs)))
}

// largeEgress: a lot of data goes to one outside destination the host had not
// used before.
func (r *run) largeEgress() []Finding {
	type k struct{ host, dst string }
	groups := map[k][]*event.Event{}
	for _, e := range r.ofKind(event.NetConn) {
		if e.Attr("direction") == "in" || e.DstIP == "" || internal(e.DstIP) || r.g.HostOf(e.DstIP) != "" || r.base.dsts[e.Host][e.DstIP] > 0 {
			continue
		}
		groups[k{e.Host, e.DstIP}] = append(groups[k{e.Host, e.DstIP}], e)
	}
	var out []Finding
	for _, g := range sortedGroups(groups, func(a, b k) int { return strings.Compare(a.host+"\x00"+a.dst, b.host+"\x00"+b.dst) }) {
		es := g.evs
		var sum int64
		lo := 0
		bestLo, bestHi, best := 0, 0, int64(0)
		for hi := range es {
			sum += es[hi].BytesOut
			for es[hi].Time.Sub(es[lo].Time) > r.cfg.EgressWindow {
				sum -= es[lo].BytesOut
				lo++
			}
			if sum > best {
				best, bestLo, bestHi = sum, lo, hi
			}
		}
		if best < r.cfg.EgressBytes {
			continue
		}
		win := es[bestLo : bestHi+1]
		f := r.newFinding(High, Exfil, "T1048", g.key.host,
			fmt.Sprintf("%.0f MiB sent from %s to %s in %s, an outside address it had not used before", float64(best)/(1<<20), g.key.host, g.key.dst,
				win[len(win)-1].Time.Sub(win[0].Time).Round(time.Second)), win)
		f.Attrs = map[string]string{"dst": g.key.dst, "bytes": fmt.Sprint(best)}
		out = append(out, f)
	}
	return out
}
