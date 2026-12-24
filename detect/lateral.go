package detect

import (
	"fmt"
	"sort"

	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/graph"
)

// Strong says whether a finding is strong enough to call its host
// compromised: weak or unrelated findings do not turn an ordinary login from
// that host into a lateral move, or a few notices into an incident.
func (f Finding) Strong() bool { return shows(f) }

func shows(f Finding) bool {
	if f.Rule == "backup-verdict" || f.Rule == "ambiguous-log-line" {
		return false
	}
	return f.Severity >= High || (f.Severity >= Medium && f.Confidence >= 0.6)
}

// lateralMovement: a host that already shows compromise logs in to another.
func (r *run) lateralMovement(first []Finding) []Finding {
	byID := map[string]*event.Event{}
	for i := range r.events {
		byID[r.events[i].ID] = &r.events[i]
	}
	earliest := map[string]Finding{}
	for _, f := range first {
		if !shows(f) {
			continue
		}
		if cur, ok := earliest[f.Host]; !ok || f.First.Before(cur.First) {
			earliest[f.Host] = f
		}
	}
	var out []Finding
	for _, ed := range r.g.Edges() {
		if ed.Rel != graph.SSH {
			continue
		}
		from, to := ed.From[len("host:"):], ed.To[len("host:"):]
		why, ok := earliest[from]
		if !ok {
			continue
		}
		var hops, support []*event.Event
		for _, id := range ed.Events {
			e := byID[id]
			if e == nil || e.Time.Before(why.First) {
				continue
			}
			if e.Kind == event.AuthOK {
				hops = append(hops, e)
			} else {
				support = append(support, e)
			}
		}
		if len(hops) == 0 {
			continue
		}
		sort.SliceStable(hops, func(i, j int) bool { return hops[i].Time.Before(hops[j].Time) })
		f := r.newFinding(High, Lateral, "T1021.004", to,
			fmt.Sprintf("%s logged in to %s as %s at %s, after %s had shown %s", from, to, q(hops[0].User), hops[0].Time.Format("15:04:05"), from, why.Rule),
			append(append([]*event.Event{}, hops...), support...))
		f.Count = len(hops)
		f.Attrs = map[string]string{"from": from, "to": to, "user": hops[0].User, "because": why.Rule}
		out = append(out, f)
	}
	return out
}
