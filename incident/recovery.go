package incident

import (
	"fmt"
	"sort"
	"time"

	"github.com/Vasant18/inquest/detect"
	"github.com/Vasant18/inquest/event"
)

// RecoveryPoint is the backup to restore a host's asset from, or the news
// that there is none.
type RecoveryPoint struct {
	Host     string
	Asset    string
	Snapshot string
	// Event is the snapshot's record, for a citation.
	Event string
	Time  time.Time
	// Verdict is the backup system's own: "clean", or "" when it gave none.
	Verdict string
	// Onset is the time the choice was made against, which can be earlier than
	// the host's first finding if a snapshot was marked bad before it.
	Onset time.Time
	// Rebuild is true when no snapshot qualifies: restoring is not an option.
	Rebuild bool
	Reason  string
	// Rejected are the snapshots after the choice and why they were not used.
	Rejected []string
}

// hostOnsets is when each affected host was first compromised: its earliest
// strong finding, or the time the attack reached it.
func hostOnsets(fs []detect.Finding, hosts []string, global time.Time) map[string]time.Time {
	on := map[string]time.Time{}
	for _, f := range fs {
		if !f.Strong() {
			continue
		}
		if t, ok := on[f.Host]; !ok || f.First.Before(t) {
			on[f.Host] = f.First
		}
	}
	for _, h := range hosts {
		if _, ok := on[h]; !ok {
			on[h] = global
		}
	}
	return on
}

// recovery picks, for each affected host and asset, the newest snapshot that
// is old enough and not marked bad. Nothing taken after the onset is trusted,
// even if the backup system called it clean: it may not have seen the attack yet.
func (a *asm) recovery(inc *Incident, fs []detect.Finding) {
	on := hostOnsets(fs, inc.Hosts, inc.Onset)
	snaps := map[string]map[string][]*event.Event{}
	for i := range a.events {
		e := &a.events[i]
		if e.Kind == event.BackupSnapshot {
			if snaps[e.Host] == nil {
				snaps[e.Host] = map[string][]*event.Event{}
			}
			snaps[e.Host][e.Attr("asset")] = append(snaps[e.Host][e.Attr("asset")], e)
		}
	}
	for _, h := range inc.Hosts {
		assets := snaps[h]
		if len(assets) == 0 {
			inc.Recovery = append(inc.Recovery, RecoveryPoint{Host: h, Onset: on[h], Rebuild: true, Reason: "the case has no backup records for this host"})
			continue
		}
		names := make([]string, 0, len(assets))
		for n := range assets {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, asset := range names {
			inc.Recovery = append(inc.Recovery, choose(h, asset, assets[asset], on[h], a.cfg.Margin))
		}
	}
}

func bad(e *event.Event) bool {
	v := e.Attr("verdict")
	return v == "suspect" || v == "infected"
}

func choose(host, asset string, ss []*event.Event, onset time.Time, margin time.Duration) RecoveryPoint {
	sort.SliceStable(ss, func(i, j int) bool { return event.Compare(*ss[i], *ss[j]) < 0 })
	rp := RecoveryPoint{Host: host, Asset: asset, Onset: onset}
	// A snapshot marked bad shows the data was already bad when it was taken.
	var note string
	for _, s := range ss {
		if bad(s) && s.Time.Before(onset) {
			onset = s.Time
			rp.Onset = onset
			note = fmt.Sprintf("snapshot %s, marked %s, is older than the first finding, so the onset is taken as its time", snapID(s), s.Attr("verdict"))
			break
		}
	}
	cut := onset.Add(-margin)
	var pick *event.Event
	for _, s := range ss {
		if !s.Time.After(cut) {
			pick = s
		}
	}
	for _, s := range ss {
		if pick != nil && !s.Time.After(pick.Time) {
			continue
		}
		switch {
		case s.Time.After(onset) && !bad(s):
			rp.Rejected = append(rp.Rejected, fmt.Sprintf("%s: taken after the onset, not trusted although %s", snapID(s), verdictText(s)))
		case bad(s):
			rp.Rejected = append(rp.Rejected, fmt.Sprintf("%s: marked %s", snapID(s), s.Attr("verdict")))
		default:
			rp.Rejected = append(rp.Rejected, fmt.Sprintf("%s: taken less than %s before the onset", snapID(s), margin))
		}
	}
	if pick == nil {
		rp.Rebuild = true
		rp.Reason = "no snapshot of this asset was taken at least " + margin.String() + " before the onset and left unmarked; rebuild instead of restoring"
		if note != "" {
			rp.Reason += " (" + note + ")"
		}
		return rp
	}
	rp.Snapshot, rp.Event, rp.Time, rp.Verdict = snapID(pick), pick.ID, pick.Time, pick.Attr("verdict")
	rp.Reason = fmt.Sprintf("the newest snapshot taken %s before the onset; %s", onset.Sub(pick.Time).Round(time.Minute), verdictText(pick))
	if note != "" {
		rp.Reason += "; " + note
	}
	return rp
}

func snapID(e *event.Event) string {
	if id := e.Attr("id"); id != "" {
		return event.Cut(event.Printable(id), 80)
	}
	return e.ID
}

func verdictText(e *event.Event) string {
	if v := e.Attr("verdict"); v != "" {
		return "the backup system called it " + v
	}
	return "the backup system gave no verdict"
}
