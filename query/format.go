package query

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Vasant18/inquest/incident"
)

// MaxText is the most bytes a rendered answer has.
const MaxText = 24 << 10

// Cap shortens s to max bytes on a line boundary, saying how much was left out.
func Cap(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := strings.LastIndexByte(s[:max], '\n')
	if cut < max/2 {
		cut = max
	}
	for cut > 0 && !isRuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + fmt.Sprintf("\n[%d more bytes not shown; ask for less, or narrow the query]", len(s)-cut)
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }

// FormatPage renders a page of events.
func FormatPage(p EventPage) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d of %d matching events\n", len(p.Events), p.Total)
	for _, v := range p.Events {
		b.WriteString(Brief(v))
		if v.Flag != "" {
			b.WriteString("  [reads like an instruction]")
		}
		b.WriteByte('\n')
	}
	if p.Next != "" {
		fmt.Fprintf(&b, "more: pass cursor %s\n", p.Next)
	}
	return finish(b.String())
}

// FormatEvent renders one event in full.
func FormatEvent(v EventView) string {
	var b strings.Builder
	b.WriteString(Brief(v) + "\n")
	fmt.Fprintf(&b, "raw (%s line %d): %s\n", v.RawSource, v.RawLine, v.Raw)
	if len(v.Nodes) > 0 {
		fmt.Fprintf(&b, "about: %s\n", strings.Join(v.Nodes, ", "))
	}
	if len(v.Findings) > 0 {
		fmt.Fprintf(&b, "cited by: %s\n", strings.Join(v.Findings, ", "))
	}
	if v.Flag != "" {
		fmt.Fprintf(&b, "note: %s\n", v.Flag)
	}
	return finish(b.String())
}

// FormatEntity renders an entity and its links.
func FormatEntity(v EntityView) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s) %s .. %s, %d events\n", v.ID, v.Kind, v.First, v.Last, v.Events)
	keys := make([]string, 0, len(v.Attrs))
	for k := range v.Attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "  %s: %s\n", k, v.Attrs[k])
	}
	for _, group := range []struct {
		name  string
		links []Link
	}{{"out", v.Out}, {"in", v.In}} {
		for _, l := range group.links {
			fmt.Fprintf(&b, "  %s %s %s x%d %s .. %s  events: %s\n", group.name, l.Rel, l.Other, l.Count, l.First, l.Last, strings.Join(l.Events, ","))
		}
	}
	if v.More > 0 {
		fmt.Fprintf(&b, "  and %d more links\n", v.More)
	}
	if len(v.Findings) > 0 {
		fmt.Fprintf(&b, "findings: %s\n", strings.Join(v.Findings, ", "))
		if v.FindingsMore > 0 {
			fmt.Fprintf(&b, "%d more findings are about it and not listed\n", v.FindingsMore)
		}
	}
	if len(v.Incidents) > 0 {
		fmt.Fprintf(&b, "incidents: %s\n", strings.Join(v.Incidents, ", "))
	}
	return finish(b.String())
}

// FormatFindings renders a page of findings, one per line, and says how many were not shown.
func FormatFindings(p FindingPage) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d of %d findings, strongest first\n", len(p.Findings), p.Total)
	for _, f := range p.Findings {
		inc := ""
		if f.Incident != "" {
			inc = " " + f.Incident
		}
		fmt.Fprintf(&b, "%s %s %s %s %s%s: %s\n", f.ID, f.First, f.Severity, f.Rule, f.Host, inc, f.Summary)
	}
	if p.More > 0 {
		fmt.Fprintf(&b, "%d more not shown: narrow by rule, host, entity, incident or severity, or raise the limit\n", p.More)
	}
	return finish(b.String())
}

// FormatFinding renders one finding with its evidence.
func FormatFinding(f FindingView) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s severity %s, stage %s, technique %s, confidence %.2f\n", f.ID, f.Rule, f.Severity, f.Stage, f.Technique, f.Confidence)
	fmt.Fprintf(&b, "%s\n%s .. %s on %s, %d events, incident %s\n", f.Summary, f.First, f.Last, f.Host, f.Count, f.Incident)
	fmt.Fprintf(&b, "entities: %s\n", strings.Join(f.Entities, ", "))
	fmt.Fprintf(&b, "event ids: %s\n", strings.Join(f.Events, ","))
	for _, ev := range f.Evidence {
		fmt.Fprintf(&b, "  %s\n", ev)
	}
	return finish(b.String())
}

// FormatIncidents renders the list of incidents.
func FormatIncidents(is []IncidentBrief) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d incidents\n", len(is))
	for _, i := range is {
		fmt.Fprintf(&b, "%s %s %s onset %s hosts %s: %s\n", i.ID, i.Severity, strings.Join(i.Rules, ","), i.Onset, strings.Join(i.Hosts, ","), i.Summary)
	}
	return finish(b.String())
}

func itemLines(b *strings.Builder, title string, items []incident.Item, dropped int, max int) {
	fmt.Fprintf(b, "%s (%d)\n", title, len(items))
	for i, it := range items {
		if i >= max {
			fmt.Fprintf(b, "  and %d more\n", len(items)-max)
			break
		}
		fmt.Fprintf(b, "  %s %s %s: %s\n", it.Node, it.First.Format("15:04:05"), it.Last.Format("15:04:05"), cut(it.What, MaxField))
	}
	if dropped > 0 {
		fmt.Fprintf(b, "  %d more were left out\n", dropped)
	}
}

// FormatIncident renders an incident: when and how, who and what, and what to do.
func FormatIncident(inc incident.Incident) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n%s\n", inc.ID, inc.Severity, cut(inc.Summary, 400))
	fmt.Fprintf(&b, "onset %s; %s .. %s\n", ts(inc.Onset), ts(inc.First), ts(inc.Last))
	fmt.Fprintf(&b, "initial access (seen: %v): %s %s %s event %s\n", inc.Initial.Seen, inc.Initial.Rule, inc.Initial.Host, ts(inc.Initial.Time), inc.Initial.Event)
	fmt.Fprintf(&b, "  %s\n", cut(inc.Initial.Summary, 400))
	fmt.Fprintf(&b, "hosts: %s\nfindings: %s\n", strings.Join(inc.Hosts, ", "), strings.Join(inc.Findings, ", "))
	if inc.FindingsNotShown > 0 {
		fmt.Fprintf(&b, "%d more findings are part of it and not listed: ask for them by incident\n", inc.FindingsNotShown)
	}
	p := inc.Principals
	fmt.Fprintf(&b, "attacker addresses: %s\nusers: %s\nsessions: %s\nprocesses: %d\n", strings.Join(p.Addresses, ", "), strings.Join(p.Users, ", "), strings.Join(p.Sessions, ", "), len(p.Processes))
	itemLines(&b, "blast radius: direct", inc.Radius.Direct, inc.Radius.Dropped["direct"], 30)
	itemLines(&b, "blast radius: reached", inc.Radius.Reached, inc.Radius.Dropped["reached"], 30)
	itemLines(&b, "blast radius: exposed", inc.Radius.Exposed, inc.Radius.Dropped["exposed"], 30)
	b.WriteString("recovery points\n")
	for _, rp := range inc.Recovery {
		if rp.Rebuild {
			fmt.Fprintf(&b, "  %s %s: REBUILD, %s\n", rp.Host, rp.Asset, cut(rp.Reason, MaxField))
			continue
		}
		fmt.Fprintf(&b, "  %s %s: snapshot %s at %s (%s); onset %s\n", rp.Host, rp.Asset, rp.Snapshot, ts(rp.Time), cut(rp.Reason, MaxField), ts(rp.Onset))
		for _, r := range rp.Rejected {
			fmt.Fprintf(&b, "    not used: %s\n", cut(r, MaxField))
		}
	}
	b.WriteString("playbook\n")
	for _, st := range inc.Remediation {
		fmt.Fprintf(&b, "  %d. [%s] %s  (%s)\n", st.Order, st.Phase, st.Action, cut(st.Why, 200))
	}
	return finish(b.String())
}

// FormatBackups renders snapshots.
func FormatBackups(bs []BackupView) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d snapshots\n", len(bs))
	for _, s := range bs {
		fmt.Fprintf(&b, "%s %s %s %s %s verdict=%s %s\n", s.Event, s.Host, s.Asset, s.ID, s.Time, s.Verdict, s.Notes)
	}
	return finish(b.String())
}

// FormatIndicator renders what the case says about an indicator.
func FormatIndicator(v IndicatorView) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s)\n", v.Value, v.Type)
	if len(v.Listed) == 0 {
		b.WriteString("not on the indicator list\n")
	}
	for _, l := range v.Listed {
		fmt.Fprintf(&b, "listed: %s\n", l)
	}
	b.WriteString(FormatPage(v.Events))
	return finish(b.String())
}

// Overview is the first thing to read about a case.
type Overview struct {
	First, Last string
	Events      int
	Kinds       map[string]int
	Hosts       []string
	Findings    map[string]int
	Incidents   []IncidentBrief
	Notices     int
	Flagged     int
	Sources     int
}

// Overview summarises the case.
func (e *Engine) qOverview() Overview {
	f, l := e.Span()
	o := Overview{First: ts(f), Last: ts(l), Events: len(e.events), Kinds: e.Counts(), Findings: map[string]int{}, Incidents: e.qIncidents(), Notices: len(e.result.Notices), Flagged: len(e.flagged)}
	for h := range e.hosts {
		o.Hosts = append(o.Hosts, h)
	}
	sort.Strings(o.Hosts)
	for _, fd := range e.findings {
		o.Findings[fd.Severity.String()]++
	}
	return o
}

// FormatOverview renders the overview.
func FormatOverview(o Overview) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d events from %s to %s; hosts: %s\n", o.Events, o.First, o.Last, strings.Join(o.Hosts, ", "))
	kinds := make([]string, 0, len(o.Kinds))
	for k := range o.Kinds {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		fmt.Fprintf(&b, "  %s: %d\n", k, o.Kinds[k])
	}
	fmt.Fprintf(&b, "findings: critical %d, high %d, medium %d, low %d; notices (weak, in no incident): %d\n", o.Findings["critical"], o.Findings["high"], o.Findings["medium"], o.Findings["low"], o.Notices)
	if o.Flagged > 0 {
		fmt.Fprintf(&b, "events whose text reads like an instruction: %d\n", o.Flagged)
	}
	b.WriteString(FormatIncidents(o.Incidents))
	return finish(b.String())
}
