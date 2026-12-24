package query

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/inquest/detect"
	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/incident"
)

// FindingView is one finding as an answer shows it.
type FindingView struct {
	ID         string            `json:"id"`
	Rule       string            `json:"rule"`
	Severity   string            `json:"severity"`
	Stage      string            `json:"stage"`
	Technique  string            `json:"technique"`
	Summary    string            `json:"summary"`
	Host       string            `json:"host,omitempty"`
	First      string            `json:"first"`
	Last       string            `json:"last"`
	Confidence float64           `json:"confidence"`
	Count      int               `json:"count"`
	Entities   []string          `json:"entities,omitempty"`
	Events     []string          `json:"events"`
	Incident   string            `json:"incident,omitempty"`
	Attrs      map[string]string `json:"attrs,omitempty"`
	// Evidence is the first few events, in brief, when one finding is asked for.
	Evidence []string `json:"evidence,omitempty"`
}

// FindingFilter selects findings.
type FindingFilter struct {
	Rule     string
	Host     string
	Entity   string
	Incident string
	// MinSeverity is "low", "medium", "high" or "critical".
	MinSeverity string
}

func severityOf(s string) (detect.Severity, error) {
	switch strings.ToLower(s) {
	case "":
		return 0, nil
	case "low":
		return detect.Low, nil
	case "medium":
		return detect.Medium, nil
	case "high":
		return detect.High, nil
	case "critical":
		return detect.Critical, nil
	}
	return 0, invalid("severity %q is not low, medium, high or critical", clean(s, 20))
}

func (e *Engine) findingView(f detect.Finding, withEvidence bool) FindingView {
	v := FindingView{
		ID: f.ID, Rule: f.Rule, Severity: f.Severity.String(), Stage: string(f.Stage), Technique: f.Technique,
		Summary: clean(f.Summary, 400), Host: clean(f.Host, 64), First: ts(f.First), Last: ts(f.Last), Confidence: f.Confidence, Count: f.Count,
		Entities: slices.Clone(f.Entities), Events: slices.Clone(f.Events), Incident: e.incidentOf[f.ID],
	}
	if len(f.Attrs) > 0 {
		v.Attrs = map[string]string{}
		for k, val := range f.Attrs {
			v.Attrs[clean(k, 40)] = clean(val, MaxField)
		}
	}
	if withEvidence {
		for _, id := range f.Events {
			if len(v.Evidence) >= 20 {
				break
			}
			if i, ok := e.byID[id]; ok {
				v.Evidence = append(v.Evidence, Brief(e.view(i, false)))
			}
		}
	}
	return v
}

// Findings lists findings, oldest first.
func (e *Engine) Findings(f FindingFilter) ([]FindingView, error) {
	min, err := severityOf(f.MinSeverity)
	if err != nil {
		return nil, err
	}
	var out []FindingView
	for _, fd := range e.findings {
		switch {
		case f.Rule != "" && fd.Rule != f.Rule:
			continue
		case f.Host != "" && fd.Host != f.Host:
			continue
		case fd.Severity < min:
			continue
		case f.Incident != "" && e.incidentOf[fd.ID] != f.Incident:
			continue
		case f.Entity != "":
			found := false
			for _, n := range fd.Entities {
				found = found || n == f.Entity
			}
			if !found {
				continue
			}
		}
		out = append(out, e.findingView(fd, false))
	}
	if out == nil {
		out = []FindingView{}
	}
	return out, nil
}

// Finding returns one finding with its evidence.
func (e *Engine) Finding(id string) (FindingView, error) {
	for _, f := range e.findings {
		if f.ID == id {
			return e.findingView(f, true), nil
		}
	}
	return FindingView{}, fmt.Errorf("%w: no finding %q", ErrNotFound, clean(id, 80))
}

// IncidentBrief is an incident in a line or two.
type IncidentBrief struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Severity string   `json:"severity"`
	Onset    string   `json:"onset"`
	Hosts    []string `json:"hosts"`
	Rules    []string `json:"rules"`
	Findings int      `json:"findings"`
}

// Incidents lists the incidents.
func (e *Engine) Incidents() []IncidentBrief {
	out := []IncidentBrief{}
	for _, inc := range e.result.Incidents {
		out = append(out, IncidentBrief{ID: inc.ID, Summary: clean(inc.Summary, 400), Severity: inc.Severity.String(), Onset: ts(inc.Onset),
			Hosts: slices.Clone(inc.Hosts), Rules: slices.Clone(inc.Rules), Findings: len(inc.Findings)})
	}
	return out
}

// Incident returns one incident in full.
func (e *Engine) Incident(id string) (incident.Incident, error) {
	for _, inc := range e.result.Incidents {
		if inc.ID == id {
			return cloneIncident(inc), nil
		}
	}
	return incident.Incident{}, fmt.Errorf("%w: no incident %q", ErrNotFound, clean(id, 80))
}

// BackupView is one snapshot.
type BackupView struct {
	Event   string `json:"event"`
	ID      string `json:"id"`
	Host    string `json:"host"`
	Asset   string `json:"asset,omitempty"`
	Time    string `json:"time"`
	Verdict string `json:"verdict,omitempty"`
	Notes   string `json:"notes,omitempty"`
}

// Backups lists a host's snapshots, oldest first. With no host it lists every host's.
func (e *Engine) Backups(host string) []BackupView {
	out := []BackupView{}
	for i := range e.events {
		ev := &e.events[i]
		if ev.Kind != event.BackupSnapshot || (host != "" && ev.Host != host) || ev.Host == "pad" {
			continue
		}
		out = append(out, BackupView{Event: ev.ID, ID: clean(ev.Attr("id"), 80), Host: clean(ev.Host, 64), Asset: clean(ev.Attr("asset"), MaxField),
			Time: ts(ev.Time), Verdict: ev.Attr("verdict"), Notes: clean(ev.Attr("notes"), MaxField)})
	}
	return out
}

// IndicatorView is what the case says about one indicator value.
type IndicatorView struct {
	Value string `json:"value"`
	Type  string `json:"type"`
	// Listed are the entries of the indicator list that match.
	Listed []string `json:"listed,omitempty"`
	// Events are the events that involve it.
	Events EventPage `json:"events"`
}

// Indicator finds the events that involve an address, a domain, a file hash or
// a file name, and the indicator-list entries that match it.
func (e *Engine) Indicator(value string, limit int) (IndicatorView, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 512 {
		return IndicatorView{}, invalid("an indicator is a value of 1 to 512 characters")
	}
	v := IndicatorView{Value: clean(value, MaxField)}
	low := strings.ToLower(strings.TrimSuffix(value, "."))
	isIP := canonIP(value) != ""
	if isIP {
		value = canonIP(value)
		v.Type = "address"
	} else if strings.Count(low, ".") >= 1 && !strings.Contains(low, "/") && !strings.ContainsAny(low, " \t") {
		v.Type = "domain"
	} else if len(low) == 64 || len(low) == 40 || len(low) == 32 {
		v.Type = "hash"
	} else {
		v.Type = "name"
	}
	for i := range e.events {
		ev := &e.events[i]
		if ev.Kind != event.IOC {
			continue
		}
		iv := ev.Attr("ioc_value")
		if iv == value || iv == low || (v.Type == "domain" && strings.HasSuffix(low, "."+iv)) {
			v.Listed = append(v.Listed, fmt.Sprintf("%s %s %s", ev.ID, ev.Attr("ioc_type"), clean(ev.Attr("label"), 80)))
		}
	}
	match := func(i int) bool {
		ev := &e.events[i]
		if ev.Kind == event.IOC {
			return false
		}
		switch v.Type {
		case "address":
			if ev.SrcIP == value || ev.DstIP == value {
				return true
			}
			for _, a := range ev.Answers {
				if a == value {
					return true
				}
			}
		case "domain":
			if domainMatch(ev, low) {
				return true
			}
		case "hash":
			return ev.Attr("sha256") == low
		}
		// A name with a dot is as likely a file as a domain, so a domain is also looked for as a name.
		return baseOf(ev.Path) == value || baseOf(ev.NewPath) == value || baseOf(ev.Exe) == value || strings.Contains(ev.Cmd, value)
	}
	limit = limitOf(limit)
	v.Events = EventPage{Events: []EventView{}}
	for i := range e.events {
		if match(i) {
			v.Events.Total++
			if len(v.Events.Events) < limit {
				v.Events.Events = append(v.Events.Events, e.view(i, false))
			}
		}
	}
	return v, nil
}

func baseOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// cloneIncident copies what a caller could change, so an answer is not the
// engine's own data.
func cloneIncident(inc incident.Incident) incident.Incident {
	inc.Findings, inc.Rules, inc.Hosts = slices.Clone(inc.Findings), slices.Clone(inc.Rules), slices.Clone(inc.Hosts)
	inc.Principals.Users, inc.Principals.Sessions = slices.Clone(inc.Principals.Users), slices.Clone(inc.Principals.Sessions)
	inc.Principals.Processes, inc.Principals.Addresses = slices.Clone(inc.Principals.Processes), slices.Clone(inc.Principals.Addresses)
	for _, r := range []*[]incident.Item{&inc.Radius.Direct, &inc.Radius.Reached, &inc.Radius.Exposed} {
		*r = slices.Clone(*r)
		for i := range *r {
			(*r)[i].Events = slices.Clone((*r)[i].Events)
		}
	}
	dropped := map[string]int{}
	for k, v := range inc.Radius.Dropped {
		dropped[k] = v
	}
	inc.Radius.Dropped = dropped
	inc.Recovery = slices.Clone(inc.Recovery)
	for i := range inc.Recovery {
		inc.Recovery[i].Rejected = slices.Clone(inc.Recovery[i].Rejected)
	}
	inc.Remediation = slices.Clone(inc.Remediation)
	for i := range inc.Remediation {
		inc.Remediation[i].Events = slices.Clone(inc.Remediation[i].Events)
	}
	return inc
}
