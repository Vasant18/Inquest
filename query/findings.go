package query

import (
	"fmt"
	"slices"
	"sort"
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
	// Stage is "exfiltration", "persistence", "initial-access" and so on.
	Stage string
	// MinSeverity is "low", "medium", "high" or "critical".
	MinSeverity string
	// Limit is how many to list, strongest first; the page says how many it left out.
	Limit int
}

// FindingPage is a page of findings, strongest first, and how many were not shown.
type FindingPage struct {
	Findings []FindingView `json:"findings"`
	// Total is how many findings match, over the whole case.
	Total int `json:"total"`
	// More is how many matching findings this page does not list.
	More int `json:"more,omitempty"`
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
		Summary: cut(f.Summary, 400), Host: cut(f.Host, 64), First: ts(f.First), Last: ts(f.Last), Confidence: f.Confidence, Count: f.Count,
		Entities: slices.Clone(f.Entities), Events: slices.Clone(f.Events), Incident: e.incidentOf[f.ID],
	}
	if len(f.Attrs) > 0 {
		v.Attrs = map[string]string{}
		for k, val := range f.Attrs {
			v.Attrs[cut(k, 40)] = cut(val, MaxField)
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

// Findings lists findings, strongest first. With no filter it lists what a
// report lists (a rule that fired too often is cut, with a note), and says how
// many findings there are in all; any filter searches every finding. A page
// says how many matching findings it leaves out.
func (e *Engine) qFindings(f FindingFilter) (FindingPage, error) {
	min, err := severityOf(f.MinSeverity)
	if err != nil {
		return FindingPage{}, err
	}
	filtered := f.Rule != "" || f.Host != "" || f.Entity != "" || f.Incident != "" || f.MinSeverity != "" || f.Stage != ""
	pool := e.findings
	if f.Entity != "" {
		pool = nil
		for _, i := range e.aboutEntity[f.Entity] {
			pool = append(pool, e.findings[i])
		}
	} else if !filtered {
		pool = e.reported
	}
	var match []detect.Finding
	for _, fd := range pool {
		switch {
		case f.Rule != "" && fd.Rule != f.Rule:
		case f.Host != "" && fd.Host != f.Host:
		case f.Stage != "" && string(fd.Stage) != f.Stage:
		case fd.Severity < min:
		case f.Incident != "" && e.incidentOf[fd.ID] != f.Incident:
		default:
			match = append(match, fd)
		}
	}
	total := len(match)
	if !filtered {
		total = len(e.findings)
	}
	sort.SliceStable(match, func(i, j int) bool {
		// A note that a rule was cut leads: what was left out is the first thing to know.
		if ni, nj := match[i].Attrs["limited"] == "yes", match[j].Attrs["limited"] == "yes"; ni != nj {
			return ni
		}
		if match[i].Severity != match[j].Severity {
			return match[i].Severity > match[j].Severity
		}
		if !match[i].First.Equal(match[j].First) {
			return match[i].First.Before(match[j].First)
		}
		return match[i].ID < match[j].ID
	})
	limit := f.Limit
	switch {
	case limit <= 0:
		limit = DefaultFindings
	case limit > MaxFindings:
		limit = MaxFindings
	}
	if len(match) > limit {
		match = match[:limit]
	}
	page := FindingPage{Findings: []FindingView{}, Total: total, More: max(0, total-len(match))}
	for _, fd := range match {
		page.Findings = append(page.Findings, e.findingView(fd, false))
	}
	return page, nil
}

// Finding returns one finding with its evidence.
func (e *Engine) qFinding(id string) (FindingView, error) {
	if i, ok := e.byFinding[id]; ok {
		return e.findingView(e.findings[i], true), nil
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
func (e *Engine) qIncidents() []IncidentBrief {
	out := []IncidentBrief{}
	for _, inc := range e.result.Incidents {
		out = append(out, IncidentBrief{ID: inc.ID, Summary: cut(inc.Summary, 400), Severity: inc.Severity.String(), Onset: ts(inc.Onset),
			Hosts: slices.Clone(inc.Hosts), Rules: slices.Clone(inc.Rules), Findings: len(inc.Findings)})
	}
	return out
}

// Incident returns one incident in full.
func (e *Engine) qIncident(id string) (incident.Incident, error) {
	for _, inc := range e.result.Incidents {
		if inc.ID == id {
			return e.cloneIncident(inc), nil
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
func (e *Engine) qBackups(host string) []BackupView {
	out := []BackupView{}
	for i := range e.events {
		ev := &e.events[i]
		if ev.Kind != event.BackupSnapshot || (host != "" && ev.Host != host) || ev.Host == "pad" {
			continue
		}
		out = append(out, BackupView{Event: ev.ID, ID: cut(ev.Attr("id"), 80), Host: cut(ev.Host, 64), Asset: cut(ev.Attr("asset"), MaxField),
			Time: ts(ev.Time), Verdict: ev.Attr("verdict"), Notes: cut(ev.Attr("notes"), MaxField)})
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
func (e *Engine) qIndicator(value string, limit int) (IndicatorView, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 512 {
		return IndicatorView{}, invalid("an indicator is a value of 1 to 512 characters")
	}
	v := IndicatorView{Value: cut(value, MaxField)}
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
			v.Listed = append(v.Listed, fmt.Sprintf("%s %s %s", ev.ID, ev.Attr("ioc_type"), cut(ev.Attr("label"), 80)))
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
func (e *Engine) cloneIncident(inc incident.Incident) incident.Incident {
	inc.Findings, inc.Rules, inc.Hosts = slices.Clone(inc.Findings), slices.Clone(inc.Rules), slices.Clone(inc.Hosts)
	if len(inc.Findings) > MaxIncidentFindings {
		// The strong findings are listed first: they are what makes it an incident.
		sort.SliceStable(inc.Findings, func(i, j int) bool {
			return e.strong(inc.Findings[i]) && !e.strong(inc.Findings[j])
		})
		inc.FindingsNotShown = len(inc.Findings) - MaxIncidentFindings
		inc.Findings = inc.Findings[:MaxIncidentFindings]
	}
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

func (e *Engine) strong(id string) bool {
	i, ok := e.byFinding[id]
	return ok && e.findings[i].Strong()
}
