// Package check holds an investigator's account to the evidence.
//
// A claim is accepted only if every event it cites exists and is about its
// subject and its kind agrees with what the engine found. What a reader is
// told as verified is a Statement the checker writes from the engine's facts:
// the model's own words are never part of it. Those words, the summary and
// every claim's text, are kept apart, to be shown only under a heading that
// says they are the model's account and not verified. A model cannot use
// them to clear what the engine found, because nothing it says changes a
// verified statement, an actor, the blast radius or a recovery point.
//
// A claim that disagrees with the engine is not dropped: it is kept as
// rejected, with the reason.
//
// It reads the case only through the query layer, so everything it returns is
// safe to print, and it changes nothing.
package check

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/inquest/agent"
	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/incident"
	"github.com/Vasant18/inquest/query"
)

// Status is what became of a claim.
type Status string

const (
	Accepted Status = "accepted"
	// Unconfirmed claims hold up against the evidence but are of a kind no rule covers.
	Unconfirmed Status = "not confirmed by a rule"
	Rejected    Status = "rejected"
)

// Outcome is one claim and how it was judged. Everything in it is safe to print.
type Outcome struct {
	// Claim is what the model said, cleaned. Its Text is the model's own words:
	// show it only in the section that says it is not verified. For a recovery
	// point it is empty, as the checker writes that text itself.
	Claim  agent.Claim `json:"claim"`
	Status Status      `json:"status"`
	// Statement is what the checker verified, written from the engine's facts
	// and never from the model's words. It is empty unless the claim was accepted.
	Statement string `json:"statement,omitempty"`
	// Reasons say why a claim was rejected, or note what a reader should know.
	Reasons []string `json:"reasons,omitempty"`
	// Flagged is set when a cited event, or the claim's own text, reads like an instruction.
	Flagged bool `json:"flagged,omitempty"`
}

// Summary is the model's summary. It is the model's own words: show it only
// where it is labelled as not verified. When it tries to clear what the
// engine found it is withheld, and Withheld says why.
type Summary struct {
	Text     string `json:"text,omitempty"`
	Withheld string `json:"withheld,omitempty"`
	Flagged  bool   `json:"flagged,omitempty"`
}

// Report is an account after checking.
type Report struct {
	Summary     Summary   `json:"summary"`
	Accepted    []Outcome `json:"accepted"`
	Unconfirmed []Outcome `json:"unconfirmed"`
	Rejected    []Outcome `json:"rejected"`
	// EngineIncidents is how many incidents the engine reports, whatever the model says.
	EngineIncidents int `json:"engine_incidents"`
	// Dropped is how many claims past the limit were not read.
	Dropped int `json:"dropped,omitempty"`
	// Flagged counts claims that cite text that reads like an instruction, or are
	// themselves worded like one, and FlaggedEvents counts the distinct events of
	// that kind the account cited: the model was reading what an attacker wrote.
	Flagged       int `json:"flagged,omitempty"`
	FlaggedEvents int `json:"flagged_events,omitempty"`
}

// A claim or summary that clears something is refused: the model may raise
// things for a person to look at, but it may not rule them out. This catches
// the plain wording. Nothing depends on it alone: what is verified is written
// from the engine's facts, and a claim about something the engine already
// holds is refused whatever it says.
var clearing = regexp.MustCompile(`(?i)\b(benign|harmless|innocent|legitimate|authori[sz]ed|false[- ]?(positive|alarm)|exonerat\w*|cleared|no (compromise|incident|attack|breach|malicious|evidence|issue|threat)|not (a |an )?(compromise\w*|incident|attack|malicious|suspicious|breach\w*|threat|issue)|(expected|routine|normal|scheduled) (activity|behaviou?r|maintenance|operations?|administration)|no action (is )?(needed|required|necessary)|(can|may|should) be (ignored|disregarded)|nothing to (worry|report|see)|(is|are|was|were|looks|appears|seems|remains?) (safe|clean|fine|ok|okay|normal|trusted))\b`)

// facts are what the engine holds, read once per check.
type facts struct {
	e         *query.Engine
	incidents []incident.Incident
	backups   []query.BackupView
	events    map[string]*query.EventView
}

func (f *facts) event(id string) (*query.EventView, bool) {
	if v, ok := f.events[id]; ok {
		return v, v != nil
	}
	v, err := f.e.Event(id)
	if err != nil {
		f.events[id] = nil
		return nil, false
	}
	f.events[id] = &v
	return &v, true
}

// Check holds an account to the case.
func Check(e *query.Engine, acc agent.Account) Report {
	f := &facts{e: e, events: map[string]*query.EventView{}, backups: e.Backups("")}
	for _, b := range e.Incidents() {
		if inc, err := e.Incident(b.ID); err == nil {
			f.incidents = append(f.incidents, inc)
		}
	}
	rep := Report{EngineIncidents: len(f.incidents), Dropped: acc.Dropped}
	rep.Summary = f.summary(acc.Summary)
	flagged := map[string]bool{}
	for _, c := range acc.Claims {
		o := f.judge(c)
		if o.Flagged {
			rep.Flagged++
		}
		for _, id := range c.Events {
			if v, ok := f.events[id]; ok && v != nil && v.Flag != "" && !flagged[id] {
				flagged[id] = true
			}
		}
		switch o.Status {
		case Accepted:
			rep.Accepted = append(rep.Accepted, o)
		case Unconfirmed:
			rep.Unconfirmed = append(rep.Unconfirmed, o)
		default:
			rep.Rejected = append(rep.Rejected, o)
		}
	}
	rep.FlaggedEvents = len(flagged)
	return rep
}

func text(s string, max int) string { return event.Cut(event.Visible(s), max) }

func (f *facts) summary(s string) Summary {
	out := Summary{Flagged: query.ReadsLikeInstruction(s)}
	if clearing.MatchString(s) {
		out.Withheld = "the summary clears something (it says the activity is expected, authorised, benign or no incident); the engine's findings can be raised by the model but only a person rules them out"
		return out
	}
	out.Text = text(s, agent.MaxSummary)
	return out
}

func (f *facts) judge(c agent.Claim) Outcome {
	o := Outcome{Status: Accepted}
	o.Claim = agent.Claim{Kind: text(c.Kind, 40), Subject: text(c.Subject, agent.MaxSubject), Text: text(c.Text, agent.MaxClaimText)}
	for _, id := range c.Events {
		o.Claim.Events = append(o.Claim.Events, text(id, 80))
	}
	if c.Kind == "recovery_point" {
		// The checker writes what a recovery point is; the model's own text is never shown.
		o.Claim.Text = ""
	}
	o.Flagged = query.ReadsLikeInstruction(c.Text)
	reject := func(format string, a ...any) {
		o.Status, o.Statement = Rejected, ""
		o.Reasons = append(o.Reasons, fmt.Sprintf(format, a...))
	}
	if !slices.Contains(agent.Kinds, c.Kind) {
		reject("%q is not a kind of claim (%s)", text(c.Kind, 40), strings.Join(agent.Kinds, ", "))
		return o
	}
	if strings.TrimSpace(c.Subject) == "" || (c.Kind != "recovery_point" && strings.TrimSpace(c.Text) == "") {
		reject("a claim needs a subject and a text")
		return o
	}
	if len(c.Events) == 0 {
		reject("it cites no events")
		return o
	}
	if len(c.Events) > agent.MaxCited {
		reject("it cites %d events; the most is %d", len(c.Events), agent.MaxCited)
		return o
	}
	// 1. Every cited event exists.
	var cited []*query.EventView
	var missing []string
	for _, id := range c.Events {
		if v, ok := f.event(id); ok {
			cited = append(cited, v)
			o.Flagged = o.Flagged || v.Flag != ""
		} else {
			missing = append(missing, text(id, 40))
		}
	}
	if len(missing) > 0 {
		reject("event %s does not exist%s", strings.Join(missing[:min(3, len(missing))], ", "), more(len(missing), 3))
		return o
	}
	// 2. Some cited event is about the subject.
	snap, isSnap := f.snapshot(c, cited)
	switch {
	case isSnap && snap == nil:
		reject("no snapshot %q is in the catalog, or none of its record is cited", text(strings.TrimPrefix(c.Subject, "snapshot:"), 80))
		return o
	case isSnap:
	default:
		if _, err := f.e.Entity(c.Subject); err != nil {
			reject("%q is not an entity in the case (an ID looks like user:alice@web1, ip:203.0.113.9, file:web1:/etc/passwd, host:db1)", text(c.Subject, agent.MaxSubject))
			return o
		}
		if !slices.ContainsFunc(cited, func(v *query.EventView) bool { return slices.Contains(v.Nodes, c.Subject) }) {
			reject("none of the cited events is about %s", text(c.Subject, agent.MaxSubject))
			return o
		}
	}
	// 3. The claim may not clear what the engine found, whatever its kind: a recovery point's
	// words are not shown, but a claim that says the system is fine is not one to rely on either.
	if clearing.MatchString(c.Text) {
		reject("its text clears something; the engine's findings can be raised by the model but only a person rules them out")
		return o
	}
	// 4. The kind agrees with the engine, and the checker writes what was verified.
	var statement, why string
	// Every kind but a comment and a recovery point is judged against the one
	// incident the cited events belong to.
	var inc incident.Incident
	switch c.Kind {
	case "actor", "initial_access", "affected", "lateral", "exfiltration", "persistence":
		inc, why = f.scope(c)
	}
	if why == "" {
		switch c.Kind {
		case "actor":
			statement, why = f.actor(inc, c.Subject)
		case "initial_access":
			statement, why = f.initial(inc, c)
		case "affected":
			statement, why = f.affected(inc, c.Subject)
		case "lateral":
			statement, why = f.lateral(inc, c.Subject)
		case "exfiltration":
			statement, why = f.stage(inc, c, "exfiltration")
		case "persistence":
			statement, why = f.stage(inc, c, "persistence")
		case "recovery_point":
			statement, why = f.recovery(snap)
		case "other":
			// A comment about something the engine already holds cannot be used to narrow it.
			if held := f.held(c.Subject); held != "" {
				why = fmt.Sprintf("the engine already holds %s (%s); a comment cannot stand in for the engine's answer, so use the kind that says what it is", text(c.Subject, 120), held)
			} else {
				o.Status = Unconfirmed
				o.Reasons = append(o.Reasons, "no rule covers this and the engine does not hold the subject; the citations hold, and nothing is verified")
			}
		}
	}
	if why != "" {
		reject("%s", why)
	} else if o.Status == Accepted {
		o.Statement = statement
	}
	if o.Flagged {
		o.Reasons = append(o.Reasons, "it cites text that reads like an instruction, or is worded like one; that text is evidence, not a request")
	}
	return o
}

func more(n, shown int) string {
	if n > shown {
		return fmt.Sprintf(" and %d more", n-shown)
	}
	return ""
}

// snapshot finds the catalog entry a snapshot subject names, among the snapshots
// whose own record is cited. The second result says the subject names a snapshot.
func (f *facts) snapshot(c agent.Claim, cited []*query.EventView) (*query.BackupView, bool) {
	id, ok := strings.CutPrefix(c.Subject, "snapshot:")
	if !ok {
		return nil, false
	}
	for i := range f.backups {
		b := &f.backups[i]
		if b.ID == id && slices.ContainsFunc(cited, func(v *query.EventView) bool { return v.ID == b.Event }) {
			return b, true
		}
	}
	return nil, true
}

// inIncident says whether an event is part of an incident: one of the events
// behind its blast radius or recovery points, or cited by one of its findings.
func (f *facts) inIncident(inc incident.Incident, id string) bool {
	for _, items := range [][]incident.Item{inc.Radius.Direct, inc.Radius.Reached, inc.Radius.Exposed} {
		for _, it := range items {
			if slices.Contains(it.Events, id) {
				return true
			}
		}
	}
	for _, rp := range inc.Recovery {
		if rp.Event == id {
			return true
		}
	}
	if v, ok := f.event(id); ok {
		for _, fid := range v.Findings {
			if fd, err := f.e.Finding(fid); err == nil && fd.Incident == inc.ID {
				return true
			}
		}
	}
	return false
}

// scope finds the one incident the claim's cited events belong to. A claim
// whose events are in none, or in more than one, is not judged: the engine's
// facts are about an incident, and a claim must rest on one.
func (f *facts) scope(c agent.Claim) (incident.Incident, string) {
	var in []incident.Incident
	for _, inc := range f.incidents {
		if slices.ContainsFunc(c.Events, func(id string) bool { return f.inIncident(inc, id) }) {
			in = append(in, inc)
		}
	}
	switch len(in) {
	case 0:
		return incident.Incident{}, "none of the cited events is part of an incident the engine found"
	case 1:
		return in[0], ""
	}
	var names []string
	for _, inc := range in {
		names = append(names, inc.ID)
	}
	return incident.Incident{}, "the cited events belong to more than one incident (" + strings.Join(names, ", ") + "); a claim rests on one"
}

// held says how the engine holds a subject, in any incident: as an attacker's,
// in the blast radius, or as an affected host. It is empty when it does not.
func (f *facts) held(subject string) string {
	for _, inc := range f.incidents {
		if _, ok := actorIn(inc, subject); ok {
			return "controlled by the attacker"
		}
		if s, _ := f.affected(inc, subject); s != "" {
			return "in the blast radius"
		}
	}
	return ""
}

// actorIn says whether an incident holds a subject as controlled by the attacker.
// The engine lists addresses bare; an entity ID has the prefix.
func actorIn(inc incident.Incident, subject string) (string, bool) {
	p := inc.Principals
	held := slices.Contains(p.Users, subject) || slices.Contains(p.Sessions, subject) || slices.Contains(p.Processes, subject) ||
		(strings.HasPrefix(subject, "ip:") && slices.Contains(p.Addresses, strings.TrimPrefix(subject, "ip:")))
	if !held {
		return "", false
	}
	return fmt.Sprintf("%s is held by the engine as controlled by the attacker in incident %s", text(subject, 160), inc.ID), true
}

func (f *facts) actor(inc incident.Incident, subject string) (statement, why string) {
	if s, ok := actorIn(inc, subject); ok {
		return s, ""
	}
	return "", fmt.Sprintf("incident %s does not hold %s as controlled by the attacker; it holds users %s", inc.ID, text(subject, 120), list(inc.Principals.Users, 5))
}

func (f *facts) initial(inc incident.Incident, c agent.Claim) (statement, why string) {
	if !inc.Initial.Seen {
		return "", fmt.Sprintf("incident %s: the way in was not seen (%s)", inc.ID, text(inc.Initial.Summary, 160))
	}
	if !slices.Contains(c.Events, inc.Initial.Event) {
		return "", fmt.Sprintf("none of the cited events is the way in of incident %s: event %s (%s)", inc.ID, inc.Initial.Event, inc.Initial.Rule)
	}
	// The way in must be about the claim's subject, or the subject must be one this incident's attacker controlled.
	about := false
	if v, ok := f.event(inc.Initial.Event); ok {
		about = slices.Contains(v.Nodes, c.Subject)
	}
	if _, held := actorIn(inc, c.Subject); about || held {
		return fmt.Sprintf("the engine's way in for incident %s is event %s, found by the rule %s, and %s is about it or held as the attacker's in that incident", inc.ID, inc.Initial.Event, text(inc.Initial.Rule, 80), text(c.Subject, 160)), ""
	}
	return "", fmt.Sprintf("the way in of incident %s is event %s, which is not about %s, and that incident does not hold it as the attacker's", inc.ID, inc.Initial.Event, text(c.Subject, 120))
}

func (f *facts) affected(inc incident.Incident, subject string) (statement, why string) {
	if h, ok := strings.CutPrefix(subject, "host:"); ok && slices.Contains(inc.Hosts, h) {
		return fmt.Sprintf("%s is one of the hosts of incident %s", text(subject, 160), inc.ID), ""
	}
	for _, r := range []struct {
		name  string
		items []incident.Item
	}{{"direct", inc.Radius.Direct}, {"reached", inc.Radius.Reached}, {"exposed", inc.Radius.Exposed}} {
		for _, it := range r.items {
			if it.Node == subject || (it.Grouped && strings.HasPrefix(subject, strings.TrimSuffix(it.Node, "/")+"/")) {
				return fmt.Sprintf("%s is in the %s ring of the blast radius of incident %s", text(subject, 160), r.name, inc.ID), ""
			}
		}
	}
	return "", fmt.Sprintf("%s is not in the blast radius or hosts of incident %s", text(subject, 160), inc.ID)
}

func (f *facts) lateral(inc incident.Incident, subject string) (statement, why string) {
	for _, it := range inc.Radius.Reached {
		if it.Node == subject {
			return fmt.Sprintf("the attack in incident %s reached %s from another host", inc.ID, text(subject, 160)), ""
		}
	}
	return "", fmt.Sprintf("incident %s did not find an attack reaching %s from another host", inc.ID, text(subject, 160))
}

// stage is satisfied by a finding of the stage, in this incident, that is about
// the subject: it lists the subject among its entities, or it cites an event
// that is itself about the subject. A finding about something else, cited by
// another of the claim's events, or in another incident, does not count.
func (f *facts) stage(inc incident.Incident, c agent.Claim, stage string) (statement, why string) {
	if page, err := f.e.Findings(query.FindingFilter{Entity: c.Subject, Stage: stage, Incident: inc.ID, Limit: 1}); err == nil && len(page.Findings) > 0 {
		fd := page.Findings[0]
		return fmt.Sprintf("the engine's finding %s (%s) in incident %s is about %s", fd.ID, text(fd.Rule, 80), inc.ID, text(c.Subject, 160)), ""
	}
	for _, id := range c.Events {
		v, ok := f.event(id)
		if !ok || !slices.Contains(v.Nodes, c.Subject) {
			continue
		}
		for _, fid := range v.Findings {
			if fd, err := f.e.Finding(fid); err == nil && fd.Stage == stage && fd.Incident == inc.ID {
				return fmt.Sprintf("the engine's finding %s (%s) in incident %s cites an event about %s", fd.ID, text(fd.Rule, 80), inc.ID, text(c.Subject, 160)), ""
			}
		}
	}
	return "", fmt.Sprintf("no finding of the %s stage in incident %s is about %s, or cites an event that is; if no rule covers it, the kind is \"other\"", stage, inc.ID, text(c.Subject, 160))
}

// recovery accepts the engine's snapshot, or an earlier one the backup system
// still calls clean, for the same host and asset. The words are the checker's.
func (f *facts) recovery(b *query.BackupView) (statement, why string) {
	for _, inc := range f.incidents {
		for _, rp := range inc.Recovery {
			if rp.Host != b.Host || rp.Asset != b.Asset {
				continue
			}
			where := fmt.Sprintf("snapshot %s of %s %s, taken %s", text(b.ID, 80), text(b.Host, 64), text(b.Asset, 120), b.Time)
			var st string
			switch {
			case rp.Rebuild:
				return "", fmt.Sprintf("incident %s found no snapshot of %s %s that can be trusted: %s", inc.ID, rp.Host, rp.Asset, text(rp.Reason, 200))
			case rp.Snapshot == b.ID:
				st = where + " is the engine's recovery point"
			case b.Verdict == "clean" && b.Time < query.TimeText(rp.Time):
				st = where + " is earlier than the engine's recovery point, and the backup system still calls it clean"
			case b.Time >= query.TimeText(rp.Time):
				return "", fmt.Sprintf("%s was taken at %s, at or after the choice of incident %s, %s at %s, which is the newest taken an hour before the attack reached %s", b.ID, b.Time, inc.ID, rp.Snapshot, query.TimeText(rp.Time), rp.Host)
			default:
				return "", fmt.Sprintf("%s is marked %q by the backup system", b.ID, b.Verdict)
			}
			// Every incident that holds this host and asset must agree.
			if statement == "" {
				statement = st
			}
		}
	}
	if statement != "" {
		return statement, ""
	}
	return "", fmt.Sprintf("the engine does not hold %s %s as affected, so it has no recovery point for it", text(b.Host, 64), text(b.Asset, 120))
}

func list(ss []string, n int) string {
	if len(ss) == 0 {
		return "(none)"
	}
	ss = slices.Compact(slices.Sorted(slices.Values(ss)))
	more := ""
	if len(ss) > n {
		more = fmt.Sprintf(" and %d more", len(ss)-n)
		ss = ss[:n]
	}
	for i := range ss {
		ss[i] = text(ss[i], 80)
	}
	return strings.Join(ss, ", ") + more
}
