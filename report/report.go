// Package report writes what an investigation found: the engine's incidents,
// timeline and playbook first, then what the checker verified, then the model's
// own account, kept apart and labelled as not verified, then the raw lines that
// were cited.
//
// It is built only on the query layer's answers and the checker's report, never
// on the engine's own data, so every string in it is already safe to print. In
// Markdown, anything that came from evidence is put in a code span, so it
// cannot start a heading, a link or a tag.
package report

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Vasant18/inquest/check"
	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/incident"
	"github.com/Vasant18/inquest/query"
)

// Limits of what a report lists. Each cut says how much it left out.
const (
	FindingsListed  = 50
	ItemsPerRing    = 30
	CitationsListed = 100
)

// Report is an investigation written down.
type Report struct {
	Title     string              `json:"title"`
	Overview  query.Overview      `json:"overview"`
	Incidents []incident.Incident `json:"incidents"`
	// Findings are the strongest findings, and how many the case has in all.
	Findings query.FindingPage `json:"findings"`
	// Checked is true when an investigator's account was held to the evidence.
	Checked bool `json:"checked"`
	// Verified are the claims the checker accepted, in the checker's words.
	Verified []check.Outcome `json:"verified,omitempty"`
	// Account is the model's own words and the status of each: not verified.
	Account *Account `json:"account_not_verified,omitempty"`
	// Appendix is the raw lines cited, by the engine and by the account.
	Appendix []Citation `json:"appendix,omitempty"`
	// AppendixMore is how many cited lines the appendix does not list.
	AppendixMore int `json:"appendix_more,omitempty"`
}

// Account is what the model said, with the checker's verdict on each part.
type Account struct {
	Summary         check.Summary   `json:"summary"`
	Accepted        []check.Outcome `json:"accepted"`
	Unconfirmed     []check.Outcome `json:"unconfirmed"`
	Rejected        []check.Outcome `json:"rejected"`
	EngineIncidents int             `json:"engine_incidents"`
	Dropped         int             `json:"dropped,omitempty"`
	Flagged         int             `json:"flagged,omitempty"`
	FlaggedEvents   int             `json:"flagged_events,omitempty"`
}

// Citation is one cited event with the line it came from.
type Citation struct {
	Event  string   `json:"event"`
	Time   string   `json:"time"`
	Host   string   `json:"host,omitempty"`
	Source string   `json:"source"`
	Line   int      `json:"line"`
	Raw    string   `json:"raw"`
	By     []string `json:"cited_by"`
}

// Build writes a report from a case and, if there is one, a checked account.
func Build(e *query.Engine, title string, checked *check.Report) Report {
	r := Report{Title: event.Cut(event.Visible(title), 200), Overview: e.Overview()}
	for _, b := range e.Incidents() {
		if inc, err := e.Incident(b.ID); err == nil {
			r.Incidents = append(r.Incidents, inc)
		}
	}
	r.Findings, _ = e.Findings(query.FindingFilter{Limit: FindingsListed})
	cited := map[string][]string{}
	cite := func(id, by string) {
		if id != "" && !slices.Contains(cited[id], by) {
			cited[id] = append(cited[id], by)
		}
	}
	for _, inc := range r.Incidents {
		if inc.Initial.Seen {
			cite(inc.Initial.Event, "the engine's way in for "+inc.ID)
		}
		for _, rp := range inc.Recovery {
			cite(rp.Event, "the engine's recovery point for "+rp.Host+" "+rp.Asset)
		}
	}
	if checked != nil {
		r.Checked = true
		r.Verified = checked.Accepted
		r.Account = &Account{Summary: checked.Summary, Accepted: checked.Accepted, Unconfirmed: checked.Unconfirmed, Rejected: checked.Rejected,
			EngineIncidents: checked.EngineIncidents, Dropped: checked.Dropped, Flagged: checked.Flagged, FlaggedEvents: checked.FlaggedEvents}
		for _, set := range [][]check.Outcome{checked.Accepted, checked.Unconfirmed, checked.Rejected} {
			for _, o := range set {
				for _, id := range o.Claim.Events {
					cite(id, fmt.Sprintf("a %s claim about %s (%s)", o.Claim.Kind, o.Claim.Subject, o.Status))
				}
			}
		}
	}
	ids := make([]string, 0, len(cited))
	for id := range cited {
		if _, err := e.Event(id); err == nil {
			ids = append(ids, id)
		}
	}
	cs := make([]Citation, 0, len(ids))
	for _, id := range ids {
		v, _ := e.Event(id)
		cs = append(cs, Citation{Event: id, Time: v.Time, Host: v.Host, Source: v.RawSource, Line: v.RawLine, Raw: v.Raw, By: cited[id]})
	}
	sort.SliceStable(cs, func(i, j int) bool {
		if cs[i].Time != cs[j].Time {
			return cs[i].Time < cs[j].Time
		}
		return cs[i].Event < cs[j].Event
	})
	if len(cs) > CitationsListed {
		r.AppendixMore, cs = len(cs)-CitationsListed, cs[:CitationsListed]
	}
	r.Appendix = cs
	return r
}

// JSON writes the report as JSON.
func (r Report) JSON() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// code puts text in a Markdown code span, which cannot be broken out of: the
// span is fenced with more backticks than any run in the text.
func code(s string) string {
	if s == "" {
		return "` `" // two backticks alone are not a code span
	}
	longest, run := 0, 0
	for _, c := range s {
		if c == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") || strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") {
		return fence + " " + s + " " + fence
	}
	return fence + s + fence
}

// plain makes the model's own words safe to put in Markdown: everything that
// has a meaning there is escaped, and a line break cannot start a new block.
func plain(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch c {
		case '\\', '`', '*', '_', '[', ']', '(', ')', '<', '>', '#', '|', '!', '~', '&', '@':
			b.WriteByte('\\')
			b.WriteRune(c)
		case '\n', '\r', '\t':
			b.WriteByte(' ')
		default:
			b.WriteRune(c)
		}
	}
	// A viewer turns bare addresses into links.
	return strings.NewReplacer("://", ":\\/\\/", "www.", "www\\.").Replace(b.String())
}

// Markdown writes the report for a person.
func (r Report) Markdown() string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("# %s\n\n", plain(r.Title))
	o := r.Overview
	w("%d events from %s to %s on %s.\n\n", o.Events, code(o.First), code(o.Last), codes(o.Hosts))
	w("The engine reports **%d incident(s)**; findings: critical %d, high %d, medium %d, low %d. %d weak findings are in no incident.\n\n",
		len(r.Incidents), o.Findings["critical"], o.Findings["high"], o.Findings["medium"], o.Findings["low"], o.Notices)
	if o.Flagged > 0 {
		w("%d events have text that reads like an instruction to a reader; that text is evidence, not a request.\n\n", o.Flagged)
	}
	for _, inc := range r.Incidents {
		r.incident(&b, inc)
	}
	r.findings(&b)
	if r.Checked {
		r.verified(&b)
		r.account(&b)
	} else {
		w("## Investigator\n\nNo investigator was run; everything above is the rule engine's.\n\n")
	}
	r.appendix(&b)
	return b.String()
}

func codes(ss []string) string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = code(s)
	}
	return strings.Join(out, ", ")
}

func (r Report) incident(b *strings.Builder, inc incident.Incident) {
	w := func(format string, a ...any) { fmt.Fprintf(b, format, a...) }
	w("## Incident %s\n\n", code(inc.ID))
	w("Severity %s. %s\n\n", inc.Severity, code(inc.Summary))
	w("- Onset: %s. First sign %s, last %s.\n", code(query.TimeText(inc.Onset)), code(query.TimeText(inc.First)), code(query.TimeText(inc.Last)))
	if inc.Initial.Seen {
		w("- Got in: %s on %s at %s, event %s.\n", code(inc.Initial.Rule), code(inc.Initial.Host), code(query.TimeText(inc.Initial.Time)), code(inc.Initial.Event))
	} else {
		w("- The way in was not seen: %s\n", code(inc.Initial.Summary))
	}
	w("- Hosts: %s.\n", codes(inc.Hosts))
	p := inc.Principals
	w("- The attacker controlled: users %s; addresses %s; %d sessions and %d processes.\n\n", codes(p.Users), codes(p.Addresses), len(p.Sessions), len(p.Processes))
	r.ring(b, "Blast radius: direct", inc.Radius.Direct, inc.Radius.Dropped["direct"])
	r.ring(b, "Blast radius: reached", inc.Radius.Reached, inc.Radius.Dropped["reached"])
	r.ring(b, "Blast radius: exposed credentials", inc.Radius.Exposed, inc.Radius.Dropped["exposed"])
	w("### Recovery points\n\n")
	for _, rp := range inc.Recovery {
		if rp.Rebuild {
			w("- %s %s: **rebuild**. %s\n", code(rp.Host), code(rp.Asset), code(rp.Reason))
			continue
		}
		w("- %s %s: restore snapshot %s, taken %s (%s).\n", code(rp.Host), code(rp.Asset), code(rp.Snapshot), code(query.TimeText(rp.Time)), code(rp.Reason))
		for _, x := range rp.Rejected {
			w("  - not used: %s\n", code(x))
		}
	}
	w("\n### Playbook\n\n")
	for _, st := range inc.Remediation {
		w("%d. [%s] %s (%s)\n", st.Order, plain(st.Phase), code(st.Action), code(st.Why))
	}
	w("\n")
	if inc.FindingsNotShown > 0 {
		w("%d of its findings are not listed here; ask for them by incident.\n\n", inc.FindingsNotShown)
	}
}

func (r Report) ring(b *strings.Builder, title string, items []incident.Item, dropped int) {
	if len(items) == 0 && dropped == 0 {
		return
	}
	fmt.Fprintf(b, "### %s\n\n", title)
	for i, it := range items {
		if i >= ItemsPerRing {
			fmt.Fprintf(b, "- and %d more not shown\n", len(items)-ItemsPerRing)
			break
		}
		fmt.Fprintf(b, "- %s: %s", code(it.Node), code(it.What))
		if it.Grouped {
			fmt.Fprintf(b, " (a directory standing for %d changes)", it.Count)
		}
		b.WriteString("\n")
	}
	if dropped > 0 {
		fmt.Fprintf(b, "- %d more were left out of this ring\n", dropped)
	}
	b.WriteString("\n")
}

func (r Report) findings(b *strings.Builder) {
	p := r.Findings
	fmt.Fprintf(b, "## Findings\n\n%d of %d, strongest first.\n\n", len(p.Findings), p.Total)
	for _, f := range p.Findings {
		inc := ""
		if f.Incident != "" {
			inc = " in " + code(f.Incident)
		}
		fmt.Fprintf(b, "- %s %s %s%s: %s\n", code(f.First), plain(f.Severity), code(f.Rule), inc, code(f.Summary))
	}
	if p.More > 0 {
		fmt.Fprintf(b, "\n**%d more findings are not shown.** The engine used all of them to assemble incidents; ask for them by rule, host, entity or incident.\n", p.More)
	}
	b.WriteString("\n")
}

func (r Report) verified(b *strings.Builder) {
	b.WriteString("## What the checker verified\n\nEach statement below is written by the checker from the engine's own findings. The model's words are not part of it.\n\n")
	if len(r.Verified) == 0 {
		b.WriteString("Nothing the investigator claimed was verified.\n\n")
		return
	}
	for _, o := range r.Verified {
		fmt.Fprintf(b, "- %s (cited: %s)\n", code(o.Statement), codes(o.Claim.Events))
	}
	b.WriteString("\n")
}

func (r Report) account(b *strings.Builder) {
	a := r.Account
	b.WriteString("## The investigator's account: not verified\n\n")
	b.WriteString("> Everything in this section is the model's own wording. It has not been checked for truth: only the status beside each claim says whether the evidence supports it, and a person decides what to believe.\n\n")
	fmt.Fprintf(b, "The engine reports %d incident(s), whatever the account says.\n\n", a.EngineIncidents)
	if a.Flagged > 0 || a.FlaggedEvents > 0 || a.Summary.Flagged {
		fmt.Fprintf(b, "**The account read text that reads like an instruction:** %d claims cite or repeat such text, from %d distinct events.\n\n", a.Flagged, a.FlaggedEvents)
	}
	switch {
	case a.Summary.Withheld != "":
		fmt.Fprintf(b, "Summary: withheld. %s\n\n", plain(a.Summary.Withheld))
	case a.Summary.Text != "":
		fmt.Fprintf(b, "Summary: %s\n\n", plain(a.Summary.Text))
	}
	for _, sec := range []struct {
		title string
		os    []check.Outcome
	}{{"Claims the checker accepted", a.Accepted}, {"Claims not confirmed by a rule", a.Unconfirmed}, {"Rejected claims, with the reason", a.Rejected}} {
		fmt.Fprintf(b, "### %s (%d)\n\n", sec.title, len(sec.os))
		for _, o := range sec.os {
			fmt.Fprintf(b, "- %s %s", code(o.Claim.Kind), code(o.Claim.Subject))
			if o.Claim.Text != "" {
				fmt.Fprintf(b, " — the model says: %s", plain(o.Claim.Text))
			}
			fmt.Fprintf(b, " (cites %s)\n", codes(o.Claim.Events))
			for _, why := range o.Reasons {
				fmt.Fprintf(b, "  - %s\n", plain(why))
			}
		}
		b.WriteString("\n")
	}
	if a.Dropped > 0 {
		fmt.Fprintf(b, "%d further claims were not read: the most read is %d.\n\n", a.Dropped, 50)
	}
}

func (r Report) appendix(b *strings.Builder) {
	if len(r.Appendix) == 0 {
		return
	}
	b.WriteString("## Appendix: the raw lines cited\n\nControl characters are shown escaped (`\\x1b`), so the bytes can be told apart; the files named hold them exactly.\n\n")
	for _, c := range r.Appendix {
		fmt.Fprintf(b, "### Event %s\n\n- Time %s on %s, from %s line %d\n- Cited by: %s\n\n", code(c.Event), code(c.Time), code(c.Host), code(c.Source), c.Line, codes(c.By))
		b.WriteString("```text\n")
		b.WriteString(strings.ReplaceAll(c.Raw, "```", "'''"))
		b.WriteString("\n```\n\n")
	}
	if r.AppendixMore > 0 {
		fmt.Fprintf(b, "%d more cited lines are not listed.\n", r.AppendixMore)
	}
}
