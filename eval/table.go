package eval

import (
	"fmt"
	"strings"
)

func pr(p PR) string {
	if p.Want == 0 && p.Got == 0 {
		return "-"
	}
	return fmt.Sprintf("%.2f/%.2f", p.Precision, p.Recall)
}

// Table renders scores as a Markdown table. Cells give precision/recall.
func Table(scores []Score) string {
	var b strings.Builder
	b.WriteString("| Scenario | Seed | Events | Incident | Initial access | Users | Addresses | Direct | Reached | Exposed | Recovery | Stray strong findings | Time |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, s := range scores {
		verdict := "none (right)"
		switch {
		case s.Incident && s.Detected:
			verdict = "found"
		case s.Incident:
			verdict = "MISSED"
		}
		if s.FalseIncidents > 0 {
			verdict += fmt.Sprintf(", %d false", s.FalseIncidents)
		}
		initial, rec := "-", "-"
		if s.InitialKnown {
			initial = "wrong"
			if s.InitialCorrect {
				initial = "right"
			}
		}
		if s.RecoveryWant > 0 {
			rec = fmt.Sprintf("%d/%d exact", s.RecoveryExact, s.RecoveryWant)
			if s.RecoveryUnsafe > 0 {
				rec += fmt.Sprintf(", %d unsafe", s.RecoveryUnsafe)
			}
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %s | %s | %s | %s | %s | %s | %s | %s | %d | %dms |\n", s.Scenario, s.Seed, s.Events, verdict, initial,
			pr(s.Users), pr(s.Addresses), pr(s.Direct), pr(s.Reached), pr(s.Exposed), rec, s.StrongNoise, s.Analysis.Milliseconds())
	}
	return b.String()
}

// Notes lists what each shortfall was.
func Notes(scores []Score) string {
	var b strings.Builder
	for _, s := range scores {
		for _, n := range append([]string{s.InitialNote}, s.Notes...) {
			if n != "" {
				fmt.Fprintf(&b, "- %s seed %d: %s\n", s.Scenario, s.Seed, n)
			}
		}
	}
	return b.String()
}
