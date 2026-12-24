package agent

import (
	"strings"
	"testing"
)

const goodJSON = `{"summary": "a summary", "claims": [{"kind": "actor", "subject": "user:deploy@web1", "text": "deploy did it", "events": ["e1", "e2"]}]}`

func TestParseAccountReadsTheFinalBlock(t *testing.T) {
	for name, out := range map[string]string{
		"a fenced block":                    "Here is my account.\n\n```json\n" + goodJSON + "\n```",
		"a fence without a language":        "```\n" + goodJSON + "\n```\n",
		"a bare object after prose":         "I looked at it.\n" + goodJSON,
		"a bare object alone":               goodJSON,
		"trailing space":                    "```json\n" + goodJSON + "\n```   \n\n",
		"an earlier object, then the final": `{"summary": "draft", "claims": []}` + "\n\nOn reflection:\n```json\n" + goodJSON + "\n```",
		"a fenced block that opens late":    "```text\nnotes\n```\nand then\n```json\n" + goodJSON + "\n```",
		"the last object wins":              `{"summary": "first", "claims": []}` + "\n" + goodJSON,
	} {
		a, err := ParseAccount(out)
		if err != nil || a.Summary != "a summary" || len(a.Claims) != 1 || a.Claims[0].Subject != "user:deploy@web1" || len(a.Claims[0].Events) != 2 {
			t.Errorf("%s: %+v %v", name, a, err)
		}
	}
}

func TestParseAccountRefusesWhatIsNotAnAccount(t *testing.T) {
	for name, c := range map[string]struct{ out, want string }{
		"no object":              {"I think it was fine.", "no JSON object with a summary"},
		"text after the object":  {goodJSON + "\nthat is all", "text after the JSON object"},
		"text after a fence":     {"```json\n" + goodJSON + "\n```\nthat is all", "text after the JSON object"},
		"an object then prose":   {goodJSON + "\nthat is all\n{", "text after the JSON object"},
		"an unknown field":       {`{"summary": "s", "claims": [], "verdict": "benign"}`, "not valid"},
		"an unknown claim field": {`{"summary": "s", "claims": [{"kind": "other", "subject": "x", "text": "t", "events": [], "severity": "low"}]}`, "not valid"},
		"the wrong type":         {`{"summary": "s", "claims": "none"}`, "not valid"},
		"broken JSON":            {`{"summary": "s", "claims": [`, "not valid"},
		"a fence never opened":   {"text\n" + goodJSON + "\n```", "code fence is not opened"},
		"empty":                  {"", "no JSON object"},
		"too large":              {`{"summary": "` + strings.Repeat("x", MaxAccountBytes) + `", "claims": []}`, "the most read is"},
	} {
		if _, err := ParseAccount(c.out); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseAccountBoundsWhatItKeeps(t *testing.T) {
	var cs []string
	for i := 0; i < MaxClaims+5; i++ {
		cs = append(cs, `{"kind":"other","subject":"s","text":"t","events":["e"]}`)
	}
	a, err := ParseAccount(`{"summary":"s","claims":[` + strings.Join(cs, ",") + `]}`)
	if err != nil || len(a.Claims) != MaxClaims || a.Dropped != 5 {
		t.Fatalf("%d claims, %d dropped, %v", len(a.Claims), a.Dropped, err)
	}
	long := strings.Repeat("é", 5000)
	a, err = ParseAccount(`{"summary":"` + long + `","claims":[{"kind":"` + long + `","subject":"` + long + `","text":"` + long + `","events":["` + long + `"]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	c := a.Claims[0]
	for name, got := range map[string]struct {
		s   string
		max int
	}{"summary": {a.Summary, MaxSummary}, "kind": {c.Kind, 40}, "subject": {c.Subject, MaxSubject}, "text": {c.Text, MaxClaimText}, "event": {c.Events[0], 80}} {
		if len(got.s) > got.max || len(got.s) < got.max-1 || strings.ToValidUTF8(got.s, "") != got.s {
			t.Errorf("%s: %d bytes, limit %d", name, len(got.s), got.max)
		}
	}
}

func FuzzParseAccount(f *testing.F) {
	for _, s := range []string{goodJSON, "```json\n" + goodJSON + "\n```", "", "{", "```", `{"summary":`, "```json\n```", strings.Repeat("{", 50), goodJSON + goodJSON} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a, err := ParseAccount(s)
		if err != nil {
			return
		}
		if len(a.Claims) > MaxClaims || len(a.Summary) > MaxSummary {
			t.Fatalf("unbounded: %d claims", len(a.Claims))
		}
		for _, c := range a.Claims {
			if len(c.Text) > MaxClaimText || len(c.Subject) > MaxSubject {
				t.Fatal("unbounded claim")
			}
		}
	})
}

func TestAStrayClosingBracketAfterTheObjectIsRefused(t *testing.T) {
	for _, tail := range []string{"]", "}", "}}", "]]", ", 1"} {
		if _, err := ParseAccount(goodJSON + tail); err == nil || !strings.Contains(err.Error(), "text after the JSON object") {
			t.Errorf("%q: %v", tail, err)
		}
	}
}

func TestExactlyTheMostClaimsAreKept(t *testing.T) {
	for n, dropped := range map[int]int{MaxClaims - 1: 0, MaxClaims: 0, MaxClaims + 1: 1} {
		var cs []string
		for i := 0; i < n; i++ {
			cs = append(cs, `{"kind":"other","subject":"s","text":"t","events":["e"]}`)
		}
		a, err := ParseAccount(`{"summary":"s","claims":[` + strings.Join(cs, ",") + `]}`)
		if err != nil || a.Dropped != dropped || len(a.Claims) != n-dropped {
			t.Errorf("%d claims: %d kept, %d dropped, %v", n, len(a.Claims), a.Dropped, err)
		}
	}
}

func TestACutNeverSplitsACharacter(t *testing.T) {
	three := strings.Repeat("€", 2000)
	a, err := ParseAccount(`{"summary":"` + three + `","claims":[{"kind":"other","subject":"` + three + `","text":"` + three + `","events":["` + three + `"]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	c := a.Claims[0]
	for name, got := range map[string]struct {
		s   string
		max int
	}{"summary": {a.Summary, MaxSummary}, "subject": {c.Subject, MaxSubject}, "text": {c.Text, MaxClaimText}, "event": {c.Events[0], 80}} {
		// The longest whole-character prefix that fits.
		if want := got.max / 3 * 3; len(got.s) != want || strings.ToValidUTF8(got.s, "") != got.s {
			t.Errorf("%s: %d bytes, want %d whole characters of three bytes", name, len(got.s), want)
		}
	}
}
