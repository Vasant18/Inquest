package eval

import (
	"strings"
	"testing"

	"github.com/Vasant18/inquest/incident"
	"github.com/Vasant18/inquest/sim"
)

func build(t *testing.T, name string, seed uint64) (*Case, Score) {
	t.Helper()
	c, err := Build(t.TempDir(), name, seed)
	if err != nil {
		t.Fatal(err)
	}
	return c, Evaluate(c)
}

func TestEverySimulatedLineIsRead(t *testing.T) {
	for _, name := range sim.Scenarios {
		c, _ := build(t, name, 1)
		for _, s := range c.Case.Sources {
			if s.Stats.Skipped != 0 || s.Stats.TooLong != 0 || s.Stats.Events == 0 {
				t.Errorf("%s %s: %+v", name, s.Label, s.Stats)
			}
		}
		if got := len(c.Malicious); got < len(c.Result.Truth.Malicious)-1 || (c.Result.Truth.Incident && got == 0) {
			t.Errorf("%s: %d of the %d attacker lines became events", name, got, len(c.Result.Truth.Malicious))
		}
		if v := c.Case.Verify(); len(v) != 0 {
			t.Errorf("%s: the case does not verify: %v", name, v)
		}
	}
}

// What the engine must get right on every seed.
func TestTheEngineFindsTheAttacksItShould(t *testing.T) {
	for _, name := range []string{"ssh-bruteforce", "webshell", "stolen-key-lateral", "ransomware", "insider"} {
		for seed := uint64(1); seed <= 2; seed++ {
			_, s := build(t, name, seed)
			if !s.Detected || s.FalseIncidents != 0 || s.StrongNoise != 0 {
				t.Errorf("%s/%d: detected %v, %d false incidents, %d stray strong findings", name, seed, s.Detected, s.FalseIncidents, s.StrongNoise)
			}
			if s.InitialKnown != (name != "insider") || (s.InitialKnown && !s.InitialCorrect) {
				t.Errorf("%s/%d: initial access: %s", name, seed, s.InitialNote)
			}
			if s.Users.Precision != 1 || s.Users.Recall != 1 || s.Direct.Precision < 0.95 || s.Direct.Recall != 1 || s.Exposed.Recall != 1 {
				t.Errorf("%s/%d: users %+v direct %+v exposed %+v", name, seed, s.Users, s.Direct, s.Exposed)
			}
			if (s.RecoveryWant == 0) != (name == "insider") || s.RecoveryExact != s.RecoveryWant || s.RecoveryUnsafe != 0 {
				t.Errorf("%s/%d: recovery %d of %d, %d unsafe: %v", name, seed, s.RecoveryExact, s.RecoveryWant, s.RecoveryUnsafe, s.Notes)
			}
		}
	}
}

func TestLateralMovementReachesTheSecondHost(t *testing.T) {
	_, s := build(t, "stolen-key-lateral", 1)
	if s.Reached.Recall != 1 || s.Reached.Precision != 1 || s.RecoveryWant != 2 {
		t.Fatalf("%+v %d", s.Reached, s.RecoveryWant)
	}
}

func TestAQuietDayRaisesNothing(t *testing.T) {
	for seed := uint64(1); seed <= 3; seed++ {
		c, s := build(t, "quiet", seed)
		if s.Detected || s.FalseIncidents != 0 || s.StrongNoise != 0 || len(c.Engine.Result().Incidents) != 0 {
			t.Fatalf("seed %d: %+v", seed, s)
		}
	}
}

func TestSetsScoresPrecisionAndRecall(t *testing.T) {
	for _, c := range []struct {
		want, got []string
		p, r      float64
	}{
		{[]string{"a", "b"}, []string{"a", "b"}, 1, 1},
		{[]string{"a", "b"}, []string{"a"}, 1, 0.5},
		{[]string{"a"}, []string{"a", "x"}, 0.5, 1},
		{[]string{"a"}, []string{"a", "a", "x"}, 0.5, 1},
		{[]string{"a", "b"}, []string{"x", "y"}, 0, 0},
		{nil, nil, 1, 1},
		{[]string{"a"}, nil, 1, 0},
		{nil, []string{"x"}, 0, 1},
	} {
		if p := sets(c.want, c.got); p.Precision != c.p || p.Recall != c.r {
			t.Errorf("%v vs %v: %+v", c.want, c.got, p)
		}
	}
}

func TestAGroupedDirectoryStandsForTheFilesUnderIt(t *testing.T) {
	items := []incident.Item{{Node: "file:files1:/srv/files/dept1", Grouped: true}, {Node: "file:files1:/etc/cron.d/x"}, {Node: "file:files1:/srv/other", Grouped: true}}
	p := ring([]string{"file:files1:/srv/files/dept1/a.docx", "file:files1:/srv/files/dept2/a.docx", "file:files1:/etc/cron.d/x"}, items)
	if p.Hit != 2 || p.Recall < 0.66 || p.Recall > 0.67 || p.Precision < 0.66 || p.Precision > 0.67 {
		t.Fatalf("%+v", p)
	}
	if covers(incident.Item{Node: "file:h:/srv/files/dept1"}, "file:h:/srv/files/dept1/a") {
		t.Fatal("a single file does not stand for what is under it")
	}
	if covers(incident.Item{Node: "file:h:/srv/files/dept1", Grouped: true}, "file:h:/srv/files/dept10/a") {
		t.Fatal("a directory is not a prefix of its neighbour")
	}
}

func TestTheTableSaysWhatHappened(t *testing.T) {
	tab := Table([]Score{
		{Scenario: "a", Seed: 1, Incident: true, Detected: true, InitialKnown: true, InitialCorrect: true, RecoveryWant: 2, RecoveryExact: 1, RecoveryUnsafe: 1, Direct: PR{Want: 1, Got: 1, Precision: 1, Recall: 1}},
		{Scenario: "b", Seed: 1, Incident: true},
		{Scenario: "c", Seed: 1, FalseIncidents: 2},
	})
	for _, want := range []string{"| a | 1 |", "found", "right", "1/2 exact, 1 unsafe", "1.00/1.00", "| b |", "MISSED", "none (right), 2 false"} {
		if !strings.Contains(tab, want) {
			t.Errorf("%q is not in\n%s", want, tab)
		}
	}
	if n := Notes([]Score{{Scenario: "a", Seed: 2, InitialNote: "late", Notes: []string{"recovery x"}}}); !strings.Contains(n, "a seed 2: late") || !strings.Contains(n, "recovery x") {
		t.Fatal(n)
	}
}

func TestTheScoreNoticesWhatTheEngineGotWrong(t *testing.T) {
	// The engine named the login. Expect another event, and it is wrong.
	c, s := build(t, "ssh-bruteforce", 1)
	if !s.InitialCorrect || s.InitialNote != "" {
		t.Fatalf("%+v", s)
	}
	for _, e := range c.Case.Events {
		if e.ID != c.Initial && e.Host == "web1" {
			c.Initial = e.ID
			break
		}
	}
	if s := Evaluate(c); s.InitialCorrect || !strings.Contains(s.InitialNote, "not the login") {
		t.Fatalf("%+v", s)
	}

	// The engine's recovery point is one the truth says holds damage.
	c, _ = build(t, "ssh-bruteforce", 1)
	chosen := c.Engine.Result().Incidents[0].Recovery[0].Snapshot
	c.Result.Truth.Unsafe = append(c.Result.Truth.Unsafe, chosen)
	if s := Evaluate(c); s.RecoveryUnsafe != 1 {
		t.Fatalf("%+v", s)
	}

	// The engine's incident involves nothing the attacker did.
	c, _ = build(t, "ssh-bruteforce", 1)
	c.Malicious = map[string]bool{}
	if s := Evaluate(c); s.Detected || s.FalseIncidents != 1 || s.StrongNoise == 0 {
		t.Fatalf("%+v", s)
	}

	// Nothing happened, so there is nothing to score beyond the false alarm.
	c, _ = build(t, "ssh-bruteforce", 1)
	c.Result.Truth.Incident = false
	c.Result.Truth.Users = nil
	if s := Evaluate(c); s.Users.Got != 0 || s.Direct.Got != 0 || s.RecoveryWant != 0 {
		t.Fatalf("%+v", s)
	}
}
