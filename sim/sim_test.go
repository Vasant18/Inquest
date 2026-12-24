package sim

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func lineOf(t *testing.T, r *Result, ref Ref) string {
	t.Helper()
	for _, f := range r.Files {
		if f.Label == ref.Source {
			lines := strings.Split(strings.TrimSuffix(f.Text, "\n"), "\n")
			if ref.Line < 1 || ref.Line > len(lines) {
				t.Fatalf("%v is past the end of %s (%d lines)", ref, f.Path, len(lines))
			}
			return lines[ref.Line-1]
		}
	}
	t.Fatalf("no file labelled %q", ref.Source)
	return ""
}

func TestTheSameSeedGivesTheSameEvidence(t *testing.T) {
	for _, name := range Scenarios {
		a, err := Generate(name, 7)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := Generate(name, 7)
		c, _ := Generate(name, 8)
		same, differ := true, false
		for i := range a.Files {
			same = same && a.Files[i].Text == b.Files[i].Text
			differ = differ || a.Files[i].Text != c.Files[i].Text
		}
		if !same || !differ || len(a.Files) != len(b.Files) {
			t.Errorf("%s: same seed same files %v, other seed differs %v", name, same, differ)
		}
	}
	if _, err := Generate("nope", 1); err == nil || !strings.Contains(err.Error(), "ssh-bruteforce") {
		t.Fatalf("an unknown scenario says what there is: %v", err)
	}
}

var auditTime = regexp.MustCompile(`msg=audit\((\d+)\.(\d+):`)

func TestEveryFileIsInTimeOrder(t *testing.T) {
	for _, name := range Scenarios {
		r, _ := Generate(name, 1)
		for _, f := range r.Files {
			var last float64
			for i, l := range strings.Split(strings.TrimSuffix(f.Text, "\n"), "\n") {
				var at float64
				switch f.Parser {
				case "auditd":
					m := auditTime.FindStringSubmatch(l)
					if m == nil {
						t.Fatalf("%s line %d is not an audit record: %q", f.Path, i+1, l)
					}
					at, _ = strconv.ParseFloat(m[1]+"."+m[2], 64)
				case "authlog":
					ts, err := time.Parse(time.RFC3339Nano, strings.Fields(l)[0])
					if err != nil {
						t.Fatalf("%s line %d: %v", f.Path, i+1, err)
					}
					at = float64(ts.UnixNano()) / 1e9
				case "zeek":
					m := regexp.MustCompile(`"ts":([0-9.]+)`).FindStringSubmatch(l)
					at, _ = strconv.ParseFloat(m[1], 64)
				default:
					continue
				}
				if at < last {
					t.Fatalf("%s line %d is earlier than the one before it", f.Path, i+1)
				}
				last = at
			}
		}
	}
}

func TestTheTruthPointsAtTheLinesItNames(t *testing.T) {
	r, _ := Generate("ssh-bruteforce", 1)
	if got := lineOf(t, r, *r.Truth.Initial); !strings.Contains(got, "Accepted password for deploy from 198.51.100.7") {
		t.Fatalf("the way in: %q", got)
	}
	r, _ = Generate("webshell", 1)
	if got := lineOf(t, r, *r.Truth.Initial); !strings.Contains(got, "type=SYSCALL") || !strings.Contains(got, "syscall=59") || !strings.Contains(got, "uid=33") {
		t.Fatalf("the shell started by the web server: %q", got)
	}
	r, _ = Generate("ransomware", 1)
	renames := 0
	for _, ref := range r.Truth.Malicious {
		l := lineOf(t, r, ref)
		if strings.Contains(l, "syscall=82") {
			renames++
		}
		if !strings.HasPrefix(l, "type=SYSCALL") && !strings.Contains(l, "sshd") && !strings.Contains(l, "sudo") && !strings.Contains(l, "systemd") {
			t.Fatalf("a malicious reference to something that is not an attacker's line: %q", l)
		}
	}
	if renames != 240 {
		t.Fatalf("%d renames", renames)
	}
}

func TestEveryScenarioHasItsShape(t *testing.T) {
	want := map[string]struct {
		incident, initial, reached, exposed bool
		hosts                               []string
	}{
		"ssh-bruteforce":     {true, true, false, true, []string{"web1"}},
		"webshell":           {true, true, false, true, []string{"web1"}},
		"stolen-key-lateral": {true, true, true, true, []string{"db1", "web1"}},
		"ransomware":         {true, true, false, false, []string{"files1"}},
		"insider":            {true, false, false, false, []string{"app1"}},
		"quiet":              {false, false, false, false, nil},
	}
	for name, w := range want {
		r, _ := Generate(name, 1)
		tr := r.Truth
		var hosts []string
		for h := range tr.Onset {
			hosts = append(hosts, h)
		}
		if tr.Incident != w.incident || (tr.Initial != nil) != w.initial || (len(tr.Reached) > 0) != w.reached || (len(tr.Exposed) > 0) != w.exposed || len(hosts) != len(w.hosts) {
			t.Errorf("%s: %+v", name, tr.Scenario)
		}
		if w.incident && (len(tr.Malicious) == 0 || len(tr.Direct) == 0 || len(tr.Users) == 0) {
			t.Errorf("%s has nothing in its truth", name)
		}
		if !w.incident && (len(tr.Malicious)+len(tr.Direct)+len(tr.Users)+len(tr.Onset)+len(tr.Recovery) != 0) {
			t.Errorf("a quiet day has no truth: %+v", tr)
		}
	}
}

func snapshotTime(catalog, id string) time.Time {
	m := regexp.MustCompile(`"id":"` + id + `".*"time":"([^"]+)"`).FindStringSubmatch(catalog)
	if m == nil {
		return time.Time{}
	}
	at, _ := time.Parse(time.RFC3339, m[1])
	return at
}

func catalogOf(r *Result) string {
	for _, f := range r.Files {
		if f.Parser == "backups" {
			return f.Text
		}
	}
	return ""
}

func TestTheRecoveryPointIsTheNewestGoodSnapshotAnHourBeforeTheFirstAttackerEvent(t *testing.T) {
	closeCalls := 0
	for seed := uint64(1); seed <= 30; seed++ {
		for _, name := range []string{"ssh-bruteforce", "ransomware"} {
			r, _ := Generate(name, seed)
			catalog := catalogOf(r)
			for key, id := range r.Truth.Recovery {
				host := strings.Fields(key)[0]
				on := r.Truth.Onset[host]
				at := snapshotTime(catalog, id)
				if at.IsZero() || at.After(on.Add(-time.Hour)) || on.Sub(at) > 8*time.Hour {
					t.Fatalf("%s/%d: %s at %v for onset %v", name, seed, id, at, on)
				}
				// A snapshot taken inside the hour before the attack is too close to trust.
				for _, other := range regexp.MustCompile(`"id":"([^"]+)"`).FindAllStringSubmatch(catalog, -1) {
					if strings.HasPrefix(other[1], host+"-") {
						ot := snapshotTime(catalog, other[1])
						if ot.After(at) && !ot.After(on) {
							if ot.After(on.Add(-time.Hour)) {
								closeCalls++
							} else {
								t.Fatalf("%s/%d: %s is newer than %s and an hour before the attack", name, seed, other[1], id)
							}
						}
					}
				}
			}
		}
	}
	if closeCalls == 0 {
		t.Fatal("no seed had a snapshot in the last hour before the attack, so the margin was never exercised")
	}
	r, _ := Generate("webshell", 1)
	if strings.Contains(catalogOf(r), "infected") {
		t.Fatal("only the ransomware scenario has infected snapshots")
	}
	if len(r.Truth.Unsafe) < 3 || !strings.Contains(catalogOf(r), `"verdict":"clean"`) {
		t.Fatalf("later snapshots are damaged: %v", r.Truth.Unsafe)
	}
	for key, id := range r.Truth.Recovery {
		for _, u := range r.Truth.Unsafe {
			if u == id {
				t.Errorf("%s: the truth recommends the damaged snapshot %s", key, id)
			}
		}
	}
}

func TestEveryHostHasASnapshotEverySixHours(t *testing.T) {
	r, _ := Generate("quiet", 1)
	catalog := catalogOf(r)
	for _, h := range hostNames {
		n := strings.Count(catalog, `"host":"`+h+`"`)
		if n != 12 {
			t.Errorf("%s has %d snapshots", h, n)
		}
	}
	if strings.Contains(catalog, "suspect") || strings.Contains(catalog, "infected") || len(r.Truth.Unsafe) != 0 {
		t.Fatal("a quiet day has no damaged snapshot")
	}
}

func TestRansomwareHasABadSnapshotMarkedClean(t *testing.T) {
	r, _ := Generate("ransomware", 1)
	catalog := catalogOf(r)
	first, firstAt := "", time.Time{}
	for _, id := range r.Truth.Unsafe {
		if at := snapshotTime(catalog, id); first == "" || at.Before(firstAt) {
			first, firstAt = id, at
		}
	}
	if !regexp.MustCompile(`"id":"` + first + `".*"verdict":"clean"`).MatchString(catalog) {
		t.Fatalf("the first damaged snapshot, %s, should be called clean", first)
	}
	if strings.Count(catalog, `"verdict":"clean"`) != 12*4-len(r.Truth.Unsafe)+1 || !strings.Contains(catalog, `"verdict":"infected"`) || !strings.Contains(catalog, `"verdict":"suspect"`) {
		t.Fatalf("only one damaged snapshot is called clean, and later ones are suspect and infected")
	}
}

func TestWriteMakesEveryFileAndTheTruth(t *testing.T) {
	r, _ := Generate("webshell", 1)
	dir := t.TempDir()
	if err := Write(r, dir); err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Files {
		if b, err := os.ReadFile(filepath.Join(dir, f.Path)); err != nil || string(b) != f.Text {
			t.Errorf("%s: %v", f.Path, err)
		}
	}
	for _, name := range []string{"truth.json", "manifest.json", "hosts.json"} {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || len(b) < 10 {
			t.Errorf("%s: %v", name, err)
		}
	}
}
