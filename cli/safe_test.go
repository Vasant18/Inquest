package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/Vasant18/inquest/cli"
)

// evil has an escape, DEL, a C1 control, a bidi override, a zero-width space and a line separator.
const evil = "\x1b[31m\x7f‮​  X"

func unsafeRune(r rune) bool {
	return r != '\n' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || r == utf8.RuneError)
}

func check(t *testing.T, what, out string) {
	t.Helper()
	for i, r := range out {
		if unsafeRune(r) {
			t.Errorf("%s printed %U at %d: %.80q", what, r, i, out[max(0, i-20):min(len(out), i+30)])
			return
		}
	}
}

func noEnv(string) string { return "" }

// hostile is a case whose names, labels and contents all carry evil.
func hostile(t *testing.T) (dir, log string) {
	t.Helper()
	ev := t.TempDir()
	log = filepath.Join(ev, "auth"+evil+".log")
	var b strings.Builder
	for i := 0; i < 12; i++ {
		fmt.Fprintf(&b, "2026-03-02T06:00:%02d.000000Z web1 sshd[1]: Failed password for root from 198.51.100.7 port 22 ssh2\n", i)
	}
	fmt.Fprintf(&b, "2026-03-02T06:05:00.000000Z web1 sshd[2]: Accepted password for dep%s from 198.51.100.7 port 22 ssh2\n", evil)
	fmt.Fprintf(&b, "this line is not syslog %s\n", evil)
	if err := os.WriteFile(log, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	inv := filepath.Join(ev, "hosts.json")
	inventory, _ := json.Marshal(map[string][]string{"web1": {"10.0.0.11"}, "lab" + evil: {"10.0.0.99"}})
	os.WriteFile(inv, inventory, 0o644)
	dir = filepath.Join(t.TempDir(), "case"+evil)
	var out, errb bytes.Buffer
	code := cli.Main([]string{"ingest", "-case", dir, "-name", "name" + evil, "-hosts", inv, log + "#parser=authlog,year=2026,zone=UTC"}, nil, &out, &errb, noEnv)
	check(t, "ingest", out.String())
	check(t, "ingest stderr", errb.String())
	if code != 0 {
		t.Fatalf("ingest: %d %s", code, errb.String())
	}
	return dir, log
}

func TestNothingTheCommandPrintsCanDriveATerminal(t *testing.T) {
	dir, log := hostile(t)
	script, _ := json.Marshal([]map[string]any{{"say": "```json\n" + `{"summary":"s ` + evil + `","claims":[{"kind":"actor` + evil + `","subject":"user:x` + evil + `","text":"t","events":["e` + evil + `"]}]}` + "\n```"}})
	sf := filepath.Join(t.TempDir(), "s"+evil+".json")
	os.WriteFile(sf, script, 0o644)
	// Tamper with the evidence so that verify has problems to list, labelled with evil.
	f, _ := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("an edit\n")
	f.Close()
	cases := map[string][]string{
		"verify":           {"verify", "-case", dir},
		"findings":         {"findings", "-case", dir},
		"findings filter":  {"findings", "-case", dir, "-rule", evil, "-host", evil, "-entity", evil},
		"findings error":   {"findings", "-case", dir, "-min-severity", evil},
		"incidents":        {"incidents", "-case", dir},
		"incident missing": {"incidents", "-case", dir, "-id", evil},
		"timeline":         {"timeline", "-case", dir, "-limit", "100"},
		"timeline entity":  {"timeline", "-case", dir, "-entity", evil},
		"timeline error":   {"timeline", "-case", dir, "-after", evil},
		"graph":            {"graph", "-case", dir},
		"graph error":      {"graph", "-case", dir, "-incident", evil},
		"graph format":     {"graph", "-case", dir, "-format", evil},
		"report":           {"report", "-case", dir, "-title", evil},
		"report json":      {"report", "-case", dir, "-format", "json", "-title", evil},
		"report format":    {"report", "-case", dir, "-format", evil},
		"investigate":      {"investigate", "-case", dir, "-model", "scripted:" + sf, "-q", evil},
		"investigate json": {"investigate", "-case", dir, "-model", "scripted:" + sf, "-format", "json"},
		"model error":      {"investigate", "-case", dir, "-model", evil},
		"missing case":     {"verify", "-case", "/nonexistent/" + evil},
		"unknown command":  {evil},
		"bad flag":         {"findings", "-" + evil},
		"bad ingest":       {"ingest", "-case", filepath.Join(t.TempDir(), "x"), "no" + evil + "#year=" + evil},
		"bad ingest opt":   {"ingest", "-case", filepath.Join(t.TempDir(), "x"), "no#" + evil + "=1"},
		"ingest again":     {"ingest", "-case", dir, log},
	}
	for name, args := range cases {
		var out, errb bytes.Buffer
		cli.Main(args, nil, &out, &errb, noEnv)
		check(t, name+" stdout", out.String())
		check(t, name+" stderr", errb.String())
	}
	// The case is hostile for real: the checks above are not passing for want of anything to print.
	var out bytes.Buffer
	cli.Main([]string{"verify", "-case", dir}, nil, &out, &bytes.Buffer{}, noEnv)
	if !strings.Contains(out.String(), `\x1b[31m`) || !strings.Contains(out.String(), `\u{202e}`) {
		t.Errorf("the evil text is shown escaped, not dropped:\n%.300s", out.String())
	}
	var rep bytes.Buffer
	cli.Main([]string{"report", "-case", dir}, nil, &rep, &bytes.Buffer{}, noEnv)
	if !strings.Contains(rep.String(), `\x7f`) {
		t.Errorf("the report shows DEL escaped:\n%.300s", rep.String())
	}
}

func TestTheOutFileIsFilteredToo(t *testing.T) {
	dir, _ := hostile(t)
	script, _ := json.Marshal([]map[string]any{{"say": "```json\n" + `{"summary":"s ` + evil + `","claims":[]}` + "\n```"}})
	sf := filepath.Join(t.TempDir(), "s.json")
	os.WriteFile(sf, script, 0o644)
	of := filepath.Join(t.TempDir(), "r.md")
	if _, errs, code := run(t, "", nil, "investigate", "-case", dir, "-model", "scripted:"+sf, "-out", of); code != 0 {
		t.Fatal(errs)
	}
	b, _ := os.ReadFile(of)
	check(t, "the -out file", string(b))
	if len(b) == 0 {
		t.Fatal("empty")
	}
}

// A character split across two writes is still one character.
func TestASplitCharacterIsNotMangled(t *testing.T) {
	text := "a‮b€c\x1bd"
	for cut := 0; cut <= len(text); cut++ {
		var out bytes.Buffer
		w := cli.NewSafe(&out)
		w.Write([]byte(text[:cut]))
		w.Write([]byte(text[cut:]))
		w.Flush()
		if want := `a\u{202e}b€c\x1bd`; out.String() != want {
			t.Fatalf("split at %d: %q, want %q", cut, out.String(), want)
		}
	}
	var out bytes.Buffer
	w := cli.NewSafe(&out)
	w.Write([]byte("ok\n\xe2\x82"))
	w.Flush()
	if out.String() != "ok\n"+`\xe2\x82` {
		t.Errorf("a character that never ends is shown as bytes: %q", out.String())
	}
}
