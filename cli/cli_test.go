package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/inquest/casefile"
	"github.com/Vasant18/inquest/cli"
	"github.com/Vasant18/inquest/query"
	"github.com/Vasant18/inquest/sim"
)

func run(t *testing.T, stdin string, env map[string]string, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := cli.Main(args, strings.NewReader(stdin), &out, &errb, func(k string) string { return env[k] })
	return out.String(), errb.String(), code
}

// ingested is a simulated case, ingested by the command itself.
func ingested(t *testing.T, scenario string) string {
	t.Helper()
	res, err := sim.Generate(scenario, 1)
	if err != nil {
		t.Fatal(err)
	}
	ev := t.TempDir()
	if err := sim.Write(res, ev); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "case")
	args := []string{"ingest", "-case", dir, "-hosts", filepath.Join(ev, "hosts.json"), "-name", scenario}
	for _, f := range res.Files {
		spec := filepath.Join(ev, f.Path) + "#parser=" + f.Parser + ",year=2026,zone=UTC"
		if f.Host != "" {
			spec += ",host=" + f.Host
		}
		args = append(args, spec)
	}
	if out, errs, code := run(t, "", nil, args...); code != 0 {
		t.Fatalf("ingest: %d %s %s", code, out, errs)
	}
	return dir
}

func TestTheWholeWorkflow(t *testing.T) {
	dir := ingested(t, "ssh-bruteforce")
	out, _, code := run(t, "", nil, "verify", "-case", dir)
	if code != 0 || !strings.Contains(out, "the case verifies") {
		t.Fatalf("%d %s", code, out)
	}
	out, _, _ = run(t, "", nil, "incidents", "-case", dir)
	if !strings.Contains(out, "1 incidents") || !strings.Contains(out, "INC-") {
		t.Fatalf("%s", out)
	}
	id := strings.Fields(strings.Split(out, "\n")[1])[0]
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"incidents", "-case", dir, "-id", id}, "blast radius: direct"},
		{[]string{"findings", "-case", dir, "-min-severity", "high"}, "brute-force-then-login"},
		{[]string{"findings", "-case", dir, "-stage", "persistence", "-limit", "5"}, "persistence"},
		{[]string{"timeline", "-case", dir, "-limit", "5"}, "5 of "},
		{[]string{"timeline", "-case", dir, "-entity", "user:deploy@web1", "-limit", "3"}, "3 of "},
		{[]string{"graph", "-case", dir}, "digraph incident"},
		{[]string{"graph", "-case", dir, "-incident", id, "-format", "mermaid"}, "flowchart LR"},
		{[]string{"report", "-case", dir}, "# Investigation: ssh-bruteforce"},
		{[]string{"report", "-case", dir, "-format", "json"}, `"incidents"`},
	} {
		out, errs, code := run(t, "", nil, c.args...)
		if code != 0 || !strings.Contains(out, c.want) {
			t.Errorf("%v: %d %q %q", c.args, code, errs, out[:min(len(out), 200)])
		}
	}
	var js map[string]any
	out, _, _ = run(t, "", nil, "report", "-case", dir, "-format", "json")
	if err := json.Unmarshal([]byte(out), &js); err != nil {
		t.Errorf("JSON: %v", err)
	}
}

func TestAnInvestigationWithAScriptedModel(t *testing.T) {
	dir := ingested(t, "ssh-bruteforce")
	c, err := casefile.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	e := query.New(c.Events, c.Meta.Hosts, query.Config{})
	inc, _ := e.Incident(e.Incidents()[0].ID)
	account := fmt.Sprintf("```json\n{\"summary\":\"A password was guessed.\",\"claims\":[{\"kind\":\"actor\",\"subject\":\"user:deploy@web1\",\"text\":\"deploy\",\"events\":[%q]},"+
		"{\"kind\":\"actor\",\"subject\":\"user:alice@web1\",\"text\":\"alice is the administrator\",\"events\":[%q]}]}\n```", inc.Initial.Event, inc.Initial.Event)
	script, _ := json.Marshal([]map[string]any{{"call": []map[string]any{{"id": "1", "name": "overview", "input": map[string]any{}}}}, {"say": account}})
	sf := filepath.Join(t.TempDir(), "script.json")
	if err := os.WriteFile(sf, script, 0o644); err != nil {
		t.Fatal(err)
	}
	out, errs, code := run(t, "", nil, "investigate", "-case", dir, "-model", "scripted:"+sf)
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	for _, want := range []string{"## What the checker verified", "is held by the engine as controlled by the attacker", "## The investigator's account: not verified", "### Rejected claims, with the reason (1)", "### Event `"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is not in the report", want)
		}
	}
	notes, err := os.ReadFile(filepath.Join(dir, "notes.jsonl"))
	if err != nil || !strings.Contains(string(notes), `"kind":"investigation"`) || !strings.Contains(string(notes), "A password was guessed.") {
		t.Errorf("the account is recorded in the case: %v %.200s", err, notes)
	}
	if out, _, code := run(t, "", nil, "verify", "-case", dir); code != 0 {
		t.Errorf("a note does not break the case: %s", out)
	}
	of := filepath.Join(t.TempDir(), "r.json")
	if _, _, code := run(t, "", nil, "investigate", "-case", dir, "-model", "scripted:"+sf, "-format", "json", "-out", of); code != 0 {
		t.Fatal("out")
	}
	if b, _ := os.ReadFile(of); !json.Valid(b) {
		t.Error("the report is written to the file")
	}
}

func TestAnInvestigationThatGivesNoAccount(t *testing.T) {
	dir := ingested(t, "quiet")
	script, _ := json.Marshal([]map[string]any{{"say": "I think it is fine."}})
	sf := filepath.Join(t.TempDir(), "s.json")
	os.WriteFile(sf, script, 0o644)
	out, errs, code := run(t, "", nil, "investigate", "-case", dir, "-model", "scripted:"+sf)
	if code != 0 || !strings.Contains(out, "No investigator was run") || !strings.Contains(errs, "gave no account") {
		t.Errorf("%d %q %q", code, errs, out[:min(len(out), 100)])
	}
}

func TestMCPOverStdio(t *testing.T) {
	dir := ingested(t, "ssh-bruteforce")
	out, _, code := run(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"incidents"}}`+"\n", nil, "mcp", "-case", dir)
	if code != 0 || !strings.Contains(out, "1 incidents") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestKeysComeOnlyFromInquestsOwnVariables(t *testing.T) {
	dir := ingested(t, "quiet")
	// Keys for other tools are not used.
	_, errs, code := run(t, "", map[string]string{"ANTHROPIC_API_KEY": "sk-x", "OPENAI_API_KEY": "sk-y"}, "investigate", "-case", dir, "-model", "anthropic")
	if code == 0 || !strings.Contains(errs, "INQUEST_ANTHROPIC_KEY is not set") {
		t.Errorf("%d %s", code, errs)
	}
	_, errs, code = run(t, "", map[string]string{"OPENAI_API_KEY": "sk-y"}, "investigate", "-case", dir, "-model", "openai")
	if code == 0 || !strings.Contains(errs, "INQUEST_OPENAI_KEY is not set") {
		t.Errorf("%d %s", code, errs)
	}
	if _, errs, code = run(t, "", map[string]string{"INQUEST_OPENAI_KEY": "k"}, "investigate", "-case", dir, "-model", "openai"); code == 0 || !strings.Contains(errs, "INQUEST_MODEL") {
		t.Errorf("%s", errs)
	}
	if _, errs, code = run(t, "", nil, "investigate", "-case", dir, "-model", "ollama"); code == 0 || !strings.Contains(errs, "INQUEST_OLLAMA_URL") {
		t.Errorf("%s", errs)
	}
	if _, errs, code = run(t, "", nil, "investigate", "-case", dir, "-model", "gpt"); code == 0 || !strings.Contains(errs, "no model") {
		t.Errorf("%s", errs)
	}
	if _, errs, code = run(t, "", nil, "investigate", "-case", dir); code == 0 || !strings.Contains(errs, "-model is needed") {
		t.Errorf("%s", errs)
	}
}

func TestMistakesAreSaidAndExitNonZero(t *testing.T) {
	dir := ingested(t, "quiet")
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "usage: inquest"},
		{[]string{"nope"}, "no command"},
		{[]string{"verify"}, "-case DIR is needed"},
		{[]string{"verify", "-case", "/nonexistent/x"}, "no such"},
		{[]string{"incidents", "-case", dir, "-id", "INC-none"}, "no incident"},
		{[]string{"report", "-case", dir, "-format", "pdf"}, "md or json"},
		{[]string{"graph", "-case", dir}, "no incident to draw"},
		{[]string{"findings", "-case", dir, "-min-severity", "urgent"}, "not low, medium"},
		{[]string{"timeline", "-case", dir, "-after", "yesterday"}, "RFC 3339"},
		{[]string{"ingest", "-case", filepath.Join(t.TempDir(), "n")}, "at least one file"},
		{[]string{"ingest", "-case", filepath.Join(t.TempDir(), "n"), "x#year=abc"}, "not a number"},
		{[]string{"ingest", "-case", filepath.Join(t.TempDir(), "n"), "x#colour=red"}, "no option"},
		{[]string{"findings", "-bogus"}, "flag provided but not defined"},
	} {
		_, errs, code := run(t, "", nil, c.args...)
		if code == 0 || !strings.Contains(errs, c.want) {
			t.Errorf("%v: %d %q", c.args, code, errs)
		}
	}
}

func TestVerifyFindsATamperedSource(t *testing.T) {
	dir := ingested(t, "quiet")
	c, _ := casefile.Open(dir)
	f, err := os.OpenFile(c.Sources[0].Path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("an edit\n")
	f.Close()
	out, _, code := run(t, "", nil, "verify", "-case", dir)
	if code != 1 || !strings.Contains(out, "problems") {
		t.Errorf("%d %s", code, out)
	}
}

func TestPerFileOptionsAreUsed(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "auth.log")
	os.WriteFile(log, []byte("Mar  2 06:00:00 web1 sshd[1]: Accepted password for deploy from 192.0.2.1 port 22 ssh2\n"), 0o644)
	times := map[string]string{}
	for name, spec := range map[string]string{"utc": log + "#parser=authlog,host=web1,year=2026,zone=UTC", "ny": log + "#parser=authlog,host=web1,year=2026,zone=America/New_York"} {
		cd := filepath.Join(t.TempDir(), "c")
		if _, errs, code := run(t, "", nil, "ingest", "-case", cd, spec); code != 0 {
			t.Fatalf("%s: %s", name, errs)
		}
		c, _ := casefile.Open(cd)
		times[name] = c.Events[0].Time.Format("15:04")
		if c.Sources[0].Parser != "authlog" || c.Sources[0].Host != "web1" || c.Sources[0].Year != 2026 || c.Sources[0].Zone == "" {
			t.Errorf("%+v", c.Sources[0])
		}
	}
	if times["utc"] != "06:00" || times["ny"] != "11:00" {
		t.Errorf("a zone moves the time: %v", times)
	}
	// A named parser is used even when it cannot read the file: what it could not read is counted, not hidden.
	if out, _, code := run(t, "", nil, "ingest", "-case", filepath.Join(t.TempDir(), "c"), log+"#parser=zeek"); code != 0 || !strings.Contains(out, "0 events") || !strings.Contains(out, "1 skipped") {
		t.Errorf("the zeek parser on an auth log: %d %s", code, out)
	}
	if _, errs, code := run(t, "", nil, "ingest", "-case", filepath.Join(t.TempDir(), "c"), log+"#parser=nope"); code == 0 || !strings.Contains(errs, "no parser") {
		t.Errorf("%s", errs)
	}
	// The host inventory is stored with the case.
	inv := filepath.Join(dir, "hosts.json")
	os.WriteFile(inv, []byte(`{"web1":["10.0.0.11"]}`), 0o644)
	cd := filepath.Join(t.TempDir(), "c")
	run(t, "", nil, "ingest", "-case", cd, "-hosts", inv, log+"#parser=authlog,host=web1,year=2026")
	if c, _ := casefile.Open(cd); len(c.Meta.Hosts["web1"]) != 1 {
		t.Errorf("%v", c.Meta.Hosts)
	}
	os.WriteFile(inv, []byte(`[1]`), 0o644)
	if _, errs, code := run(t, "", nil, "ingest", "-case", filepath.Join(t.TempDir(), "d"), "-hosts", inv, log); code == 0 || !strings.Contains(errs, "JSON object") {
		t.Errorf("%s", errs)
	}
	// A second ingest adds to the case.
	other := filepath.Join(dir, "other.log")
	os.WriteFile(other, []byte("Mar  2 07:00:00 web1 sshd[1]: Failed password for root from 192.0.2.9 port 22 ssh2\n"), 0o644)
	run(t, "", nil, "ingest", "-case", cd, other+"#parser=authlog,host=web1,year=2026")
	if c, _ := casefile.Open(cd); len(c.Sources) != 2 || len(c.Events) != 2 {
		t.Errorf("%d sources", len(c.Sources))
	}
}

func TestAScriptedTurnIsOneThingOrTheOther(t *testing.T) {
	dir := ingested(t, "quiet")
	for name, body := range map[string]string{"both": `[{"say":"x","call":[{"id":"1","name":"overview"}]}]`, "neither": `[{}]`, "not an array": `{}`} {
		sf := filepath.Join(t.TempDir(), "s.json")
		os.WriteFile(sf, []byte(body), 0o644)
		if _, errs, code := run(t, "", nil, "investigate", "-case", dir, "-model", "scripted:"+sf); code == 0 || errs == "" {
			t.Errorf("%s: %d %q", name, code, errs)
		}
	}
	if _, errs, code := run(t, "", nil, "investigate", "-case", dir, "-model", "scripted:/nonexistent"); code == 0 || !strings.Contains(errs, "no such") {
		t.Errorf("%s", errs)
	}
}

func TestVersionIsOneLineForEveryFormOfTheFlag(t *testing.T) {
	for _, a := range []string{"version", "-version", "--version"} {
		out, _, code := run(t, "", nil, a)
		if code != 0 || !strings.HasPrefix(out, "inquest ") || strings.Count(out, "\n") != 1 {
			t.Errorf("%s: code %d, output %q", a, code, out)
		}
	}
}
