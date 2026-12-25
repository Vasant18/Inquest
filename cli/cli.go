// Package cli is the inquest command: ingest evidence into a case, look at it,
// investigate it with a model, write a report, and serve it over MCP.
package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/inquest/agent"
	"github.com/Vasant18/inquest/casefile"
	"github.com/Vasant18/inquest/check"
	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/internal/buildinfo"
	"github.com/Vasant18/inquest/mcp"
	"github.com/Vasant18/inquest/query"
	"github.com/Vasant18/inquest/report"
	"github.com/Vasant18/inquest/source"
)

// Env reads the environment. The model keys are read only through it, and only
// under the names INQUEST_ANTHROPIC_KEY and INQUEST_OPENAI_KEY.
type Env func(string) string

const usage = `usage: inquest COMMAND -case DIR [flags]

  ingest       -case DIR [-name N] [-hosts FILE] FILE[#parser=P,host=H,year=Y,zone=Z]...
  verify       -case DIR
  findings     -case DIR [-rule R] [-host H] [-entity ID] [-incident ID] [-stage S] [-min-severity S] [-limit N]
  incidents    -case DIR [-id INC]
  timeline     -case DIR [-entity ID] [-after T] [-before T] [-limit N] [-cursor C]
  graph        -case DIR [-incident INC] [-format dot|mermaid]
  report       -case DIR [-format md|json] [-title T]
  investigate  -case DIR [-q QUESTION] [-model anthropic|openai|ollama|scripted:FILE] [-steps N] [-format md|json] [-out FILE]
  mcp          -case DIR
  version

parsers: %s
`

// Main runs the command and returns the exit status.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer, env Env) int {
	if len(args) == 1 && (args[0] == "version" || args[0] == "-version" || args[0] == "--version") {
		fmt.Fprintln(stdout, buildinfo.String("inquest"))
		return 0
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" || args[0] == "-help" {
		fmt.Fprintf(stderr, usage, strings.Join(source.Names(), ", "))
		return 2
	}
	// Everything printed goes through one filter, so a field that came from a log, a parser, the
	// case files or the command line can never reach a terminal as a control sequence. The MCP
	// stream is protocol, not text for a person, and its answers are already cleaned.
	so, se := newSafe(stdout), newSafe(stderr)
	defer so.Flush()
	defer se.Flush()
	if args[0] != "mcp" {
		stdout = so
	}
	stderr = se
	cmd, rest := args[0], args[1:]
	run := map[string]func([]string, io.Reader, io.Writer, io.Writer, Env) error{
		"ingest": ingest, "verify": verify, "findings": findings, "incidents": incidents, "timeline": timeline,
		"graph": graph, "report": reportCmd, "investigate": investigate, "mcp": serveMCP,
	}[cmd]
	if run == nil {
		fmt.Fprintf(stderr, "inquest: no command %q\n\n", cmd)
		fmt.Fprintf(stderr, usage, strings.Join(source.Names(), ", "))
		return 2
	}
	if err := run(rest, stdin, stdout, stderr, env); err != nil {
		if code, ok := err.(exit); ok {
			return int(code)
		}
		fmt.Fprintln(stderr, "inquest:", err)
		return 1
	}
	return 0
}

type exit int

func (e exit) Error() string { return fmt.Sprintf("exit %d", int(e)) }

func parse(name string, args []string, setup func(*flag.FlagSet)) (*flag.FlagSet, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	setup(fs)
	if err := fs.Parse(args); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return fs, nil
}

func openEngine(dir string) (*casefile.Case, *query.Engine, error) {
	if dir == "" {
		return nil, nil, fmt.Errorf("-case DIR is needed")
	}
	c, err := casefile.Open(dir)
	if err != nil {
		return nil, nil, err
	}
	return c, query.New(c.Events, c.Meta.Hosts, query.Config{}), nil
}

func ingest(args []string, _ io.Reader, out, errw io.Writer, _ Env) error {
	var dir, name, hosts string
	fs, err := parse("ingest", args, func(f *flag.FlagSet) {
		f.StringVar(&dir, "case", "", "")
		f.StringVar(&name, "name", "", "")
		f.StringVar(&hosts, "hosts", "", "")
	})
	if err != nil {
		return err
	}
	if dir == "" || fs.NArg() == 0 {
		return fmt.Errorf("ingest needs -case DIR and at least one file")
	}
	var c *casefile.Case
	if _, statErr := os.Stat(filepath.Join(dir, "case.json")); statErr == nil {
		c, err = casefile.Open(dir)
	} else {
		inventory := map[string][]string{}
		if hosts != "" {
			b, rerr := os.ReadFile(hosts)
			if rerr != nil {
				return rerr
			}
			if err := json.Unmarshal(b, &inventory); err != nil {
				return fmt.Errorf("%s is not a JSON object of host to addresses: %w", hosts, err)
			}
		}
		if name == "" {
			name = filepath.Base(dir)
		}
		c, err = casefile.Create(dir, name, inventory)
	}
	if err != nil {
		return err
	}
	for _, spec := range fs.Args() {
		path, o, err := fileSpec(spec)
		if err != nil {
			return err
		}
		s, err := c.Add(path, o)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%s: %s, %d lines, %d events, %d ignored, %d skipped\n", s.Label, s.Parser, s.Stats.Lines, s.Stats.Events, s.Stats.Ignored, s.Stats.Skipped)
		for _, ex := range s.Stats.Examples {
			fmt.Fprintf(out, "  skipped %s\n", ex)
		}
	}
	return c.Save()
}

// fileSpec reads PATH[#parser=P,host=H,year=Y,zone=Z].
func fileSpec(spec string) (string, casefile.Options, error) {
	var o casefile.Options
	path, opts, has := strings.Cut(spec, "#")
	if !has {
		return path, o, nil
	}
	for _, kv := range strings.Split(opts, ",") {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "parser":
			o.Parser = v
		case "host":
			o.Host = v
		case "zone":
			o.Zone = v
		case "year":
			y, err := strconv.Atoi(v)
			if err != nil {
				return "", o, fmt.Errorf("%s: year %q is not a number", spec, v)
			}
			o.Year = y
		default:
			return "", o, fmt.Errorf("%s: no option %q (parser, host, year, zone)", spec, k)
		}
	}
	return path, o, nil
}

func verify(args []string, _ io.Reader, out, errw io.Writer, _ Env) error {
	var dir string
	if _, err := parse("verify", args, func(f *flag.FlagSet) { f.StringVar(&dir, "case", "", "") }); err != nil {
		return err
	}
	if dir == "" {
		return fmt.Errorf("-case DIR is needed")
	}
	c, err := casefile.Open(dir)
	if err != nil {
		return err
	}
	ps := c.Verify()
	for _, p := range ps {
		fmt.Fprintf(out, "%s: %s\n", p.Source, event0(p.What))
	}
	if len(ps) > 0 {
		fmt.Fprintf(out, "%d problems\n", len(ps))
		return exit(1)
	}
	fmt.Fprintf(out, "the case verifies: %d sources, %d events\n", len(c.Sources), len(c.Events))
	return nil
}

func event0(s string) string { return event.Cut(event.Printable(s), 400) }

func findings(args []string, _ io.Reader, out, errw io.Writer, _ Env) error {
	var dir string
	var f query.FindingFilter
	if _, err := parse("findings", args, func(fl *flag.FlagSet) {
		fl.StringVar(&dir, "case", "", "")
		fl.StringVar(&f.Rule, "rule", "", "")
		fl.StringVar(&f.Host, "host", "", "")
		fl.StringVar(&f.Entity, "entity", "", "")
		fl.StringVar(&f.Incident, "incident", "", "")
		fl.StringVar(&f.Stage, "stage", "", "")
		fl.StringVar(&f.MinSeverity, "min-severity", "", "")
		fl.IntVar(&f.Limit, "limit", 0, "")
	}); err != nil {
		return err
	}
	_, e, err := openEngine(dir)
	if err != nil {
		return err
	}
	p, err := e.Findings(f)
	if err != nil {
		return err
	}
	fmt.Fprint(out, query.FormatFindings(p))
	return nil
}

func incidents(args []string, _ io.Reader, out, errw io.Writer, _ Env) error {
	var dir, id string
	if _, err := parse("incidents", args, func(f *flag.FlagSet) { f.StringVar(&dir, "case", "", ""); f.StringVar(&id, "id", "", "") }); err != nil {
		return err
	}
	_, e, err := openEngine(dir)
	if err != nil {
		return err
	}
	if id == "" {
		fmt.Fprint(out, query.FormatIncidents(e.Incidents()))
		return nil
	}
	inc, err := e.Incident(id)
	if err != nil {
		return err
	}
	fmt.Fprint(out, query.FormatIncident(inc))
	return nil
}

func timeline(args []string, _ io.Reader, out, errw io.Writer, _ Env) error {
	var dir, entity, after, before, cursor string
	var limit int
	if _, err := parse("timeline", args, func(f *flag.FlagSet) {
		f.StringVar(&dir, "case", "", "")
		f.StringVar(&entity, "entity", "", "")
		f.StringVar(&after, "after", "", "")
		f.StringVar(&before, "before", "", "")
		f.StringVar(&cursor, "cursor", "", "")
		f.IntVar(&limit, "limit", 50, "")
	}); err != nil {
		return err
	}
	_, e, err := openEngine(dir)
	if err != nil {
		return err
	}
	var p query.EventPage
	if entity != "" {
		p, err = e.Timeline(entity, after, before, limit, cursor)
	} else {
		p, err = e.Events(query.EventFilter{After: after, Before: before, Limit: limit, Cursor: cursor})
	}
	if err != nil {
		return err
	}
	fmt.Fprint(out, query.FormatPage(p))
	return nil
}

func graph(args []string, _ io.Reader, out, errw io.Writer, _ Env) error {
	var dir, inc, format string
	if _, err := parse("graph", args, func(f *flag.FlagSet) {
		f.StringVar(&dir, "case", "", "")
		f.StringVar(&inc, "incident", "", "")
		f.StringVar(&format, "format", report.DOT, "")
	}); err != nil {
		return err
	}
	_, e, err := openEngine(dir)
	if err != nil {
		return err
	}
	if inc == "" {
		if len(e.Incidents()) == 0 {
			return fmt.Errorf("the engine found no incident to draw")
		}
		inc = e.Incidents()[0].ID
	}
	g, err := report.Graph(e, inc, format)
	if err != nil {
		return err
	}
	fmt.Fprint(out, g)
	return nil
}

func write(out io.Writer, r report.Report, format string) error {
	switch format {
	case "md", "markdown":
		fmt.Fprint(out, r.Markdown())
	case "json":
		b, err := r.JSON()
		if err != nil {
			return err
		}
		fmt.Fprintln(out, string(b))
	default:
		return fmt.Errorf("a report is md or json, not %q", format)
	}
	return nil
}

func reportCmd(args []string, _ io.Reader, out, errw io.Writer, _ Env) error {
	var dir, format, title string
	if _, err := parse("report", args, func(f *flag.FlagSet) {
		f.StringVar(&dir, "case", "", "")
		f.StringVar(&format, "format", "md", "")
		f.StringVar(&title, "title", "", "")
	}); err != nil {
		return err
	}
	c, e, err := openEngine(dir)
	if err != nil {
		return err
	}
	if title == "" {
		title = "Investigation: " + c.Meta.Name
	}
	return write(out, report.Build(e, title, nil), format)
}

func serveMCP(args []string, in io.Reader, out, errw io.Writer, _ Env) error {
	var dir string
	if _, err := parse("mcp", args, func(f *flag.FlagSet) { f.StringVar(&dir, "case", "", "") }); err != nil {
		return err
	}
	c, e, err := openEngine(dir)
	if err != nil {
		return err
	}
	return mcp.New(e, "Investigation: "+c.Meta.Name).Serve(context.Background(), in, out)
}

func investigate(args []string, _ io.Reader, out, errw io.Writer, env Env) error {
	var dir, q, modelSpec, format, outFile string
	var steps int
	if _, err := parse("investigate", args, func(f *flag.FlagSet) {
		f.StringVar(&dir, "case", "", "")
		f.StringVar(&q, "q", "", "")
		f.StringVar(&modelSpec, "model", "", "")
		f.StringVar(&format, "format", "md", "")
		f.StringVar(&outFile, "out", "", "")
		f.IntVar(&steps, "steps", 0, "")
	}); err != nil {
		return err
	}
	c, e, err := openEngine(dir)
	if err != nil {
		return err
	}
	model, err := newModel(modelSpec, env)
	if err != nil {
		return err
	}
	res, err := agent.Investigate(context.Background(), e, agent.Options{Model: model, Question: q, MaxSteps: steps})
	if err != nil {
		return err
	}
	var checked *check.Report
	if res.ParseError == "" {
		rep := check.Check(e, res.Account)
		checked = &rep
	}
	if err := c.AppendNote("investigation", map[string]any{"status": res.Status, "steps": res.Steps, "calls": res.Calls, "parse_error": res.ParseError,
		"account": res.Account, "output": query.Cap(res.Output, 64<<10), "recorded": time.Now().UTC().Format(time.RFC3339)}); err != nil {
		return err
	}
	w := out
	if outFile != "" {
		f, err := os.Create(outFile)
		if err != nil {
			return err
		}
		defer f.Close()
		w = newSafe(f)
		defer w.(*safe).Flush()
	}
	r := report.Build(e, "Investigation: "+c.Meta.Name, checked)
	if err := write(w, r, format); err != nil {
		return err
	}
	if res.ParseError != "" {
		fmt.Fprintf(errw, "inquest: the investigator gave no account: %s\n", event0(res.ParseError))
	}
	return nil
}
