package detect

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/inquest/event"
)

var writableDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}

// exePath is the program an exec event started, as a path.
func exePath(e *event.Event) string {
	if strings.HasPrefix(e.Exe, "/") {
		return path.Clean(e.Exe)
	}
	if w := firstWordOf(e.Cmd); strings.HasPrefix(w, "/") {
		return path.Clean(w)
	}
	return e.Exe
}

// hidden reports whether a path has a directory or file name starting with a dot.
func hidden(p string) bool {
	for _, el := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if len(el) > 1 && el[0] == '.' && el != ".." {
			return true
		}
	}
	return false
}

func isWritableExe(e *event.Event) bool {
	p := exePath(e)
	for _, d := range writableDirs {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return (strings.HasPrefix(p, "/home/") || strings.HasPrefix(p, "/root/")) && hidden(p)
}

// execFromWritable: a program run from a directory anyone can write to, or
// from a hidden directory in a home. A user who did this often before the cut
// (a developer building in /tmp) is not flagged unless the path is hidden.
func (r *run) execFromWritable() []Finding {
	type k struct{ host, user, dir string }
	groups := map[k][]*event.Event{}
	for _, e := range r.ofKind(event.Exec) {
		if !isWritableExe(e) {
			continue
		}
		p := exePath(e)
		if !hidden(p) && r.base.writable[key(e.Host, r.who(e))] >= 5 {
			continue
		}
		groups[k{e.Host, r.who(e), path.Dir(p)}] = append(groups[k{e.Host, r.who(e), path.Dir(p)}], e)
	}
	var out []Finding
	for _, g := range sortedGroups(groups, func(a, b k) int {
		return strings.Compare(a.host+"\x00"+a.user+"\x00"+a.dir, b.host+"\x00"+b.user+"\x00"+b.dir)
	}) {
		sev, conf := Medium, 0.6
		if hidden(g.key.dir + "/x") {
			sev, conf = High, 0.8
		}
		f := r.newFinding(sev, Execution, "T1059", g.key.host,
			fmt.Sprintf("%s ran %s from %s on %s", q(g.key.user), plural(len(g.evs), "program"), g.key.dir, g.key.host), g.evs)
		f.Confidence = conf
		f.Attrs = map[string]string{"user": g.key.user, "dir": g.key.dir}
		out = append(out, f)
	}
	return out
}

// shellSplit splits a command line as exec events write it: words separated by
// spaces, a word with spaces in single quotes.
func shellSplit(s string) []string {
	var out []string
	var cur strings.Builder
	inQ, have := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inQ && c == '\'':
			if strings.HasPrefix(s[i:], `'\''`) {
				cur.WriteByte('\'')
				i += 3
			} else {
				inQ = false
			}
		case inQ:
			cur.WriteByte(c)
		case c == '\'':
			inQ, have = true, true
		case c == ' ' || c == '\t':
			if have || cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteByte(c)
		}
	}
	if have || cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// downloadTarget is where curl or wget, run as an exec event says, put what it fetched.
func downloadTarget(e *event.Event) string {
	prog := baseName(e.Exe)
	if prog == "" {
		prog = baseName(firstWordOf(e.Cmd))
	}
	args := shellSplit(e.Cmd)
	if len(args) > 0 {
		args = args[1:]
	}
	var out, url string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case (prog == "curl" && (a == "-o" || a == "--output")) || (prog == "wget" && (a == "-O" || a == "--output-document")):
			if i+1 < len(args) {
				out = args[i+1]
				i++
			}
		case prog == "curl" && strings.HasPrefix(a, "-o") && len(a) > 2:
			out = a[2:]
		case prog == "wget" && strings.HasPrefix(a, "-O") && len(a) > 2:
			out = a[2:]
		case prog == "wget" && strings.HasPrefix(a, "--output-document="):
			out = strings.TrimPrefix(a, "--output-document=")
		case strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") || strings.HasPrefix(a, "ftp://"):
			url = a
		}
	}
	if out == "" && prog == "wget" && url != "" {
		out = path.Base(strings.SplitN(url, "?", 2)[0])
	}
	if out == "" || out == "-" || out == "/dev/stdout" {
		return ""
	}
	if !strings.HasPrefix(out, "/") {
		cwd := e.Attr("cwd")
		if cwd == "" {
			return ""
		}
		out = cwd + "/" + out
	}
	return path.Clean(out)
}

func executable(mode string) bool {
	n, err := strconv.ParseUint(strings.TrimPrefix(mode, "0"), 8, 32)
	return err == nil && n&0o111 != 0
}

// grantsExec reports whether a chmod mode makes a file executable: an octal
// mode with an execute bit, or a symbolic one that adds or sets x.
func grantsExec(mode string) bool {
	return executable(mode) || symbolicExec.MatchString(mode)
}

var symbolicExec = regexp.MustCompile(`[+=][rwXst]*x`)

// chmodTarget is the file a chmod command line makes executable.
func chmodTarget(e *event.Event) string {
	args := shellSplit(e.Cmd)
	if len(args) < 3 || baseName(args[0]) != "chmod" {
		return ""
	}
	mode := ""
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "-") && len(a) > 1 && !strings.HasPrefix(a, "-x") {
			continue
		}
		if mode == "" {
			mode = a
			continue
		}
		if !grantsExec(mode) {
			return ""
		}
		if !strings.HasPrefix(a, "/") {
			if cwd := e.Attr("cwd"); cwd != "" {
				a = path.Join(cwd, a)
			}
		}
		return path.Clean(a)
	}
	return ""
}

// downloadAndRun: something is fetched with curl or wget, made executable, and
// run, within a short time.
func (r *run) downloadAndRun() []Finding {
	type file struct{ host, path string }
	fetched := map[file][]*event.Event{}
	chmods := map[file][]*event.Event{}
	for _, e := range r.ofKind(event.FileCreate, event.FileWrite, event.FileChmod, event.Exec) {
		switch e.Kind {
		case event.FileCreate, event.FileWrite:
			if p := baseName(e.Exe); (p == "curl" || p == "wget") && !unresolved(e) {
				fetched[file{e.Host, e.Path}] = append(fetched[file{e.Host, e.Path}], e)
			}
		case event.FileChmod:
			if executable(e.Attr("mode")) && !unresolved(e) {
				chmods[file{e.Host, e.Path}] = append(chmods[file{e.Host, e.Path}], e)
			}
		case event.Exec:
			if p := baseName(e.Exe); p == "curl" || p == "wget" {
				if t := downloadTarget(e); t != "" {
					fetched[file{e.Host, t}] = append(fetched[file{e.Host, t}], e)
				}
			}
			if t := chmodTarget(e); t != "" {
				chmods[file{e.Host, t}] = append(chmods[file{e.Host, t}], e)
			}
		}
	}
	var out []Finding
	reported := map[file]bool{}
	for _, e := range r.ofKind(event.Exec) {
		f := file{e.Host, exePath(e)}
		dl := fetched[f]
		if len(dl) == 0 || reported[f] {
			continue
		}
		// Downloads are in time order: those inside the window end at the run.
		from := e.Time.Add(-r.cfg.DownloadWindow)
		lo := sort.Search(len(dl), func(i int) bool { return !dl[i].Time.Before(from) })
		hi := sort.Search(len(dl), func(i int) bool { return dl[i].Time.After(e.Time) })
		if lo >= hi {
			continue
		}
		first := dl[lo]
		evs := slices.Clone(dl[lo:min(hi, lo+MaxEvents)])
		extra := hi - lo - len(evs)
		cm := chmods[f]
		if j := sort.Search(len(cm), func(j int) bool { return !cm[j].Time.Before(first.Time) }); j < len(cm) && !cm[j].Time.After(e.Time) {
			evs = append(evs, cm[j])
		}
		reported[f] = true
		fd := r.newFinding(High, Execution, "T1105", e.Host,
			fmt.Sprintf("%s was fetched with %s and run %s later on %s", q(f.path), baseName(first.Exe), e.Time.Sub(first.Time).Round(time.Second), e.Host),
			append(evs, e))
		fd.Count += extra
		fd.Attrs = map[string]string{"file": f.path}
		out = append(out, fd)
	}
	return out
}
