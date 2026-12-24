package detect

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/Vasant18/inquest/event"
)

var archivers = map[string]bool{"tar": true, "zip": true, "7z": true, "7za": true, "7zr": true, "rar": true, "bsdtar": true, "zstd": true, "pigz": true}

var uploaders = map[string]bool{"curl": true, "wget": true, "scp": true, "sftp": true, "rclone": true, "ftp": true, "lftp": true, "nc": true, "ncat": true,
	"netcat": true, "aws": true, "gsutil": true, "azcopy": true, "s3cmd": true, "rsync": true}

// interpreters run a script or a command string; one that runs an uploader is
// an indirect match.
var interpreters = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true, "python": true, "python3": true, "perl": true, "ruby": true,
	"node": true, "php": true, "lua": true}

const (
	// archiveWindow is how long an archiver may take to read its files.
	archiveWindow = 10 * time.Minute
	// uploadConnect is how soon after an upload tool starts it must open its connection.
	uploadConnect = 5 * time.Minute

	// Limits on what one archiver run, one archive and one uploader may cost.
	// A log can be written by whoever is being investigated, so none of these
	// is left to the data, and a cut is always reported.
	archiveScanCap = 5000 // events read for one archiver run
	uploadScanCap  = 500  // uploader runs looked at for one archive
	connectScanCap = 1000 // events looked at for one uploader process
	descendantCap  = 64   // processes in an uploader's family, itself included
	descendantDeep = 3    // generations of them
	cmdLookAt      = 4096 // bytes of a command line that are read
	fieldCap       = 128  // words of a command line that are read
)

type procKey struct {
	host string
	pid  int
}

// upload is an exec that sends files somewhere, read once.
type upload struct {
	e *event.Event
	// indirect is set when an interpreter or shell runs the uploader.
	indirect bool
	// paths are the arguments as absolute, cleaned paths; bases are the last
	// elements of all arguments, for a name that cannot be resolved.
	paths map[string]bool
	bases map[string]bool
}

// exfilIndex holds the events a search needs, each list in time order.
type exfilIndex struct {
	byProc    map[procKey][]*event.Event
	children  map[procKey][]*event.Event
	uploaders map[string][]*upload
	execs     []*event.Event
}

// seekTime is the position of the first event at or after t.
func seekTime(es []*event.Event, t time.Time) int {
	return sort.Search(len(es), func(i int) bool { return !es[i].Time.Before(t) })
}

func uploadsFrom(us []*upload, t time.Time) int {
	return sort.Search(len(us), func(i int) bool { return !us[i].e.Time.Before(t) })
}

// shellFields splits a command line into words the way a shell would: quotes
// group, a backslash escapes. It reads at most cmdLookAt bytes and fieldCap words.
func shellFields(s string, max int) []string {
	if len(s) > cmdLookAt {
		s = s[:cmdLookAt]
	}
	var out []string
	var cur strings.Builder
	in, started := byte(0), false
	flush := func() {
		if started && len(out) < max {
			out = append(out, cur.String())
		}
		cur.Reset()
		started = false
	}
	for i := 0; i < len(s) && len(out) < max; i++ {
		c := s[i]
		switch {
		case in == '\'':
			if c == '\'' {
				in = 0
			} else {
				cur.WriteByte(c)
			}
		case in == '"':
			switch {
			case c == '"':
				in = 0
			case c == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\' || s[i+1] == '$'):
				i++
				cur.WriteByte(s[i])
			default:
				cur.WriteByte(c)
			}
		case c == '\'' || c == '"':
			in, started = c, true
		case c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			started = true
		case c == ' ' || c == '\t' || c == '\n':
			flush()
		default:
			cur.WriteByte(c)
			started = true
		}
	}
	flush()
	return out
}

// names are the program names an exec goes by: the file it ran, the first word
// of its command line (which is what a multi-call binary or a symlink answers
// to) and the kernel's short name.
func names(e *event.Event) []string {
	var out []string
	add := func(s string) {
		s = strings.TrimPrefix(path.Base(strings.TrimSpace(s)), "-")
		if s != "" && s != "." && s != "/" {
			out = append(out, strings.ToLower(s))
		}
	}
	add(e.Exe)
	if f := shellFields(e.Cmd, 1); len(f) > 0 {
		add(f[0])
	}
	add(e.Attr("comm"))
	return out
}

func anyOf(ns []string, set map[string]bool) bool {
	for _, n := range ns {
		if set[n] {
			return true
		}
	}
	return false
}

// argCandidates are the readings of one word as a file name: the word, what
// follows an "=" (--upload-file=x, file=x), what follows an "@" (curl's @x, and
// file=@x;type=y), and what follows a one-letter option (-T/tmp/x).
func argCandidates(tok string) []string {
	out := []string{tok}
	if i := strings.LastIndex(tok, "="); i >= 0 && i+1 < len(tok) {
		out = append(out, tok[i+1:])
	}
	if i := strings.Index(tok, "@"); i >= 0 && i+1 < len(tok) {
		rest := tok[i+1:]
		if j := strings.IndexAny(rest, ";,"); j >= 0 {
			rest = rest[:j]
		}
		out = append(out, rest)
	}
	if len(tok) > 2 && tok[0] == '-' && tok[1] != '-' {
		out = append(out, tok[2:])
	}
	return out
}

// classify says whether an exec is an upload tool, directly or through an
// interpreter, and reads what files its command line names.
func classify(e *event.Event) (*upload, bool) {
	ns := names(e)
	u := &upload{e: e, paths: map[string]bool{}, bases: map[string]bool{}}
	fields := shellFields(e.Cmd, fieldCap)
	switch {
	case anyOf(ns, uploaders):
	case anyOf(ns, interpreters):
		// A shell given -c reads its script as a command line; any other
		// interpreter is run on a script, whose own name may be an uploader.
		var script []string
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "-c" {
				script = shellFields(fields[i+1], fieldCap)
				break
			}
		}
		for _, f := range append(append([]string(nil), script...), fields...) {
			b := strings.ToLower(path.Base(f))
			if uploaders[b] || uploaders[strings.TrimSuffix(b, path.Ext(b))] {
				u.indirect = true
				break
			}
		}
		if !u.indirect {
			return nil, false
		}
		fields = append(fields, script...)
	default:
		return nil, false
	}
	cwd := e.Attr("cwd")
	for _, tok := range fields {
		for _, c := range argCandidates(tok) {
			if c == "" || len(c) > 1024 {
				continue
			}
			u.bases[path.Base(path.Clean(c))] = true
			switch {
			case strings.HasPrefix(c, "/"):
				u.paths[path.Clean(c)] = true
			case strings.HasPrefix(cwd, "/"):
				u.paths[path.Join(cwd, c)] = true
			}
		}
	}
	return u, true
}

// names the archive: its resolved path, or, when the archive's own path could
// not be made absolute, its last element.
func (u *upload) names(made *event.Event) bool {
	if path.IsAbs(made.Path) {
		return u.paths[path.Clean(made.Path)]
	}
	return u.bases[path.Base(path.Clean(made.Path))]
}

func (r *run) indexExfil() *exfilIndex {
	x := &exfilIndex{byProc: map[procKey][]*event.Event{}, children: map[procKey][]*event.Event{}, uploaders: map[string][]*upload{}}
	r.each(func(e *event.Event) {
		switch e.Kind {
		case event.Exec:
			x.execs = append(x.execs, e)
			if e.PPID > 0 {
				x.children[procKey{e.Host, e.PPID}] = append(x.children[procKey{e.Host, e.PPID}], e)
			}
			if u, ok := classify(e); ok {
				x.uploaders[e.Host] = append(x.uploaders[e.Host], u)
			}
		case event.FileRead, event.FileWrite, event.FileCreate, event.NetConn:
			if e.PID > 0 {
				x.byProc[procKey{e.Host, e.PID}] = append(x.byProc[procKey{e.Host, e.PID}], e)
			}
		}
	})
	return x
}

// family is a process and what it started inside the window, with the exec
// that started each.
func (x *exfilIndex) family(u *event.Event) (pids []int, execOf map[int]*event.Event) {
	execOf = map[int]*event.Event{}
	seen := map[int]bool{u.PID: true}
	pids = []int{u.PID}
	frontier := []int{u.PID}
	end := u.Time.Add(uploadConnect)
	for depth := 0; depth < descendantDeep; depth++ {
		var next []int
		for _, p := range frontier {
			kids := x.children[procKey{u.Host, p}]
			for i := seekTime(kids, u.Time); i < len(kids) && !kids[i].Time.After(end) && len(pids) < descendantCap; i++ {
				if k := kids[i]; k.PID > 0 && !seen[k.PID] {
					seen[k.PID] = true
					pids, next = append(pids, k.PID), append(next, k.PID)
					execOf[k.PID] = k
				}
			}
		}
		frontier = next
	}
	return pids, execOf
}

// limits counts what a host's search left out.
type limits struct {
	skipped, scanCut, uploadCut, connectCut int
	first                                   *event.Event
}

// archiveAndUpload: a program packs many files into one archive, and soon
// after a file transfer tool whose command line names that archive connects,
// itself or through a process it started, to an outside address the host had
// not used before. This is how data leaves when nothing malicious runs: the
// programs are ordinary, the sequence is not.
func (r *run) archiveAndUpload() []Finding {
	x := r.indexExfil()
	var out []Finding
	cut := map[string]*limits{}
	limit := func(host string, e *event.Event) *limits {
		l := cut[host]
		if l == nil {
			l = &limits{first: e}
			cut[host] = l
		}
		return l
	}
	checked := map[string]int{}
	for _, a := range x.execs {
		if a.PID <= 0 || !anyOf(names(a), archivers) {
			continue
		}
		if checked[a.Host]++; checked[a.Host] > r.cfg.ArchiveCandidates {
			limit(a.Host, a).skipped++
			continue
		}
		var reads []*event.Event
		distinct := map[string]bool{}
		var made *event.Event
		list := x.byProc[procKey{a.Host, a.PID}]
		end := a.Time.Add(archiveWindow)
		scanned := 0
		for i := seekTime(list, a.Time); i < len(list) && !list[i].Time.After(end); i++ {
			if scanned++; scanned > archiveScanCap {
				limit(a.Host, a).scanCut++
				break
			}
			switch f := list[i]; f.Kind {
			case event.FileRead:
				reads = append(reads, f)
				distinct[f.Path] = true
			case event.FileCreate, event.FileWrite:
				if made == nil && f.Path != "" && !distinct[f.Path] {
					made = f
				}
			}
		}
		if made == nil || len(distinct) < r.cfg.ArchiveFiles {
			continue
		}
		ups := x.uploaders[a.Host]
		stop := made.Time.Add(r.cfg.UploadWindow)
		looked := 0
		for i := uploadsFrom(ups, made.Time); i < len(ups) && !ups[i].e.Time.After(stop); i++ {
			if looked++; looked > uploadScanCap {
				limit(a.Host, a).uploadCut++
				break
			}
			u := ups[i]
			if !u.names(made) {
				continue
			}
			conn, via, truncated := r.uploadConnection(x, u.e)
			if truncated {
				limit(a.Host, a).connectCut++
			}
			if conn == nil {
				continue
			}
			evs := []*event.Event{a, made, u.e, conn}
			if via != nil {
				evs = append(evs, via)
			}
			if len(reads) > MaxEvents/2 {
				reads = reads[:MaxEvents/2]
			}
			evs = append(evs, reads...)
			f := r.newFinding(Medium, Exfil, "T1560", a.Host,
				fmt.Sprintf("%s packed %d files into %s, and %s then sent it to %s, an outside address %s had not used before", path.Base(a.Exe), len(distinct), made.Path, path.Base(u.e.Exe), conn.DstIP, a.Host), evs)
			f.Confidence = 0.7
			f.Attrs = map[string]string{"archive": made.Path, "dst": conn.DstIP, "files": fmt.Sprint(len(distinct))}
			if u.indirect {
				f.Confidence = 0.6
				f.Attrs["via"] = "interpreter"
			}
			if via != nil {
				f.Attrs["connected_by"] = fmt.Sprint(conn.PID)
			}
			out = append(out, f)
			break
		}
	}
	hosts := make([]string, 0, len(cut))
	for h := range cut {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		l := cut[h]
		f := r.newFinding(Low, Exfil, "T1560", h,
			fmt.Sprintf("archive-and-upload was cut short on %s: %d archiver runs were not checked (the limit is %d a host), and %d searches stopped early (reads %d, uploaders %d, connections %d)",
				h, l.skipped, r.cfg.ArchiveCandidates, l.scanCut+l.uploadCut+l.connectCut, l.scanCut, l.uploadCut, l.connectCut), []*event.Event{l.first})
		f.Confidence = 1
		f.Attrs = map[string]string{"limited": "yes", "archivers_skipped": fmt.Sprint(l.skipped)}
		out = append(out, f)
	}
	return out
}

// uploadConnection finds the outside connection an uploader, or a process it
// started, opened soon after it began. It also says when it stopped looking
// because of a limit.
func (r *run) uploadConnection(x *exfilIndex, u *event.Event) (conn, via *event.Event, truncated bool) {
	pids, execOf := x.family(u)
	end := u.Time.Add(uploadConnect)
	for _, pid := range pids {
		list := x.byProc[procKey{u.Host, pid}]
		scanned := 0
		for i := seekTime(list, u.Time); i < len(list) && !list[i].Time.After(end); i++ {
			if scanned++; scanned > connectScanCap {
				truncated = true
				break
			}
			c := list[i]
			if c.Kind == event.NetConn && c.DstIP != "" && c.Attr("direction") != "in" &&
				!internal(c.DstIP) && r.g.HostOf(c.DstIP) == "" && r.base.dsts[c.Host][c.DstIP] == 0 {
				return c, execOf[pid], truncated
			}
		}
	}
	return nil, nil, truncated
}
