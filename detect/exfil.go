package detect

import (
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/Vasant18/inquest/event"
)

var archivers = map[string]bool{"tar": true, "zip": true, "7z": true, "7za": true, "7zr": true, "rar": true, "bsdtar": true, "zstd": true, "pigz": true}

var uploaders = map[string]bool{"curl": true, "wget": true, "scp": true, "sftp": true, "rclone": true, "ftp": true, "lftp": true, "nc": true, "ncat": true,
	"netcat": true, "aws": true, "gsutil": true, "azcopy": true, "s3cmd": true, "rsync": true}

// archiveWindow is how long an archiver may take to read its files.
const archiveWindow = 10 * time.Minute

// uploadConnect is how soon after an upload tool starts it must open its connection.
const uploadConnect = 5 * time.Minute

type procKey struct {
	host string
	pid  int
}

// archiveAndUpload: a program packs many files into one archive, and soon
// after a file transfer tool whose command line names that archive connects
// to an outside address the host had not used before. This is how data leaves
// when nothing malicious runs: the programs are ordinary, the sequence is not.
func (r *run) archiveAndUpload() []Finding {
	byProc := map[procKey][]*event.Event{}
	var execs []*event.Event
	r.each(func(e *event.Event) {
		switch e.Kind {
		case event.Exec:
			execs = append(execs, e)
		case event.FileRead, event.FileWrite, event.FileCreate, event.NetConn:
			if e.PID > 0 {
				byProc[procKey{e.Host, e.PID}] = append(byProc[procKey{e.Host, e.PID}], e)
			}
		}
	})
	var out []Finding
	for _, a := range execs {
		if !archivers[path.Base(a.Exe)] || a.PID <= 0 {
			continue
		}
		var reads []*event.Event
		distinct := map[string]bool{}
		var made *event.Event
		for _, f := range byProc[procKey{a.Host, a.PID}] {
			if f.Time.Before(a.Time) || f.Time.Sub(a.Time) > archiveWindow {
				continue
			}
			switch f.Kind {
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
		for _, u := range execs {
			if u.Host != a.Host || u.Time.Before(made.Time) || u.Time.Sub(made.Time) > r.cfg.UploadWindow || !uploaders[path.Base(u.Exe)] || !strings.Contains(u.Cmd, made.Path) {
				continue
			}
			var conn *event.Event
			for _, c := range byProc[procKey{u.Host, u.PID}] {
				if c.Kind == event.NetConn && !c.Time.Before(u.Time) && c.Time.Sub(u.Time) <= uploadConnect && c.DstIP != "" && c.Attr("direction") != "in" &&
					!internal(c.DstIP) && r.g.HostOf(c.DstIP) == "" && r.base.dsts[c.Host][c.DstIP] == 0 {
					conn = c
					break
				}
			}
			if conn == nil {
				continue
			}
			evs := []*event.Event{a, made, u, conn}
			if len(reads) > MaxEvents/2 {
				reads = reads[:MaxEvents/2]
			}
			evs = append(evs, reads...)
			f := r.newFinding(Medium, Exfil, "T1560", a.Host,
				fmt.Sprintf("%s packed %d files into %s, and %s then sent it to %s, an outside address %s had not used before", path.Base(a.Exe), len(distinct), made.Path, path.Base(u.Exe), conn.DstIP, a.Host), evs)
			f.Confidence = 0.7
			f.Attrs = map[string]string{"archive": made.Path, "dst": conn.DstIP, "files": fmt.Sprint(len(distinct))}
			out = append(out, f)
			break
		}
	}
	return out
}
