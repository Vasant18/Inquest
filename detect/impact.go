package detect

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Vasant18/inquest/event"
)

var (
	// A ransom note names decryption or recovery of "your files". A bare README or HELP file is far too common to count.
	ransomNote = regexp.MustCompile(`(?i)(decrypt|ransom|your[_ -]?files|how[_ -]?to[_ -]?(restore|recover)|(restore|recover)[_ -]?(my|your)?[_ -]?files)[^/]*\.(txt|html?|hta|md|rtf)$`)
	ransomExts = map[string]bool{".locked": true, ".enc": true, ".encrypted": true, ".crypt": true, ".crypted": true, ".lockbit": true, ".ryk": true, ".crypto": true, ".cry": true}
	// A temporary name that becomes the real one, or a rotation, is not an encryption.
	tempExts    = map[string]bool{".tmp": true, ".temp": true, ".part": true, ".partial": true, ".swp": true, ".new": true, ".download": true, ".crdownload": true, ".dpkg-new": true}
	benignAdded = map[string]bool{".gz": true, ".bz2": true, ".xz": true, ".zst": true, ".bak": true, ".old": true, ".orig": true, ".save": true, ".dpkg-old": true, ".rpmsave": true, ".swp": true, ".tmp": true}
	numericExt  = regexp.MustCompile(`^\.\d+$`)
)

func extOf(name string) string {
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		return name[i:]
	}
	return ""
}

// renamedToNew reports whether a rename gives a file a new extension, or
// appends one, in the way encrypting ransomware does.
func renamedToNew(e *event.Event) bool {
	if e.Kind != event.FileRename || e.NewPath == e.Path {
		return false
	}
	o, n := baseName(e.Path), baseName(e.NewPath)
	if ransomExts[strings.ToLower(extOf(n))] {
		return true
	}
	if len(n) > len(o) && strings.HasPrefix(n, o) {
		suf := n[len(o):]
		return !benignAdded[suf] && !numericExt.MatchString(suf)
	}
	oe, ne := extOf(o), extOf(n)
	if strings.TrimSuffix(o, oe) == strings.TrimSuffix(n, ne) && oe != ne {
		return !tempExts[oe] && !(numericExt.MatchString(oe) && numericExt.MatchString(ne))
	}
	return false
}

// massFileChange: one program changes very many files in a short time, and
// they are renamed to new extensions, or a ransom note is left, or they are
// nearly all deleted.
func (r *run) massFileChange() []Finding {
	type op struct {
		e                  *event.Event
		renamed, note, del bool
	}
	actors := map[string][]op{}
	var order []string
	for _, e := range r.ofKind(event.FileWrite, event.FileCreate, event.FileRename, event.FileDelete) {
		if loggers[trustedName(e)] || managers[trustedName(e)] {
			continue
		}
		// One program, however many processes it starts, is one actor.
		id := e.Host + "\x00" + r.who(e) + "\x00" + e.Exe
		if e.Exe == "" {
			if id = r.procNode(e); id == "" {
				id = e.Host + "\x00" + r.who(e)
			}
		}
		if _, seen := actors[id]; !seen {
			order = append(order, id)
		}
		actors[id] = append(actors[id], op{e, renamedToNew(e), e.Kind == event.FileCreate && ransomNote.MatchString(baseName(e.Path)), e.Kind == event.FileDelete})
	}
	var out []Finding
	for _, id := range order {
		ops := actors[id]
		var renamed, notes, deletes int
		lo := 0
		type burst struct{ first, last int }
		var runs []burst
		for hi := range ops {
			if ops[hi].renamed {
				renamed++
			}
			if ops[hi].note {
				notes++
			}
			if ops[hi].del {
				deletes++
			}
			for ops[hi].e.Time.Sub(ops[lo].e.Time) > r.cfg.MassWindow {
				if ops[lo].renamed {
					renamed--
				}
				if ops[lo].note {
					notes--
				}
				if ops[lo].del {
					deletes--
				}
				lo++
			}
			total := hi - lo + 1
			hit := total >= r.cfg.MassFiles && (renamed >= r.cfg.MassRenames || notes >= 1 || (deletes >= r.cfg.MassDeletes && deletes*10 >= total*9))
			if !hit {
				continue
			}
			if n := len(runs); n > 0 && runs[n-1].last == hi-1 {
				runs[n-1].last = hi
				runs[n-1].first = min(runs[n-1].first, lo)
			} else {
				runs = append(runs, burst{lo, hi})
			}
		}
		// Counts over any run come from running totals, and no more than
		// maxMassRuns runs are written up, so overlapping runs cannot multiply the work.
		sum := make([][3]int, len(ops)+1)
		for i, o := range ops {
			sum[i+1] = sum[i]
			if o.renamed {
				sum[i+1][0]++
			}
			if o.note {
				sum[i+1][1]++
			}
			if o.del {
				sum[i+1][2]++
			}
		}
		dropped := 0
		if len(runs) > maxMassRuns {
			dropped, runs = len(runs)-maxMassRuns, runs[:maxMassRuns]
		}
		for _, rn := range runs {
			n := rn.last - rn.first + 1
			ren, note, del := sum[rn.last+1][0]-sum[rn.first][0], sum[rn.last+1][1]-sum[rn.first][1], sum[rn.last+1][2]-sum[rn.first][2]
			var es []*event.Event
			for _, o := range ops[rn.first : rn.last+1] {
				es = append(es, o.e)
			}
			first, last := es[0], es[len(es)-1]
			sev, tech, what := Critical, "T1486", fmt.Sprintf("%d renamed to new extensions, %d ransom notes", ren, note)
			if ren < r.cfg.MassRenames && note == 0 {
				sev, tech, what = High, "T1485", fmt.Sprintf("%d deleted", del)
			}
			actor := baseName(first.Exe)
			if actor == "" {
				actor = r.who(first)
			}
			f := r.newFinding(sev, Impact, tech, first.Host,
				fmt.Sprintf("%s changed %s on %s in %s (%s)", q(actor), plural(n, "file"), first.Host, last.Time.Sub(first.Time).Round(time.Second), what), es)
			f.Count = n
			f.Attrs = map[string]string{"renamed": fmt.Sprint(ren), "notes": fmt.Sprint(note), "deleted": fmt.Sprint(del)}
			out = append(out, f)
		}
		if dropped > 0 {
			f := r.newFinding(Low, Impact, "T1486", ops[0].e.Host,
				fmt.Sprintf("mass-file-change was cut short for one program on %s: %d further bursts of changes were not reported (the limit is %d a program)", ops[0].e.Host, dropped, maxMassRuns),
				[]*event.Event{ops[runs[len(runs)-1].last].e})
			f.Confidence = 1
			f.Attrs = map[string]string{"limited": "yes", "bursts_skipped": fmt.Sprint(dropped)}
			out = append(out, f)
		}
	}
	return out
}

// maxMassRuns is how many bursts of changes one program is reported for.
const maxMassRuns = 200

// backupVerdict: the backup system marked snapshots suspect or infected.
func (r *run) backupVerdict() []Finding {
	byHost := map[string][]*event.Event{}
	infected := map[string]bool{}
	for _, e := range r.ofKind(event.BackupSnapshot) {
		v := e.Attr("verdict")
		if v != "suspect" && v != "infected" {
			continue
		}
		byHost[e.Host] = append(byHost[e.Host], e)
		if v == "infected" {
			infected[e.Host] = true
		}
	}
	var out []Finding
	for _, host := range sortedKeys(byHost) {
		es := byHost[host]
		sev := Medium
		if infected[host] {
			sev = High
		}
		f := r.newFinding(sev, Impact, "T1486", host,
			fmt.Sprintf("%s of %s marked %s by the backup system, the first %s", plural(len(es), "snapshot"), host, es[0].Attr("verdict"), es[0].Time.Format("2006-01-02 15:04")), es)
		f.Attrs = map[string]string{"first_snapshot": es[0].Attr("id")}
		out = append(out, f)
	}
	return out
}
