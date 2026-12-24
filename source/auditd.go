package source

import (
	"container/list"
	"io"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/inquest/event"
)

type auditd struct{}

func (auditd) Name() string { return "auditd" }

const (
	maxKV      = 256
	maxCmd     = 64 << 10
	maxOpenSet = 2000
	unsetID    = "4294967295"
)

// kvv is a value read from a record, and whether it was quoted. An unquoted
// value of hex digits in a text field is the audit system's way of writing
// text that has spaces or unprintable bytes.
type kvv struct {
	v      string
	quoted bool
}

func parseKV(s string) map[string]kvv {
	m := map[string]kvv{}
	i := 0
	for i < len(s) && len(m) < maxKV {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		j := i
		for j < len(s) && s[j] != '=' && s[j] != ' ' {
			j++
		}
		if j >= len(s) || s[j] != '=' {
			if j == i {
				j++
			}
			i = j
			continue
		}
		key := s[i:j]
		j++
		var v string
		quoted := false
		if j < len(s) && (s[j] == '"' || s[j] == '\'') {
			q := s[j]
			quoted = true
			if k := strings.IndexByte(s[j+1:], q); k < 0 {
				v, i = s[j+1:], len(s)
			} else {
				v, i = s[j+1:j+1+k], j+k+2
			}
		} else {
			k := j
			for k < len(s) && s[k] != ' ' {
				k++
			}
			// The audit system writes some operations as unquoted phrases ("op=adding user").
			if key == "op" {
				for k < len(s) {
					w := k + 1
					for w < len(s) && s[w] != ' ' {
						w++
					}
					if k+1 >= len(s) || strings.IndexByte(s[k+1:w], '=') >= 0 {
						break
					}
					k = w
				}
			}
			v, i = s[j:k], k
		}
		if _, dup := m[key]; !dup {
			m[key] = kvv{v, quoted}
		}
	}
	return m
}

func isUpperHex(s string) bool {
	if len(s) < 2 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// text returns a record's text field, decoding the unquoted hex form.
func text(m map[string]kvv, key string) string {
	v, ok := m[key]
	if !ok || v.v == "(null)" {
		return ""
	}
	if !v.quoted && isUpperHex(v.v) {
		if b, ok := unhex(v.v, maxCmd); ok {
			return clip(strings.ToValidUTF8(string(b), "?"))
		}
	}
	return clip(v.v)
}

func plain(m map[string]kvv, key string) string { return m[key].v }

type arec struct {
	typ      string
	line     int
	raw      string
	t        time.Time
	outer    map[string]kvv
	inner    map[string]kvv
	enriched map[string]kvv
	node     string
}

// parseRecord reads one audit line: [node=H ]type=T msg=audit(secs.ms:serial): key=value ...
func parseRecord(line string) (r arec, key string, ok bool) {
	body := line
	if i := strings.IndexByte(body, 0x1d); i >= 0 {
		r.enriched = parseKV(body[i+1:])
		body = body[:i]
	}
	if strings.HasPrefix(body, "node=") {
		node, rest, found := strings.Cut(body[5:], " ")
		if !found {
			return r, "", false
		}
		r.node, body = node, rest
	}
	rest, found := strings.CutPrefix(body, "type=")
	if !found {
		return r, "", false
	}
	typ, rest, found := strings.Cut(rest, " ")
	rest, found2 := strings.CutPrefix(rest, "msg=audit(")
	if !found || !found2 {
		return r, "", false
	}
	stamp, rest, found := strings.Cut(rest, "):")
	if !found {
		return r, "", false
	}
	secs, serial, found := strings.Cut(stamp, ":")
	if !found {
		return r, "", false
	}
	t, ok := epoch(secs)
	if !ok {
		return r, "", false
	}
	r.typ, r.t = typ, t
	r.outer = parseKV(strings.TrimSpace(rest))
	if m, ok := r.outer["msg"]; ok {
		r.inner = parseKV(m.v)
	}
	return r, r.node + "|" + secs + ":" + serial, true
}

type group struct {
	recs []arec
}

var syscalls = map[string]map[string]string{
	"c000003e": {"2": "open", "42": "connect", "59": "execve", "76": "truncate", "77": "ftruncate", "82": "rename",
		"84": "rmdir", "85": "creat", "87": "unlink", "90": "chmod", "91": "fchmod", "257": "openat", "263": "unlinkat",
		"264": "renameat", "268": "fchmodat", "316": "renameat2", "322": "execveat", "452": "fchmodat2"},
	"c00000b7": {"35": "unlinkat", "38": "renameat", "45": "truncate", "46": "ftruncate", "52": "fchmod", "53": "fchmodat",
		"56": "openat", "203": "connect", "221": "execve", "276": "renameat2", "281": "execveat", "452": "fchmodat2"},
}

func syscallName(r arec) string {
	n := plain(r.outer, "syscall")
	if n == "" {
		return ""
	}
	if _, err := strconv.Atoi(n); err != nil {
		return n
	}
	return syscalls[strings.ToLower(plain(r.outer, "arch"))][n]
}

func hexNum(s string) uint64 {
	n, err := strconv.ParseUint(s, 16, 64)
	if err != nil {
		return 0
	}
	return n
}

func nonUnset(s string) string {
	if s == unsetID || s == "-1" || s == "(none)" {
		return ""
	}
	return s
}

// build makes the event a group describes, or false when it is not one an
// investigation uses.
func (g *group) build() (event.Event, bool) {
	var sys *arec
	for i := range g.recs {
		if g.recs[i].typ == "SYSCALL" {
			sys = &g.recs[i]
			break
		}
	}
	var e event.Event
	var ok bool
	if sys != nil {
		e, ok = g.buildSyscall(sys)
	} else {
		for i := range g.recs {
			if e, ok = buildOther(&g.recs[i]); ok {
				break
			}
		}
	}
	if !ok {
		return event.Event{}, false
	}
	first := g.recs[0]
	e.Time = first.t
	if e.Host == "" {
		e.Host = clip(first.node)
	}
	return e, true
}

func (g *group) find(typ string) *arec {
	for i := range g.recs {
		if g.recs[i].typ == typ {
			return &g.recs[i]
		}
	}
	return nil
}

func (g *group) buildSyscall(sys *arec) (event.Event, bool) {
	name := syscallName(*sys)
	e := event.Event{
		PID: atoi(plain(sys.outer, "pid")), PPID: atoi(plain(sys.outer, "ppid")),
		UID: plain(sys.outer, "uid"), AUID: nonUnset(plain(sys.outer, "auid")),
		Exe: text(sys.outer, "exe"),
	}
	switch plain(sys.outer, "success") {
	case "yes":
		e.Outcome = "success"
	case "no":
		e.Outcome = "failure"
	}
	e.SetAttr("comm", text(sys.outer, "comm"))
	e.SetAttr("ses", nonUnset(plain(sys.outer, "ses")))
	e.SetAttr("euid", plain(sys.outer, "euid"))
	e.SetAttr("tty", nonUnset(plain(sys.outer, "tty")))
	e.SetAttr("key", text(sys.outer, "key"))
	if en := sys.enriched; en != nil {
		if v := text(en, "AUID"); v != "" && v != "unset" {
			e.AUID = v
		}
		if v := text(en, "EUID"); v != "" {
			e.User = v
		} else if v := text(en, "UID"); v != "" {
			e.User = v
		}
	}
	cwd := ""
	if c := g.find("CWD"); c != nil {
		cwd = text(c.outer, "cwd")
	}
	paths, parents := g.paths()
	// pathOf resolves a name the way the call did, and marks one it cannot make absolute.
	pathOf := func(rec pathRec, dirfd string, usesFD bool, parent int) string {
		byFD := usesFD && !isFDCWD(dirfd)
		p := ""
		if parent < len(parents) {
			p = parents[parent]
		}
		abs, ok := resolve(rec.name, cwd, byFD, p)
		if !ok {
			e.SetAttr("path_unresolved", "yes")
			if byFD {
				e.SetAttr("path_relative_to_fd", "yes")
			}
		}
		return abs
	}
	a0, a2 := plain(sys.outer, "a0"), plain(sys.outer, "a2")
	switch name {
	case "execve", "execveat":
		e.Kind = event.Exec
		e.Cmd = g.command()
		e.SetAttr("cwd", cwd)
		return e, true
	case "open", "openat", "creat", "truncate", "ftruncate":
		rec, ok := firstPath(paths, "CREATE", "NORMAL", "UNKNOWN")
		if !ok {
			return event.Event{}, false
		}
		e.Path = pathOf(rec, a0, name == "openat", 0)
		var flags uint64
		switch name {
		case "openat":
			flags = hexNum(a2)
		case "open":
			flags = hexNum(plain(sys.outer, "a1"))
		}
		write := flags&3 != 0 || flags&0x200 != 0 || flags&0x400 != 0
		switch {
		case name == "creat" || rec.typ == "CREATE":
			e.Kind = event.FileCreate
		case name == "truncate" || name == "ftruncate" || write:
			e.Kind = event.FileWrite
		default:
			e.Kind = event.FileRead
		}
		return e, true
	case "unlink", "unlinkat", "rmdir":
		rec, ok := firstPath(paths, "DELETE")
		if !ok {
			return event.Event{}, false
		}
		e.Kind, e.Path = event.FileDelete, pathOf(rec, a0, name == "unlinkat", 0)
		return e, true
	case "rename", "renameat", "renameat2":
		oldRec, ok1 := firstPath(paths, "DELETE")
		newRec, ok2 := lastPath(paths, "CREATE")
		if !ok1 || !ok2 {
			return event.Event{}, false
		}
		at := name != "rename"
		e.Kind = event.FileRename
		e.Path = pathOf(oldRec, a0, at, 0)
		e.NewPath = pathOf(newRec, a2, at, 1)
		return e, true
	case "chmod", "fchmod", "fchmodat", "fchmodat2":
		rec, ok := firstPath(paths, "NORMAL", "UNKNOWN", "CREATE")
		if !ok {
			return event.Event{}, false
		}
		arg := "a1"
		if name == "fchmodat" || name == "fchmodat2" {
			arg = "a2"
		}
		e.Kind, e.Path = event.FileChmod, pathOf(rec, a0, arg == "a2", 0)
		e.SetAttr("mode", "0"+strconv.FormatUint(hexNum(plain(sys.outer, arg))&0o7777, 8))
		return e, true
	case "connect":
		sa := g.find("SOCKADDR")
		if sa == nil {
			return event.Event{}, false
		}
		ip, prt, ok := decodeSockaddr(plain(sa.outer, "saddr"))
		if !ok {
			return event.Event{}, false
		}
		e.Kind, e.DstIP, e.DstPort = event.NetConn, ip, prt
		return e, true
	}
	return event.Event{}, false
}

// command is the command line a process was started with: the EXECVE
// arguments when the log has them, else the (possibly cut) PROCTITLE.
func (g *group) command() string {
	if x := g.find("EXECVE"); x != nil {
		var parts []string
		total := 0
		for i := 0; i < atoi(plain(x.outer, "argc")); i++ {
			if _, ok := x.outer["a"+strconv.Itoa(i)]; !ok {
				break
			}
			a := text(x.outer, "a"+strconv.Itoa(i))
			if strings.ContainsAny(a, " \t\"'") {
				a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
			}
			parts = append(parts, a)
			if total += len(a) + 1; total > maxCmd {
				break
			}
		}
		if len(parts) > 0 {
			return clip(strings.Join(parts, " "))
		}
	}
	if p := g.find("PROCTITLE"); p != nil {
		v := p.outer["proctitle"]
		if !v.quoted {
			if b, ok := unhex(v.v, maxCmd); ok {
				return clip(strings.ToValidUTF8(strings.ReplaceAll(string(b), "\x00", " "), "?"))
			}
		}
		return clip(v.v)
	}
	return ""
}

type pathRec struct{ name, typ string }

// paths lists the PATH records in order, and separately the names of the
// PARENT ones, which stand for the directories the names were looked up in.
func (g *group) paths() (all []pathRec, parents []string) {
	for i := range g.recs {
		r := &g.recs[i]
		if r.typ != "PATH" {
			continue
		}
		rec := pathRec{text(r.outer, "name"), plain(r.outer, "nametype")}
		if rec.typ == "PARENT" {
			parents = append(parents, rec.name)
			continue
		}
		all = append(all, rec)
	}
	return all, parents
}

func firstPath(ps []pathRec, types ...string) (pathRec, bool) {
	for _, p := range ps {
		if contains(types, p.typ) && p.name != "" {
			return p, true
		}
	}
	return pathRec{}, false
}

func lastPath(ps []pathRec, typ string) (pathRec, bool) {
	for i := len(ps) - 1; i >= 0; i-- {
		if ps[i].typ == typ && ps[i].name != "" {
			return ps[i], true
		}
	}
	return pathRec{}, false
}

// isFDCWD reports whether a directory descriptor argument is AT_FDCWD, which
// the audit log prints as a 32- or 64-bit -100.
func isFDCWD(arg string) bool {
	n := hexNum(arg)
	return n == 0xffffff9c || n == 0xffffffffffffff9c
}

// resolve makes name absolute and clean: against the working directory for
// calls that use it, and for a call relative to some other directory
// descriptor against the PARENT record's name, if that is absolute. The
// working directory is not the descriptor's directory, so with neither the
// name is returned as it was and ok is false.
func resolve(name, cwd string, byFD bool, parent string) (abs string, ok bool) {
	if strings.HasPrefix(name, "/") {
		return path.Clean(name), true
	}
	base := cwd
	if byFD {
		base = ""
		if strings.HasPrefix(parent, "/") {
			base = parent
		}
	}
	if base == "" {
		return name, false
	}
	return path.Join(base, name), true
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// decodeSockaddr reads the hex form of struct sockaddr_in and sockaddr_in6.
func decodeSockaddr(h string) (ip string, prt int, ok bool) {
	b, ok := unhex(strings.ToUpper(h), 128)
	if !ok || len(b) < 8 {
		return "", 0, false
	}
	switch uint16(b[0]) | uint16(b[1])<<8 {
	case 2:
		a, _ := netip.AddrFromSlice(b[4:8])
		return a.String(), int(b[2])<<8 | int(b[3]), true
	case 10:
		if len(b) < 24 {
			return "", 0, false
		}
		a, _ := netip.AddrFromSlice(b[8:24])
		return a.Unmap().String(), int(b[2])<<8 | int(b[3]), true
	}
	return "", 0, false
}

var loggingUnits = map[string]bool{"auditd": true, "rsyslog": true, "syslog-ng": true, "systemd-journald": true, "journald": true}

// buildOther reads records that are not syscalls: logins, sudo, accounts,
// audit configuration and services.
func buildOther(r *arec) (event.Event, bool) {
	e := event.Event{
		PID: atoi(plain(r.outer, "pid")), UID: plain(r.outer, "uid"), AUID: nonUnset(plain(r.outer, "auid")),
	}
	e.SetAttr("ses", nonUnset(plain(r.outer, "ses")))
	in := r.inner
	res := plain(in, "res")
	switch res {
	case "success":
		e.Outcome = "success"
	case "failed":
		e.Outcome = "failure"
	}
	exe := text(in, "exe")
	e.Exe = exe
	switch r.typ {
	case "USER_AUTH", "USER_START", "USER_END":
		op := plain(in, "op")
		e.User = text(in, "acct")
		// uid in these records is the calling process's (sshd runs as root), not the user's.
		e.SetAttr("caller_uid", e.UID)
		e.UID = ""
		if a := canonIP(plain(in, "addr")); a != "" {
			e.SrcIP = a
		} else if h := plain(in, "hostname"); h != "" && h != "?" && h != "?)" {
			e.SetAttr("src_host", clip(h))
		}
		e.SetAttr("service", base(exe))
		e.SetAttr("terminal", plain(in, "terminal"))
		switch {
		case r.typ == "USER_AUTH" && strings.HasPrefix(op, "PAM:authentication"):
			if res == "success" {
				e.Kind = event.AuthOK
			} else {
				e.Kind = event.AuthFail
			}
		case r.typ == "USER_START" && strings.HasPrefix(op, "PAM:session_open"):
			e.Kind = event.SessionOpen
		case r.typ == "USER_END" && strings.HasPrefix(op, "PAM:session_close"):
			e.Kind = event.SessionClose
		default:
			return event.Event{}, false
		}
		return e, true
	case "USER_CMD":
		e.Kind = event.Sudo
		e.Cmd = text(in, "cmd")
		e.Exe = firstWord(e.Cmd)
		e.SetAttr("service", "sudo")
		e.SetAttr("cwd", text(in, "cwd"))
		e.SetAttr("tty", plain(in, "terminal"))
		return e, true
	case "ADD_USER":
		op := plain(in, "op")
		if !strings.HasPrefix(op, "adding user") && !strings.HasPrefix(op, "adding home") {
			return event.Event{}, false
		}
		e.User = text(in, "acct")
		if id := plain(in, "id"); id != "" {
			e.UID = id
		}
		if strings.HasPrefix(op, "adding user to") {
			e.Kind = event.AccountModify
			e.SetAttr("action", "add-to-group")
			e.SetAttr("group", text(in, "grp"))
			return e, true
		}
		if e.User == "" && e.UID == "" {
			return event.Event{}, false
		}
		e.Kind = event.AccountCreate
		return e, true
	case "USER_MGMT", "DEL_USER", "USER_CHAUTHTOK":
		e.Kind = event.AccountModify
		e.User = text(in, "acct")
		if e.User == "" {
			e.User = plain(in, "id")
		}
		e.SetAttr("action", plain(in, "op"))
		if r.typ == "DEL_USER" {
			e.SetAttr("action", "delete")
		}
		return e, true
	case "CONFIG_CHANGE":
		switch {
		case plain(r.outer, "audit_enabled") == "0":
			e.Kind = event.LogTamper
			e.SetAttr("what", "auditing disabled")
		case strings.Contains(plain(r.outer, "op"), "remove"):
			e.Kind = event.LogTamper
			e.SetAttr("what", "audit rule removed")
		default:
			return event.Event{}, false
		}
		return e, true
	case "SERVICE_START", "SERVICE_STOP":
		unit := strings.TrimSuffix(text(in, "unit"), ".service")
		if unit == "" {
			return event.Event{}, false
		}
		e.Kind = event.ServiceChange
		e.SetAttr("unit", unit)
		if r.typ == "SERVICE_START" {
			e.SetAttr("action", "started")
		} else {
			e.SetAttr("action", "stopped")
			if loggingUnits[unit] {
				e.Kind = event.LogTamper
				e.SetAttr("what", "logging service stopped")
			}
		}
		return e, true
	}
	return event.Event{}, false
}

// Parse reads /var/log/audit/audit.log, including the enriched form and
// lines written by a remote logger with a node= prefix.
func (auditd) Parse(r io.Reader, m Meta, emit Emit) (Stats, error) {
	var st Stats
	// Records of one event arrive together, ending with an EOE record; an
	// event that never gets one is flushed when too many are waiting, or at the end.
	waiting := map[string]*list.Element{}
	queue := list.New()
	type entry struct {
		key string
		g   *group
	}
	flush := func(el *list.Element) error {
		en := queue.Remove(el).(*entry)
		delete(waiting, en.key)
		g := en.g
		e, ok := g.build()
		if !ok {
			st.Ignored += len(g.recs)
			return nil
		}
		raws := make([]string, len(g.recs))
		for i, rec := range g.recs {
			raws[i] = rec.raw
		}
		raw := strings.Join(raws, "\n")
		if len(raw) > maxRaw {
			raw = event.Cut(raw, maxRaw)
		}
		m.Stamp(&e, g.recs[0].line, 0, raw)
		st.Events++
		return emit(e)
	}
	err := lines(r, func(n int, line string, tooLong bool) error {
		if strings.TrimSpace(line) == "" {
			return nil
		}
		st.Lines++
		if tooLong {
			st.TooLong++
			st.skip(n, "line longer than the limit")
			return nil
		}
		rec, key, ok := parseRecord(line)
		if !ok {
			st.skip(n, "not an audit record: "+line)
			return nil
		}
		rec.line, rec.raw = n, line
		el, found := waiting[key]
		if rec.typ == "EOE" {
			if !found {
				st.Ignored++
				return nil
			}
			return flush(el)
		}
		if !found {
			el = queue.PushBack(&entry{key, &group{}})
			waiting[key] = el
		}
		g := el.Value.(*entry).g
		g.recs = append(g.recs, rec)
		for len(waiting) > maxOpenSet {
			if err := flush(queue.Front()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return st, err
	}
	for queue.Len() > 0 {
		if err := flush(queue.Front()); err != nil {
			return st, err
		}
	}
	return st, nil
}

func init() {
	Register(auditd{})
	detectors = append(detectors, func(first, head []byte) string {
		s := string(first)
		if (strings.HasPrefix(s, "type=") || strings.HasPrefix(s, "node=")) && strings.Contains(s, "msg=audit(") {
			return "auditd"
		}
		return ""
	})
}
