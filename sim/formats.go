package sim

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"path"
	"strings"
	"time"

	"github.com/Vasant18/inquest/graph"
)

// actor is a process: who it runs as and where it came from.
type actor struct {
	host string
	pid  int
	ppid int
	uid  int
	auid int // -1 when the login is not known, as for a daemon
	ses  int
	exe  string
	cwd  string
	// mal marks what the actor does as the attacker's: it lands in the truth.
	mal bool
}

func (a actor) auidText() string {
	if a.auid < 0 {
		return "4294967295"
	}
	return fmt.Sprint(a.auid)
}

func (a actor) sesText() string {
	if a.ses <= 0 {
		return "4294967295"
	}
	return fmt.Sprint(a.ses)
}

func (a actor) tty() string {
	if a.ses <= 0 {
		return "(none)"
	}
	return "pts0"
}

func (g *gen) audit(host string) *file { return g.file(host+"/audit.log", "auditd", host) }
func (g *gen) auth(host string) *file  { return g.file(host+"/auth.log", "authlog", host) }

func stampOf(t time.Time, serial int) string {
	return fmt.Sprintf("msg=audit(%d.%03d:%d):", t.Unix(), t.Nanosecond()/1_000_000, serial)
}

// group writes the records of one audit event and returns the first line.
func (g *gen) group(host string, t time.Time, records ...[2]string) Ref {
	st := stampOf(t, g.ser(host))
	f := g.audit(host)
	var first Ref
	for i, r := range records {
		ref := f.add(t, fmt.Sprintf("type=%s %s %s", r[0], st, r[1]))
		if i == 0 {
			first = ref
		}
	}
	f.add(t, "type=EOE "+st+" ")
	return first
}

func hexUp(s string) string { return strings.ToUpper(hex.EncodeToString([]byte(s))) }

func argText(s string) string {
	if s == "" || strings.ContainsAny(s, " \t\"'\n") {
		return hexUp(s)
	}
	return `"` + s + `"`
}

func (g *gen) syscall(a actor, nr int, a0, a1, a2 string, items int) [2]string {
	return [2]string{"SYSCALL", fmt.Sprintf(`arch=c000003e syscall=%d success=yes exit=0 a0=%s a1=%s a2=%s a3=0 items=%d ppid=%d pid=%d auid=%s uid=%d gid=%d euid=%d suid=%d fsuid=%d egid=%d sgid=%d fsgid=%d tty=%s ses=%s comm="%s" exe="%s" key=(null)`,
		nr, a0, a1, a2, items, a.ppid, a.pid, a.auidText(), a.uid, a.uid, a.uid, a.uid, a.uid, a.uid, a.uid, a.uid, a.tty(), a.sesText(), path.Base(a.exe), a.exe)}
}

func cwdRec(a actor) [2]string {
	c := a.cwd
	if c == "" {
		c = "/"
	}
	return [2]string{"CWD", fmt.Sprintf(`cwd="%s"`, c)}
}

func pathRec(item int, name, typ string) [2]string {
	return [2]string{"PATH", fmt.Sprintf(`item=%d name="%s" inode=%d dev=08:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 nametype=%s`, item, name, 1000+item, typ)}
}

// mark records an attacker action in the truth.
func (g *gen) mark(a actor, t time.Time, ref Ref) {
	if !a.mal {
		return
	}
	g.truth.Malicious = append(g.truth.Malicious, ref)
	if _, ok := g.first[a.host]; !ok || t.Before(g.first[a.host]) {
		g.first[a.host] = t
	}
}

func (g *gen) direct(a actor, node string) {
	if a.mal && !g.touch["d "+node] {
		g.touch["d "+node] = true
		g.truth.Direct = append(g.truth.Direct, node)
	}
}

func (g *gen) exposed(a actor, node string) {
	if a.mal && !g.touch["x "+node] {
		g.touch["x "+node] = true
		g.truth.Exposed = append(g.truth.Exposed, node)
	}
}

// exec starts a program as a child of a, running as the same user.
func (g *gen) exec(t time.Time, a actor, exe string, argv ...string) (actor, Ref) {
	return g.execAs(t, a, a.uid, exe, argv...)
}

// execAs starts a program running as uid.
func (g *gen) execAs(t time.Time, a actor, uid int, exe string, argv ...string) (actor, Ref) {
	child := actor{host: a.host, pid: g.pid(a.host), ppid: a.pid, uid: uid, auid: a.auid, ses: a.ses, exe: exe, cwd: a.cwd, mal: a.mal}
	if len(argv) == 0 {
		argv = []string{path.Base(exe)}
	}
	exec := fmt.Sprintf("argc=%d", len(argv))
	for i, s := range argv {
		exec += fmt.Sprintf(" a%d=%s", i, argText(s))
	}
	ref := g.group(a.host, t, g.syscall(child, 59, "5581aa", "5581bb", "5581cc", 2), [2]string{"EXECVE", exec}, cwdRec(child),
		pathRec(0, exe, "NORMAL"), [2]string{"PROCTITLE", "proctitle=" + hexUp(strings.Join(argv, "\x00"))})
	g.mark(child, t, ref)
	return child, ref
}

// file operations; flags are the open flags in hex.
func (g *gen) openFile(t time.Time, a actor, p, flags string, create bool) Ref {
	recs := []([2]string){g.syscall(a, 257, "ffffff9c", "5581aa", flags, 1), cwdRec(a)}
	if create {
		recs = append(recs, pathRec(0, path.Dir(p), "PARENT"), pathRec(1, p, "CREATE"))
	} else {
		recs = append(recs, pathRec(0, p, "NORMAL"))
	}
	ref := g.group(a.host, t, recs...)
	g.mark(a, t, ref)
	g.direct(a, graph.FileID(a.host, p))
	return ref
}

func (g *gen) read(t time.Time, a actor, p string) Ref   { return g.openFile(t, a, p, "0", false) }
func (g *gen) write(t time.Time, a actor, p string) Ref  { return g.openFile(t, a, p, "241", false) }
func (g *gen) create(t time.Time, a actor, p string) Ref { return g.openFile(t, a, p, "241", true) }

func (g *gen) rename(t time.Time, a actor, from, to string) Ref {
	ref := g.group(a.host, t, g.syscall(a, 82, "5581aa", "5581bb", "0", 4), cwdRec(a),
		pathRec(0, path.Dir(from), "PARENT"), pathRec(1, from, "DELETE"), pathRec(2, path.Dir(to), "PARENT"), pathRec(3, to, "CREATE"))
	g.mark(a, t, ref)
	g.direct(a, graph.FileID(a.host, to))
	return ref
}

func (g *gen) unlink(t time.Time, a actor, p string) Ref {
	ref := g.group(a.host, t, g.syscall(a, 87, "5581aa", "0", "0", 2), cwdRec(a), pathRec(0, path.Dir(p), "PARENT"), pathRec(1, p, "DELETE"))
	g.mark(a, t, ref)
	g.direct(a, graph.FileID(a.host, p))
	return ref
}

func (g *gen) chmod(t time.Time, a actor, p string, mode int) Ref {
	ref := g.group(a.host, t, g.syscall(a, 90, "5581aa", fmt.Sprintf("%x", mode), "0", 1), cwdRec(a), pathRec(0, p, "NORMAL"))
	g.mark(a, t, ref)
	g.direct(a, graph.FileID(a.host, p))
	return ref
}

func (g *gen) connect(t time.Time, a actor, ip string, port int) Ref {
	addr := netip.MustParseAddr(ip).As4()
	saddr := fmt.Sprintf("0200%04X%02X%02X%02X%02X0000000000000000", port, addr[0], addr[1], addr[2], addr[3])
	ref := g.group(a.host, t, g.syscall(a, 42, "3", "7ffd0000", "10", 0), [2]string{"SOCKADDR", "saddr=" + saddr})
	g.mark(a, t, ref)
	g.direct(a, graph.IPID(ip))
	return ref
}

// syslog writes a line to the host's auth log.
func (g *gen) syslog(host string, t time.Time, prog string, pid int, msg string) Ref {
	who := prog
	if pid > 0 {
		who = fmt.Sprintf("%s[%d]", prog, pid)
	}
	return g.auth(host).add(t, fmt.Sprintf("%s %s %s: %s", t.UTC().Format("2006-01-02T15:04:05.000000Z07:00"), host, who, msg))
}

var uids = map[string]int{"root": 0, "alice": 1000, "deploy": 1001, "bob": 1002, "carol": 1003, "www-data": 33}

// login records a successful ssh login: the sshd line, the PAM session line and
// the audit session record. It returns the shell's actor and the line that let
// the user in. mal marks the login as the attacker's.
func (g *gen) login(host string, t time.Time, user, ip string, ses int, key string, mal bool) (actor, Ref) {
	sshd := g.pid(host)
	port := 30000 + g.rng.IntN(30000)
	method := "password"
	extra := ""
	if key != "" {
		method, extra = "publickey", ": RSA SHA256:"+key
	}
	ref := g.syslog(host, t, "sshd", sshd, fmt.Sprintf("Accepted %s for %s from %s port %d ssh2%s", method, user, ip, port, extra))
	g.syslog(host, t.Add(20*time.Millisecond), "sshd", sshd, fmt.Sprintf("pam_unix(sshd:session): session opened for user %s(uid=%d) by (uid=0)", user, uids[user]))
	rec := [2]string{"USER_START", fmt.Sprintf(`pid=%d uid=0 auid=%d ses=%d msg='op=PAM:session_open acct="%s" exe="/usr/sbin/sshd" hostname=%s addr=%s terminal=ssh res=success'`, sshd, uids[user], ses, user, ip, ip)}
	g.group(host, t.Add(40*time.Millisecond), rec)
	sh := actor{host: host, pid: sshd, ppid: 1, uid: uids[user], auid: uids[user], ses: ses, exe: "/usr/sbin/sshd", cwd: "/home/" + user, mal: mal}
	if mal {
		g.truth.Malicious = append(g.truth.Malicious, ref)
		if _, ok := g.first[host]; !ok || t.Before(g.first[host]) {
			g.first[host] = t
		}
	}
	return sh, ref
}

// logout ends a session.
func (g *gen) logout(t time.Time, a actor, user, ip string) {
	g.syslog(a.host, t, "sshd", a.pid, fmt.Sprintf("pam_unix(sshd:session): session closed for user %s(uid=%d)", user, uids[user]))
	g.group(a.host, t, [2]string{"USER_END", fmt.Sprintf(`pid=%d uid=0 auid=%d ses=%d msg='op=PAM:session_close acct="%s" exe="/usr/sbin/sshd" hostname=%s addr=%s terminal=ssh res=success'`, a.pid, a.auid, a.ses, user, ip, ip)})
}

// failedLogin is one wrong guess.
func (g *gen) failedLogin(host string, t time.Time, user, ip string, invalid, mal bool) Ref {
	who := user
	if invalid {
		who = "invalid user " + user
	}
	ref := g.syslog(host, t, "sshd", g.pid(host), fmt.Sprintf("Failed password for %s from %s port %d ssh2", who, ip, 30000+g.rng.IntN(30000)))
	if mal {
		g.truth.Malicious = append(g.truth.Malicious, ref)
		if _, ok := g.first[host]; !ok || t.Before(g.first[host]) {
			g.first[host] = t
		}
	}
	return ref
}

// sudo writes sudo's own log line.
func (g *gen) sudo(host string, t time.Time, user, as, cmd string, mal bool) Ref {
	ref := g.syslog(host, t, "sudo", 0, fmt.Sprintf("%s : TTY=pts/0 ; PWD=/home/%s ; USER=%s ; COMMAND=%s", user, user, as, cmd))
	if mal {
		g.truth.Malicious = append(g.truth.Malicious, ref)
	}
	return ref
}

// conn writes one Zeek connection record.
func (g *gen) conn(t time.Time, from string, fromPort int, to string, toPort int, proto string, out, in int64) Ref {
	f := g.file("zeek/conn.log", "zeek", "")
	return f.add(t, fmt.Sprintf(`{"ts":%d.%06d,"uid":"C%x","id.orig_h":"%s","id.orig_p":%d,"id.resp_h":"%s","id.resp_p":%d,"proto":"%s","orig_bytes":%d,"resp_bytes":%d}`,
		t.Unix(), t.Nanosecond()/1000, g.rng.Uint32(), from, fromPort, to, toPort, proto, out, in))
}

func (g *gen) host(h string) string { return Hosts[h][0] }
