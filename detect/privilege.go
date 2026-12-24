package detect

import (
	"fmt"
	"strings"

	"github.com/Vasant18/inquest/event"
)

// setuidKnown are programs that legitimately run with root's effective user
// for someone else.
var setuidKnown = map[string]bool{
	"sudo": true, "su": true, "passwd": true, "chsh": true, "chfn": true, "mount": true, "umount": true,
	"ping": true, "ping6": true, "newgrp": true, "gpasswd": true, "fusermount": true, "fusermount3": true,
	"crontab": true, "at": true, "unix_chkpwd": true, "ssh-keysign": true, "dbus-daemon-launch-helper": true,
	"Xorg.wrap": true, "expiry": true, "chage": true, "write": true, "wall": true, "sg": true, "pam_timestamp_check": true,
}

// privilegeEscalation: a user who never used sudo before uses it, or a
// program runs as root for a user without being one that is meant to.
func (r *run) privilegeEscalation() []Finding {
	type k struct{ host, user string }
	first := map[k][]*event.Event{}
	for _, e := range r.ofKind(event.Sudo, event.PrivChange) {
		if e.Attr("ambiguous") == "yes" || e.Outcome == "failure" {
			continue
		}
		u := r.login(e)
		if u == "" || r.base.sudoers[key(e.Host, u)] {
			continue
		}
		first[k{e.Host, u}] = append(first[k{e.Host, u}], e)
	}
	var out []Finding
	for _, g := range sortedGroups(first, func(a, b k) int { return strings.Compare(a.host+"\x00"+a.user, b.host+"\x00"+b.user) }) {
		sev := Medium
		what := g.evs[0].Cmd
		if prog := baseName(firstWordOf(what)); shells[prog] || prog == "su" {
			sev = High
		}
		f := r.newFinding(sev, Privilege, "T1548.003", g.key.host,
			fmt.Sprintf("%s used sudo or su on %s for the first time: %s", q(g.key.user), g.key.host, q(what)), g.evs)
		f.Confidence = 0.6
		f.Attrs = map[string]string{"user": g.key.user}
		out = append(out, f)
	}
	setuid := map[k][]*event.Event{}
	for _, e := range r.ofKind(event.Exec) {
		if e.Attr("euid") != "0" || e.UID == "" || e.UID == "0" || setuidKnown[trustedName(e)] {
			continue
		}
		setuid[k{e.Host, r.g.Names.Name(e.Host, e.UID)}] = append(setuid[k{e.Host, r.g.Names.Name(e.Host, e.UID)}], e)
	}
	for _, g := range sortedGroups(setuid, func(a, b k) int { return strings.Compare(a.host+"\x00"+a.user, b.host+"\x00"+b.user) }) {
		f := r.newFinding(High, Privilege, "T1548.001", g.key.host,
			fmt.Sprintf("%s ran as root on %s without sudo or a setuid program meant for it: %s", q(g.key.user), g.key.host, q(g.evs[0].Exe)), g.evs)
		f.Attrs = map[string]string{"user": g.key.user}
		out = append(out, f)
	}
	return out
}

func firstWordOf(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i]
	}
	return s
}
