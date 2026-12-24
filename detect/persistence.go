package detect

import (
	"fmt"
	"strings"

	"github.com/Vasant18/inquest/event"
)

// A persistence place: where a program can be made to run again.
type place struct {
	name      string
	technique string
	set       pathSet
}

var persistPlaces = []place{
	{"cron", "T1053.003", paths("/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*", "/var/spool/cron/**")},
	{"systemd unit", "T1543.002", paths("/etc/systemd/system/**", "/usr/lib/systemd/system/*", "/lib/systemd/system/*", "/home/*/.config/systemd/user/*", "/root/.config/systemd/user/*")},
	{"authorized key", "T1098.004", paths("**/.ssh/authorized_keys", "**/.ssh/authorized_keys2")},
	{"shell startup file", "T1546.004", paths("/home/*/.bashrc", "/home/*/.profile", "/home/*/.bash_profile", "/home/*/.bash_login", "/home/*/.zshrc", "/root/.bashrc", "/root/.profile", "/root/.bash_profile", "/etc/profile", "/etc/profile.d/*", "/etc/bash.bashrc")},
	{"preload library", "T1574.006", paths("/etc/ld.so.preload")},
	{"init script", "T1037", paths("/etc/rc.local", "/etc/init.d/*", "/etc/rc?.d/*")},
}

// managers are programs that change these places in the course of their work.
var managers = map[string]bool{
	"dpkg": true, "apt": true, "apt-get": true, "aptitude": true, "yum": true, "dnf": true, "rpm": true, "zypper": true,
	"systemctl": true, "update-rc.d": true, "chkconfig": true, "puppet": true, "ansible": true, "ansible-playbook": true,
	"chef-client": true, "salt-minion": true, "cloud-init": true, "unattended-upgr": true, "unattended-upgrade": true,
}

var adminGroups = map[string]bool{"sudo": true, "wheel": true, "admin": true, "root": true, "docker": true}

// persistence: a place that runs programs again is changed, or an account is
// made or given admin rights.
func (r *run) persistence() []Finding {
	type k struct{ host, place, actor string }
	groups := map[k][]*event.Event{}
	techs := map[string]string{}
	for _, e := range r.ofKind(event.FileCreate, event.FileWrite, event.FileRename, event.FileChmod) {
		if managers[trustedName(e)] {
			continue
		}
		for _, pl := range persistPlaces {
			if pl.set.matchEvent(e, false) || (e.Kind == event.FileRename && pl.set.matchEvent(e, true)) {
				kk := k{e.Host, pl.name, r.who(e) + " via " + baseName(e.Exe)}
				groups[kk] = append(groups[kk], e)
				techs[pl.name] = pl.technique
				break
			}
		}
	}
	var out []Finding
	for _, g := range sortedGroups(groups, func(a, b k) int {
		return strings.Compare(a.host+"\x00"+a.place+"\x00"+a.actor, b.host+"\x00"+b.place+"\x00"+b.actor)
	}) {
		var files []string
		seen := map[string]bool{}
		for _, e := range g.evs {
			if !seen[e.Path] {
				seen[e.Path] = true
				files = append(files, e.Path)
			}
		}
		f := r.newFinding(High, Persistence, techs[g.key.place], g.key.host,
			fmt.Sprintf("%s changed on %s by %s: %s", g.key.place, g.key.host, q(g.key.actor), joinNames(files, 3)), g.evs)
		if unresolved(g.evs[0]) {
			f.Confidence = 0.5
		}
		f.Attrs = map[string]string{"place": g.key.place}
		out = append(out, f)
	}
	type hk struct{ host string }
	created := map[hk][]*event.Event{}
	for _, e := range r.ofKind(event.AccountCreate) {
		created[hk{e.Host}] = append(created[hk{e.Host}], e)
	}
	for _, g := range sortedGroups(created, func(a, b hk) int { return strings.Compare(a.host, b.host) }) {
		sev := Medium
		var names []string
		for _, e := range g.evs {
			names = append(names, e.User)
			if sh := e.Attr("shell"); !strings.HasSuffix(sh, "nologin") && !strings.HasSuffix(sh, "/false") {
				sev = High
			}
		}
		f := r.newFinding(sev, Persistence, "T1136.001", g.key.host,
			fmt.Sprintf("%s created on %s: %s", plural(len(g.evs), "account"), g.key.host, joinNames(names, 4)), g.evs)
		f.Attrs = map[string]string{"accounts": strings.Join(names, ",")}
		out = append(out, f)
	}
	grants := map[hk][]*event.Event{}
	for _, e := range r.ofKind(event.AccountModify) {
		if adminGroups[e.Attr("group")] {
			grants[hk{e.Host}] = append(grants[hk{e.Host}], e)
		}
	}
	for _, g := range sortedGroups(grants, func(a, b hk) int { return strings.Compare(a.host, b.host) }) {
		var who []string
		for _, e := range g.evs {
			who = append(who, e.User+"→"+e.Attr("group"))
		}
		out = append(out, r.newFinding(High, Persistence, "T1098", g.key.host,
			fmt.Sprintf("%s given to an admin group on %s: %s", plural(len(g.evs), "account"), g.key.host, joinNames(who, 4)), g.evs))
	}
	return out
}
