package detect

import (
	"fmt"
	"path"
	"strings"

	"github.com/Vasant18/inquest/event"
)

var logPaths = paths("/var/log/**", "/home/*/.bash_history", "/home/*/.zsh_history", "/root/.bash_history", "/root/.zsh_history")

// loggers are programs that rotate or remove logs as part of their work.
var loggers = map[string]bool{"logrotate": true, "rsyslogd": true, "systemd-journald": true, "journalctl": true, "auditd": true,
	"savelog": true, "tmpreaper": true, "systemd-tmpfiles": true, "dpkg": true, "apt": true, "apt-get": true, "rpm": true, "yum": true, "dnf": true, "cron": true}

var loggingServices = map[string]bool{"auditd": true, "rsyslog": true, "syslog": true, "syslog-ng": true, "systemd-journald": true, "journald": true}

// defenseEvasion: logging is stopped, a log or a history file is removed, or a
// command that hides activity is run.
func (r *run) defenseEvasion() []Finding {
	type k struct{ host, how, actor string }
	groups := map[k][]*event.Event{}
	for _, e := range r.ofKind(event.LogTamper) {
		groups[k{e.Host, "logging stopped", ""}] = append(groups[k{e.Host, "logging stopped", ""}], e)
	}
	for _, e := range r.ofKind(event.FileDelete, event.FileRename) {
		if loggers[trustedName(e)] || !logPaths.matchEvent(e, false) {
			continue
		}
		how := "log or history removed"
		kk := k{e.Host, how, r.who(e) + " via " + baseName(e.Exe)}
		groups[kk] = append(groups[kk], e)
	}
	for _, e := range r.ofKind(event.Exec) {
		if how := hidingCommand(e); how != "" {
			kk := k{e.Host, how, r.who(e)}
			groups[kk] = append(groups[kk], e)
		}
	}
	var out []Finding
	for _, g := range sortedGroups(groups, func(a, b k) int {
		return strings.Compare(a.host+"\x00"+a.how+"\x00"+a.actor, b.host+"\x00"+b.how+"\x00"+b.actor)
	}) {
		tech := "T1070"
		if strings.Contains(g.key.how, "stopped") || strings.Contains(g.key.how, "auditing") {
			tech = "T1562.001"
		}
		sum := fmt.Sprintf("%s on %s", g.key.how, g.key.host)
		if g.key.actor != "" {
			sum += " by " + q(g.key.actor)
		}
		f := r.newFinding(High, Evasion, tech, g.key.host, sum, g.evs)
		f.Attrs = map[string]string{"how": g.key.how}
		out = append(out, f)
	}
	return out
}

// hidingCommand says what an exec event does to hide activity, or "".
func hidingCommand(e *event.Event) string {
	prog := baseName(e.Exe)
	if prog == "" {
		prog = baseName(firstWordOf(e.Cmd))
	}
	args := shellSplit(e.Cmd)
	if len(args) > 0 {
		args = args[1:]
	}
	has := func(vals ...string) bool {
		for _, a := range args {
			for _, v := range vals {
				if a == v {
					return true
				}
			}
		}
		return false
	}
	switch prog {
	case "auditctl":
		for i, a := range args {
			if a == "-D" || (a == "-e" && i+1 < len(args) && args[i+1] == "0") {
				return "auditing turned off"
			}
		}
	case "systemctl", "service":
		if has("stop", "disable", "mask") {
			for _, a := range args {
				if loggingServices[strings.TrimSuffix(a, ".service")] {
					return "logging service stopped by command"
				}
			}
		}
	case "shred", "truncate", "rm", "unlink":
		for _, a := range args {
			if logPaths.match(path.Clean(a), false) {
				return "log or history destroyed by command"
			}
		}
	case "bash", "sh", "zsh", "dash":
		c := e.Cmd
		if strings.Contains(c, "history -c") || strings.Contains(c, "unset HISTFILE") || strings.Contains(c, "HISTFILE=/dev/null") || strings.Contains(c, "HISTSIZE=0") {
			return "shell history turned off or cleared"
		}
	}
	return ""
}
