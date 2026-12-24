package source

import (
	"regexp"
	"strings"

	"github.com/Vasant18/inquest/event"
)

var (
	// The user name is free text and may itself contain "from x port n"; the real address is the last one.
	reSSHAuth     = regexp.MustCompile(`^(Failed|Accepted) (\S+) for (invalid user )?(.+) from (\S+) port (\d+)(?: ssh2)?(?:: (\S+) (\S+).*)?`)
	reSSHPAM      = regexp.MustCompile(`^error: PAM: Authentication failure for (?:illegal user )?(\S+) from (\S+)`)
	rePAMSession  = regexp.MustCompile(`^pam_unix\((\S+?):session\): session (opened|closed) for user (\S+?)(?:\(uid=(\d+)\))?(?: by (\S*?)(?:\(uid=(\d+)\))?)?$`)
	rePAMAuth     = regexp.MustCompile(`^pam_unix\((\S+?):auth\): authentication failure;.* logname=(\S*) uid=(\d+) euid=(\d+) tty=(\S*) ruser=(\S*) rhost=(\S*)(?:\s+user=(\S+))?`)
	reSuTo        = regexp.MustCompile(`^\(to (\S+)\) (\S+) on (\S+)`)
	reSuOK        = regexp.MustCompile(`^Successful su for (\S+) by (\S+)`)
	reSuFail      = regexp.MustCompile(`^FAILED su for (\S+) by (\S+)`)
	reUseradd     = regexp.MustCompile(`^new user: name=([^,]+), UID=(\d+), GID=(\d+), home=([^,]*), shell=(\S*)`)
	reGroupAdd    = regexp.MustCompile(`^add '([^']+)' to (?:shadow )?group '([^']+)'`)
	reUserChange  = regexp.MustCompile(`^(change|lock|unlock|delete) user '([^']+)'(.*)$`)
	reUserDel     = regexp.MustCompile(`^delete user '([^']+)'`)
	rePasswd      = regexp.MustCompile(`password changed for (\S+)`)
	reCron        = regexp.MustCompile(`^\((\S+)\) CMD \((.*)\)$`)
	reSystemd     = regexp.MustCompile(`^(Started|Stopped|Stopping|Starting|Reloaded|Reloading) (.+?)\.?(?:\.\.)?$`)
	reRunAs       = regexp.MustCompile(`(?:^|\s)USER=(\S+)`)
	reSudoField   = regexp.MustCompile(`(?:^|\s)(TTY|PWD)=(\S*)`)
	loggingNames  = []string{"auditd", "rsyslog", "syslog", "journald", "journal service", "security auditing", "system logging"}
	reLogUnitWord = regexp.MustCompile(`(?i)\b(auditd|rsyslog|syslog-ng|systemd-journald)\b`)
)

// interpret reads one syslog-style message from a program. It returns the
// event it describes with only the message's own fields set, and false when
// the message says nothing an investigation uses.
func interpret(prog, msg string) (event.Event, bool) {
	msg = strings.TrimSpace(msg)
	switch {
	case prog == "sshd" || strings.HasPrefix(prog, "sshd-"):
		if m := reSSHAuth.FindStringSubmatch(msg); m != nil {
			e := event.Event{User: clip(m[4]), SrcIP: canonIP(m[5]), SrcPort: port(m[6]), Proto: "tcp"}
			if e.SrcIP == "" {
				e.Attrs = map[string]string{"src_host": clip(m[5])}
			}
			e.SetAttr("service", "sshd")
			e.SetAttr("method", m[2])
			if m[3] != "" {
				e.SetAttr("invalid_user", "yes")
			}
			e.SetAttr("key_type", m[7])
			e.SetAttr("key", m[8])
			if m[1] == "Accepted" {
				e.Kind, e.Outcome = event.AuthOK, "success"
			} else {
				e.Kind, e.Outcome = event.AuthFail, "failure"
			}
			return e, true
		}
		if m := reSSHPAM.FindStringSubmatch(msg); m != nil {
			e := event.Event{Kind: event.AuthFail, Outcome: "failure", User: clip(m[1]), SrcIP: canonIP(m[2])}
			e.SetAttr("service", "sshd")
			e.SetAttr("method", "pam")
			return e, true
		}
	case prog == "sudo":
		if e, ok := interpretSudo(msg); ok {
			return e, true
		}
	case prog == "su" || prog == "su-l":
		if m := reSuTo.FindStringSubmatch(msg); m != nil {
			e := event.Event{Kind: event.PrivChange, Outcome: "success", AUID: clip(m[2]), User: clip(m[1])}
			e.SetAttr("tty", m[3])
			e.SetAttr("service", "su")
			return e, true
		}
		if m := reSuOK.FindStringSubmatch(msg); m != nil {
			e := event.Event{Kind: event.PrivChange, Outcome: "success", AUID: clip(m[2]), User: clip(m[1])}
			e.SetAttr("service", "su")
			return e, true
		}
		if m := reSuFail.FindStringSubmatch(msg); m != nil {
			e := event.Event{Kind: event.AuthFail, Outcome: "failure", AUID: clip(m[2]), User: clip(m[1])}
			e.SetAttr("service", "su")
			return e, true
		}
	case prog == "useradd":
		if m := reUseradd.FindStringSubmatch(msg); m != nil {
			e := event.Event{Kind: event.AccountCreate, Outcome: "success", User: clip(m[1]), UID: m[2]}
			e.SetAttr("gid", m[3])
			e.SetAttr("home", clip(m[4]))
			e.SetAttr("shell", clip(m[5]))
			return e, true
		}
	case prog == "usermod" || prog == "gpasswd" || prog == "userdel" || prog == "chage" || prog == "chpasswd" || prog == "passwd":
		if m := reGroupAdd.FindStringSubmatch(msg); m != nil {
			e := event.Event{Kind: event.AccountModify, Outcome: "success", User: clip(m[1])}
			e.SetAttr("action", "add-to-group")
			e.SetAttr("group", clip(m[2]))
			return e, true
		}
		if m := reUserDel.FindStringSubmatch(msg); m != nil {
			e := event.Event{Kind: event.AccountModify, Outcome: "success", User: clip(m[1])}
			e.SetAttr("action", "delete")
			return e, true
		}
		if m := reUserChange.FindStringSubmatch(msg); m != nil {
			e := event.Event{Kind: event.AccountModify, Outcome: "success", User: clip(m[2])}
			e.SetAttr("action", m[1])
			e.SetAttr("detail", clip(strings.TrimSpace(m[3])))
			return e, true
		}
		if m := rePasswd.FindStringSubmatch(msg); m != nil {
			e := event.Event{Kind: event.AccountModify, Outcome: "success", User: clip(m[1])}
			e.SetAttr("action", "password")
			return e, true
		}
	case prog == "CRON" || prog == "cron" || prog == "crond":
		if m := reCron.FindStringSubmatch(msg); m != nil {
			e := event.Event{Kind: event.Exec, Outcome: "success", User: clip(m[1]), Cmd: clip(m[2]), Exe: firstWord(m[2])}
			e.SetAttr("via", "cron")
			return e, true
		}
	case prog == "systemd":
		if m := reSystemd.FindStringSubmatch(msg); m != nil {
			e := event.Event{Kind: event.ServiceChange, Outcome: "success"}
			e.SetAttr("action", strings.ToLower(m[1]))
			e.SetAttr("unit", clip(m[2]))
			if (m[1] == "Stopped" || m[1] == "Stopping") && isLoggingService(m[2]) {
				e.Kind = event.LogTamper
				e.SetAttr("what", "logging service stopped")
			}
			return e, true
		}
	}
	// PAM lines come from many programs; the program is in the line.
	if m := rePAMSession.FindStringSubmatch(msg); m != nil {
		e := event.Event{User: clip(m[3]), UID: m[4], Outcome: "success"}
		if m[2] == "opened" {
			e.Kind = event.SessionOpen
		} else {
			e.Kind = event.SessionClose
		}
		e.SetAttr("service", m[1])
		e.SetAttr("by", clip(m[5]))
		e.SetAttr("by_uid", m[6])
		return e, true
	}
	if m := rePAMAuth.FindStringSubmatch(msg); m != nil {
		e := event.Event{Kind: event.AuthFail, Outcome: "failure", User: clip(m[8]), SrcIP: canonIP(m[7])}
		e.SetAttr("caller_uid", m[3])
		e.SetAttr("service", m[1])
		e.SetAttr("tty", m[5])
		e.SetAttr("logname", clip(m[2]))
		return e, true
	}
	return event.Event{}, false
}

func isLoggingService(name string) bool {
	if reLogUnitWord.MatchString(name) {
		return true
	}
	l := strings.ToLower(name)
	for _, w := range loggingNames {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// interpretSudo reads sudo's own log lines: "alice : TTY=pts/0 ; PWD=/x ; USER=root ; COMMAND=/bin/ls".
func interpretSudo(msg string) (event.Event, bool) {
	user, rest, ok := strings.Cut(msg, " : ")
	if !ok {
		return event.Event{}, false
	}
	user = strings.TrimSpace(user)
	head, command := rest, ""
	if i := strings.Index(rest, "COMMAND="); i >= 0 {
		head, command = rest[:i], rest[i+len("COMMAND="):]
	}
	e := event.Event{AUID: clip(user), User: "root"}
	e.SetAttr("service", "sudo")
	if m := reRunAs.FindStringSubmatch(head); m != nil {
		e.User = clip(m[1])
	}
	for _, m := range reSudoField.FindAllStringSubmatch(head, -1) {
		e.SetAttr(strings.ToLower(m[1]), clip(m[2]))
	}
	var reason string
	for _, part := range strings.Split(head, " ; ") {
		part = strings.TrimSpace(part)
		if part != "" && !strings.Contains(part, "=") {
			reason = part
		}
	}
	if command == "" && reason == "" {
		return event.Event{}, false
	}
	e.Cmd = clip(command)
	e.Exe = firstWord(command)
	if reason != "" {
		e.Kind, e.Outcome = event.AuthFail, "failure"
		e.SetAttr("reason", clip(reason))
		return e, true
	}
	e.Kind, e.Outcome = event.Sudo, "success"
	return e, true
}
