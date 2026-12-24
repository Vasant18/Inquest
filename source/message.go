package source

import (
	"regexp"
	"strings"

	"github.com/Vasant18/inquest/event"
)

var (
	// The user name is free text and may itself contain "from x port n"; sshd writes nothing after the
	// real address but the protocol, so the last one is the real one. After a key's fingerprint comes
	// a certificate's ID, which is free text too.
	reSSHAuth    = regexp.MustCompile(`^(Failed|Accepted) (\S+) for (invalid user )?(.+) from (\S+) port (\d+)(?: ssh2)?(?:: (\S+) (\S+)(?: (.*))?)?(?: \[preauth\])?$`)
	reSSHPAM     = regexp.MustCompile(`^error: PAM: Authentication failure for (?:illegal user )?(.+) from (\S+)$`)
	rePAMSession = regexp.MustCompile(`^pam_unix\((\S+?):session\): session (opened|closed) for user (\S+?)(?:\(uid=(\d+)\))?(?: by (\S*?)(?:\(uid=(\d+)\))?)?$`)
	rePAMAuth    = regexp.MustCompile(`^pam_unix\((\S+?):auth\): authentication failure; logname=(\S*) uid=(\d+) euid=(\d+) tty=(\S*) ruser=(\S*) rhost=(\S*)(?:\s+user=(.*))?`)
	reSuTo       = regexp.MustCompile(`^\(to (\S+)\) (\S+) on (\S+)`)
	reSuOK       = regexp.MustCompile(`^Successful su for (\S+) by (\S+)`)
	reSuFail     = regexp.MustCompile(`^FAILED su for (\S+) by (\S+)`)
	reUseradd    = regexp.MustCompile(`^new user: name=([^,]+), UID=(\d+), GID=(\d+), home=([^,]*), shell=(\S*)`)
	reGroupAdd   = regexp.MustCompile(`^add '([^']+)' to (?:shadow )?group '([^']+)'`)
	reUserChange = regexp.MustCompile(`^(change|lock|unlock|delete) user '([^']+)'(.*)$`)
	reUserDel    = regexp.MustCompile(`^delete user '([^']+)'`)
	rePasswd     = regexp.MustCompile(`password changed for (\S+)`)
	reCron       = regexp.MustCompile(`^\((\S+)\) CMD \((.*)\)$`)
	reSystemd    = regexp.MustCompile(`^(Started|Stopped|Stopping|Starting|Reloaded|Reloading) (.+?)\.?(?:\.\.)?$`)
	// sudo's fields, in the order sudo writes them. Failure reasons come before TTY.
	reSudo        = regexp.MustCompile(`^(\S+) : ((?:[^;=]+ ; )*)TTY=(\S*) ; PWD=(.*) ; USER=(\S+) ; (?:ENV=(.*) ; )?COMMAND=(.*)$`)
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
			if looksLikeLog(m[4]) {
				e.SetAttr("odd_user", "yes")
			}
			// A login line has one "from address port n". Free text before it (the user) or after
			// the fingerprint (a certificate's ID) that reads like another leaves two readings,
			// whatever the outcome: the address read is only a claim.
			if looksLikeLog(m[4]) || looksLikeLog(m[9]) {
				claimAddress(&e)
			}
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
			if strings.Contains(m[1], " from ") {
				e.SetAttr("odd_user", "yes")
				claimAddress(&e)
			}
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

// claimAddress marks an event whose address cannot be told from text an
// attacker chose: the address is kept only as src_claimed, for a person to see.
func claimAddress(e *event.Event) {
	e.SetAttr("ambiguous", "yes")
	e.SetAttr("src_claimed", e.SrcIP)
	e.SrcIP, e.SrcPort = "", 0
}

// looksLikeLog reports whether free text contains what a log line would: it
// could be read as a second address.
func looksLikeLog(s string) bool {
	return strings.Contains(s, " from ") && strings.Contains(s, " port ")
}

// sudoDelims are the separators that must each appear once for a sudo line
// to have only one reading. PWD and the command are free text, so a copy of
// one inside them leaves two possible readings.
var sudoDelims = []string{" ; TTY=", " ; PWD=", " ; USER=", " ; COMMAND="}

// interpretSudo reads sudo's own log lines:
// "alice : TTY=pts/0 ; PWD=/x ; USER=root ; COMMAND=/bin/ls". A line that
// cannot be read in only one way is marked ambiguous and gives no command,
// target or outcome: it is not taken as a clean sudo.
func interpretSudo(msg string) (event.Event, bool) {
	user, rest, ok := strings.Cut(msg, " : ")
	if !ok || user == "" || strings.ContainsAny(user, " \t") {
		return event.Event{}, false
	}
	e := event.Event{AUID: clip(user)}
	e.SetAttr("service", "sudo")
	m := reSudo.FindStringSubmatch(msg)
	clean := m != nil
	if clean {
		spaced := " ; " + rest
		for _, d := range sudoDelims {
			if strings.Count(spaced, d) != 1 {
				clean = false
			}
		}
		if strings.Count(spaced, " ; ENV=") > 1 {
			clean = false
		}
	}
	if !clean {
		if !strings.Contains(rest, "COMMAND=") && !strings.Contains(rest, "TTY=") {
			return event.Event{}, false
		}
		e.Kind = event.Sudo
		e.SetAttr("ambiguous", "yes")
		return e, true
	}
	e.User, e.Cmd, e.Exe = clip(m[5]), clip(m[7]), firstWord(m[7])
	e.SetAttr("tty", clip(m[3]))
	e.SetAttr("pwd", clip(m[4]))
	e.SetAttr("env", clip(m[6]))
	if reason := strings.TrimSuffix(strings.TrimSpace(m[2]), " ;"); reason != "" {
		e.Kind, e.Outcome = event.AuthFail, "failure"
		e.SetAttr("reason", clip(strings.TrimSpace(reason)))
		return e, true
	}
	e.Kind, e.Outcome = event.Sudo, "success"
	return e, true
}
