package detect

import (
	"fmt"
	"path"
	"strings"

	"github.com/Vasant18/inquest/event"
)

type secret struct {
	name      string
	technique string
	sev       Severity
	set       pathSet
	// allowed are programs that read these files in the course of their work.
	allowed map[string]bool
}

var secrets = []secret{
	{"password hashes", "T1003.008", High, paths("/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/master.passwd"),
		map[string]bool{"sshd": true, "unix_chkpwd": true, "sudo": true, "su": true, "passwd": true, "login": true, "useradd": true, "usermod": true,
			"userdel": true, "groupadd": true, "chage": true, "chpasswd": true, "vipw": true, "pwck": true, "grpck": true, "agetty": true, "sssd": true, "nscd": true, "cron": true}},
	{"private SSH keys", "T1552.004", High, paths("/home/*/.ssh/id_*", "/root/.ssh/id_*"),
		map[string]bool{"ssh": true, "ssh-agent": true, "ssh-add": true, "scp": true, "sftp": true, "ssh-keygen": true, "rsync": true}},
	{"cloud and tool credentials", "T1552.001", Medium, paths("**/.aws/credentials", "**/.config/gcloud/**", "**/.azure/**", "**/.kube/config", "**/.docker/config.json", "**/.git-credentials", "**/.netrc", "**/.pgpass", "**/.vault-token"),
		map[string]bool{"aws": true, "gcloud": true, "az": true, "kubectl": true, "docker": true, "dockerd": true, "git": true, "helm": true, "terraform": true, "psql": true, "vault": true, "git-credential-store": true}},
}

// readers are programs whose command line names the file they read.
var readers = map[string]bool{"cat": true, "less": true, "more": true, "head": true, "tail": true, "cp": true, "scp": true, "tar": true,
	"base64": true, "strings": true, "xxd": true, "grep": true, "rsync": true, "dd": true, "zip": true, "python": true, "python3": true, "perl": true, "sqlite3": true, "nano": true, "vi": true, "vim": true}

func (s secret) matchPath(p string, unres bool) bool {
	if strings.HasSuffix(p, ".pub") {
		return false
	}
	return s.set.match(p, unres)
}

// hit says which file an event reads that this secret covers, by which
// program, and whether the path was only a name.
func (s secret) hit(e *event.Event) (file, prog string, unres bool) {
	switch e.Kind {
	case event.FileRead:
		if s.matchPath(e.Path, unresolved(e)) {
			return e.Path, baseName(e.Exe), unresolved(e)
		}
	case event.Exec:
		if !readers[baseName(e.Exe)] {
			return "", "", false
		}
		args := shellSplit(e.Cmd)
		for _, a := range args[min(1, len(args)):] {
			// The program's own name is not an argument it reads.
			if !strings.HasPrefix(a, "/") && e.Attr("cwd") != "" {
				a = path.Join(e.Attr("cwd"), a)
			}
			if strings.HasPrefix(a, "/") && s.matchPath(path.Clean(a), false) {
				return a, baseName(e.Exe), false
			}
		}
	}
	return "", "", false
}

// SecretFile is a secret an event reads and the file it reads it from.
type SecretFile struct{ Secret, File string }

// CredentialFiles lists every secret an event reads, whatever program does the
// reading: a file read, or each file a reading command line names.
func CredentialFiles(e *event.Event) []SecretFile {
	var out []SecretFile
	switch e.Kind {
	case event.FileRead:
		for _, s := range secrets {
			if f, _, _ := s.hit(e); f != "" {
				out = append(out, SecretFile{s.name, f})
			}
		}
	case event.Exec:
		if !readers[baseName(e.Exe)] {
			return nil
		}
		args := shellSplit(e.Cmd)
		for _, a := range args[min(1, len(args)):] {
			if !strings.HasPrefix(a, "/") && e.Attr("cwd") != "" {
				a = path.Join(e.Attr("cwd"), a)
			}
			if !strings.HasPrefix(a, "/") {
				continue
			}
			a = path.Clean(a)
			for _, s := range secrets {
				if s.matchPath(a, false) {
					out = append(out, SecretFile{s.name, a})
				}
			}
		}
	}
	return out
}

// credentialAccess: a file that holds secrets is read by a program that has no
// business with it, or named on the command line of one that reads files.
func (r *run) credentialAccess() []Finding {
	type k struct{ host, secret, actor string }
	groups := map[k][]*event.Event{}
	conf := map[k]float64{}
	for _, e := range r.ofKind(event.FileRead, event.Exec) {
		for _, s := range secrets {
			hit, prog, unres := s.hit(e)
			if hit == "" || s.allowed[trustedName(e)] {
				continue
			}
			kk := k{e.Host, s.name, r.who(e) + " via " + prog}
			groups[kk] = append(groups[kk], e)
			conf[kk] = 0.85
			if unres {
				conf[kk] = 0.5
			}
		}
	}
	var out []Finding
	for _, g := range sortedGroups(groups, func(a, b k) int {
		return strings.Compare(a.host+"\x00"+a.secret+"\x00"+a.actor, b.host+"\x00"+b.secret+"\x00"+b.actor)
	}) {
		var sec secret
		for _, s := range secrets {
			if s.name == g.key.secret {
				sec = s
			}
		}
		f := r.newFinding(sec.sev, Credential, sec.technique, g.key.host,
			fmt.Sprintf("%s read on %s by %s", sec.name, g.key.host, q(g.key.actor)), g.evs)
		f.Confidence = conf[g.key]
		f.Attrs = map[string]string{"secret": g.key.secret}
		out = append(out, f)
	}
	return out
}
