package detect

import (
	"path"
	"strings"

	"github.com/Vasant18/inquest/event"
)

var systemDirs = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/"}

// trustedName is the name of the program behind an event, for the lists of
// programs that may do something. Anyone can call a program sshd or logrotate
// and run it from /tmp, so a name counts only when the program is in a system
// directory. A name with no path comes from a source that reports names alone.
func trustedName(e *event.Event) string {
	if !strings.Contains(e.Exe, "/") {
		return e.Exe
	}
	clean := path.Clean(e.Exe)
	for _, d := range systemDirs {
		if strings.HasPrefix(clean, d) {
			return baseName(clean)
		}
	}
	return ""
}
