package graph

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestIDsHideNothingAndStayDistinct(t *testing.T) {
	hostile := "a\x1b[31m‮bc d\x00\xffe​f"
	ids := map[string]string{
		"file": FileID("web1", "/tmp/"+hostile), "host": HostID(hostile), "ip": IPID(hostile), "domain": DomainID(hostile),
		"user": UserID("web1", hostile), "session": sessionID("web1", hostile), "file host": FileID(hostile, "/x"),
	}
	for name, id := range ids {
		for _, r := range id {
			if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || r == utf8.RuneError {
				t.Errorf("%s id %q holds %U", name, id, r)
			}
		}
		if !strings.Contains(id, `\x1b[31m`) || !strings.Contains(id, `\u{202e}b`) || !strings.Contains(id, `\xff`) {
			t.Errorf("%s id %q does not show what was there", name, id)
		}
	}
	if FileID("h", "/a\x1b") == FileID("h", `/a\x1b`) || FileID("h", `/a\`) == FileID("h", `/a\\`) {
		t.Error("a path with an escape character and one that spells it must not share a node")
	}
	if FileID("web1", "/etc/shadow") != "file:web1:/etc/shadow" || UserID("alice", "bob") != "user:bob@alice" || IPID("203.0.113.9") != "ip:203.0.113.9" {
		t.Error("ordinary names are left as they are")
	}
}
