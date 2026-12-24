package detect

import (
	"testing"

	"github.com/Vasant18/inquest/event"
)

func TestOnlyLoginsWithAnAddressBuildAPattern(t *testing.T) {
	b := newTB(t)
	for i := 0; i < 3; i++ {
		b.add(h(1+i), event.AuthOK, event.Event{User: "alice", Attrs: kv{"ambiguous": "yes"}}) // no usable address
	}
	b.add(h(40), event.AuthOK, event.Event{User: "alice", SrcIP: "203.0.113.50"})
	none(t, b.run(), "first-seen-login")
}

func TestAnAmbiguousSudoLineInTheBaselineDoesNotMakeASudoer(t *testing.T) {
	b := newTB(t)
	b.add(h(5), event.Sudo, event.Event{AUID: "x", Attrs: kv{"ambiguous": "yes"}})
	b.add(h(30), event.Sudo, event.Event{AUID: "x", User: "root", Cmd: "id", Outcome: "success"})
	one(t, b.run(), "privilege-escalation")
}

func TestIndicatorDomainsMatchSubdomainsAndNothingBroader(t *testing.T) {
	set := newIOCSet([]event.Event{
		{Kind: event.IOC, Attrs: kv{"ioc_type": "domain", "ioc_value": "pool.example.net"}},
		{Kind: event.IOC, Attrs: kv{"ioc_type": "domain", "ioc_value": "net"}},
	})
	for name, want := range map[string]string{
		"pool.example.net": "pool.example.net", "a.b.pool.example.net": "pool.example.net", "POOL.Example.NET.": "pool.example.net",
		"example.net": "", "x.example.net": "", "net": "", "other.org": "", "": "",
	} {
		_, got := set.domain(name)
		if got != want {
			t.Errorf("%q matched %q, want %q", name, got, want)
		}
	}
}

func TestMoreGlobs(t *testing.T) {
	s := paths("/a/**/b", "/etc/rc?.d/*", "/x.y/z")
	for p, want := range map[string]bool{
		"/a/b": true, "/a/x/y/b": true, "/a/xb": false, "/etc/rc2.d/x": true, "/etc/rc/.d/x": false, "/x.y/z": true, "/xzy/z": false,
	} {
		if got := s.match(p, false); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
}
