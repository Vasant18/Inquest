package detect

import (
	"fmt"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
)

func fails(b *tb, start time.Duration, n int, ip string, gap time.Duration) {
	for i := 0; i < n; i++ {
		b.add(start+time.Duration(i)*gap, event.AuthFail, event.Event{User: fmt.Sprintf("u%d", i%3), SrcIP: ip, Attrs: kv{"service": "sshd"}})
	}
}

func TestBruteForceThenLogin(t *testing.T) {
	b := newTB(t)
	fails(b, h(30), 12, "192.0.2.10", 10*time.Second)
	b.add(h(30)+m(5), event.AuthOK, event.Event{User: "u1", SrcIP: "192.0.2.10", Attrs: kv{"service": "sshd"}})
	ok := b.id()
	f := one(t, b.run(), "brute-force-then-login")
	if f.Severity != High || f.Stage != Initial || f.Technique != "T1110" || f.Host != "web1" || f.Attrs["src"] != "192.0.2.10" || f.Attrs["user"] != "u1" {
		t.Fatalf("%+v", f)
	}
	if !has(f.Events, ok) || f.Count != 13 || f.Confidence != 0.95 {
		t.Fatalf("the success and the failures are the evidence, and a user that was guessed is surer: %+v", f)
	}
	if f.First != t0.Add(h(30)) || f.Last != t0.Add(h(30)+m(5)) {
		t.Fatalf("%v %v", f.First, f.Last)
	}
}

func TestBruteForceNeedsEnoughFailuresInTimeFromOneAddressThenALogin(t *testing.T) {
	cases := map[string]func(b *tb){
		"nine failures": func(b *tb) {
			fails(b, h(30), 9, "192.0.2.10", 10*time.Second)
			b.add(h(30)+m(5), event.AuthOK, event.Event{User: "u1", SrcIP: "192.0.2.10"})
		},
		"failures spread over hours": func(b *tb) {
			fails(b, h(30), 12, "192.0.2.10", 30*time.Minute)
			b.add(h(36), event.AuthOK, event.Event{User: "u1", SrcIP: "192.0.2.10"})
		},
		"a login from another address": func(b *tb) {
			fails(b, h(30), 12, "192.0.2.10", 10*time.Second)
			b.add(h(30)+m(5), event.AuthOK, event.Event{User: "u1", SrcIP: "192.0.2.99"})
		},
		"a login two hours later": func(b *tb) {
			fails(b, h(30), 12, "192.0.2.10", 10*time.Second)
			b.add(h(32)+m(5), event.AuthOK, event.Event{User: "u1", SrcIP: "192.0.2.10"})
		},
		"a login before the burst": func(b *tb) {
			b.add(h(29), event.AuthOK, event.Event{User: "u1", SrcIP: "192.0.2.10"})
			fails(b, h(30), 12, "192.0.2.10", 10*time.Second)
		},
		"failures with no login": func(b *tb) { fails(b, h(30), 50, "192.0.2.10", 10*time.Second) },
		"failures whose address cannot be trusted": func(b *tb) {
			for i := 0; i < 12; i++ {
				b.add(h(30)+time.Duration(i)*s(10), event.AuthFail, event.Event{User: "x", Attrs: kv{"ambiguous": "yes", "src_claimed": "192.0.2.10"}})
			}
			b.add(h(30)+m(5), event.AuthOK, event.Event{User: "u1", SrcIP: "192.0.2.10"})
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			b := newTB(t)
			build(b)
			none(t, b.run(), "brute-force-then-login")
		})
	}
}

func TestBruteForceFindsEachBurstAndEachHost(t *testing.T) {
	b := newTB(t)
	fails(b, h(30), 12, "192.0.2.10", s(10))
	b.add(h(30)+m(5), event.AuthOK, event.Event{User: "u1", SrcIP: "192.0.2.10"})
	b.add(h(30)+m(6), event.AuthOK, event.Event{User: "u1", SrcIP: "192.0.2.10"}) // the same login again: one finding
	b.add(h(30)+m(7), event.AuthOK, event.Event{Host: "db1", User: "u1", SrcIP: "192.0.2.10"})
	fails(b, h(50), 12, "192.0.2.10", s(10))
	b.add(h(50)+m(5), event.AuthOK, event.Event{User: "u2", SrcIP: "192.0.2.10"})
	fs := only(b.run(), "brute-force-then-login")
	if len(fs) != 3 {
		t.Fatalf("two bursts, the first on two hosts: %d findings", len(fs))
	}
}

func TestBruteForceThresholdsCanBeChanged(t *testing.T) {
	b := newTB(t)
	fails(b, h(30), 4, "192.0.2.10", s(10))
	b.add(h(30)+m(5), event.AuthOK, event.Event{User: "u1", SrcIP: "192.0.2.10"})
	none(t, b.run(), "brute-force-then-login")
	one(t, b.run(Config{BruteFails: 4}), "brute-force-then-login")
}

func TestLoginFromIndicator(t *testing.T) {
	b := newTB(t)
	b.add(0, event.IOC, event.Event{Host: "", Attrs: kv{"ioc_type": "ip", "ioc_value": "198.51.100.7", "label": "c2"}})
	ind := b.id()
	b.evs[len(b.evs)-1].Time = time.Unix(0, 0).UTC()
	b.add(h(30), event.AuthOK, event.Event{User: "alice", SrcIP: "198.51.100.7"})
	b.add(h(31), event.AuthOK, event.Event{User: "alice", SrcIP: "198.51.100.7"})
	b.add(h(31), event.AuthOK, event.Event{User: "alice", SrcIP: "192.0.2.1"})
	f := one(t, b.run(), "login-from-indicator")
	if f.Severity != High || f.Stage != Initial || f.Count != 3 || f.Events[len(f.Events)-1] != ind {
		t.Fatalf("%+v", f)
	}
	if f.First != t0.Add(h(30)) {
		t.Fatalf("an indicator has no date, so it must not move the finding to 1970: %v", f.First)
	}
}

func TestFirstSeenLogin(t *testing.T) {
	baseline := func(b *tb, ip string, n int) {
		for i := 0; i < n; i++ {
			b.add(h(1+i), event.AuthOK, event.Event{User: "alice", SrcIP: ip})
		}
	}
	b := newTB(t)
	baseline(b, "192.0.2.1", 4)
	b.add(h(40), event.AuthOK, event.Event{User: "alice", SrcIP: "203.0.113.50"})
	b.add(h(41), event.AuthOK, event.Event{User: "alice", SrcIP: "203.0.113.50"})
	f := one(t, b.run(), "first-seen-login")
	if f.Severity != Medium || f.Confidence != 0.5 || f.Count != 2 || len(f.Events) != 1 || f.Attrs["src"] != "203.0.113.50" {
		t.Fatalf("%+v", f)
	}
	for name, build := range map[string]func(*tb){
		"an address used in the baseline": func(b *tb) {
			baseline(b, "192.0.2.1", 4)
			b.add(h(40), event.AuthOK, event.Event{User: "alice", SrcIP: "192.0.2.1"})
		},
		"a user with little history": func(b *tb) {
			baseline(b, "192.0.2.1", 2)
			b.add(h(40), event.AuthOK, event.Event{User: "alice", SrcIP: "203.0.113.50"})
		},
		"an address inside the baseline": func(b *tb) {
			baseline(b, "192.0.2.1", 4)
			b.add(h(10), event.AuthOK, event.Event{User: "alice", SrcIP: "203.0.113.50"})
		},
		"an address of another host": func(b *tb) {
			baseline(b, "192.0.2.1", 4)
			b.add(h(40), event.AuthOK, event.Event{User: "alice", SrcIP: "10.0.0.12"})
		},
		"another user, no history": func(b *tb) {
			baseline(b, "192.0.2.1", 4)
			b.add(h(40), event.AuthOK, event.Event{User: "bob", SrcIP: "203.0.113.50"})
		},
		"a login with no usable address": func(b *tb) {
			baseline(b, "192.0.2.1", 4)
			b.add(h(40), event.AuthOK, event.Event{User: "alice", Attrs: kv{"ambiguous": "yes"}})
		},
		"the same address on another host": func(b *tb) {
			baseline(b, "192.0.2.1", 4)
			for i := 0; i < 4; i++ {
				b.add(h(2+i), event.AuthOK, event.Event{Host: "db1", User: "alice", SrcIP: "203.0.113.50"})
			}
			b.add(h(40), event.AuthOK, event.Event{Host: "db1", User: "alice", SrcIP: "203.0.113.50"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newTB(t)
			build(b)
			none(t, b.run(), "first-seen-login")
		})
	}
}

func TestWebserverShell(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.Exec, event.Event{PID: 100, PPID: 1, Exe: "/usr/sbin/nginx", Cmd: "nginx", UID: "33", Attrs: kv{"euid": "33"}})
	b.add(h(31), event.Exec, event.Event{PID: 200, PPID: 100, Exe: "/bin/sh", Cmd: "sh -c id", UID: "33", Attrs: kv{"euid": "33"}})
	b.add(h(31), event.Exec, event.Event{PID: 201, PPID: 100, Exe: "/usr/bin/curl", Cmd: "curl x", UID: "33", Attrs: kv{"euid": "33"}})
	// By the user's name, with no parent seen.
	b.add(h(32), event.Exec, event.Event{PID: 300, PPID: 1, User: "www-data", Exe: "/bin/bash", Cmd: "bash"})
	fs := only(b.run(), "webserver-shell")
	if len(fs) != 2 {
		t.Fatalf("%d findings", len(fs))
	}
	if f := fs[0]; f.Severity != High || f.Stage != Initial || f.Technique != "T1190" || f.Count != 2 || f.Attrs["by"] != "nginx" {
		t.Fatalf("%+v", f)
	}
	if fs[1].Attrs["by"] != "www-data" {
		t.Fatalf("%+v", fs[1])
	}
}

func TestWebserverShellNeedsAShellFromAWebServer(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.Exec, event.Event{PID: 100, PPID: 1, Exe: "/usr/sbin/nginx", Cmd: "nginx"})
	b.add(h(31), event.Exec, event.Event{PID: 200, PPID: 100, Exe: "/usr/sbin/nginx", Cmd: "nginx -s reload"}) // a web server's own helper
	b.add(h(31), event.Exec, event.Event{PID: 300, PPID: 1, User: "alice", Exe: "/bin/bash", Cmd: "bash"})     // a person's shell
	b.add(h(31), event.Exec, event.Event{PID: 301, PPID: 1, User: "www-data", Exe: "/usr/bin/ls", Cmd: "ls"})  // not a shell
	none(t, b.run(), "webserver-shell")
}
