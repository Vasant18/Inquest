package incident

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/graph"
)

func TestARingKeepsFirstLastCountAndFewEvents(t *testing.T) {
	r := newRing()
	n := func(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }
	r.add("file:h:/a", "file", "h", "wrote", 2, n(20), n(30), []string{"e1", "e2"})
	r.add("file:h:/a", "file", "h", "wrote", 1, n(10), n(15), []string{"e2", "e3"}) // earlier first; e2 is a repeat
	r.add("file:h:/a", "file", "h", "read", 1, n(40), n(50), nil)                   // later last
	var many []string
	for i := 0; i < 30; i++ {
		many = append(many, fmt.Sprintf("x%02d", i))
	}
	r.add("file:h:/a", "file", "h", "deleted", 1, n(25), n(26), many)
	items, dropped := r.finish(10)
	if dropped != 0 || len(items) != 1 {
		t.Fatalf("%d items, %d dropped", len(items), dropped)
	}
	it := items[0]
	if it.First != n(10) || it.Last != n(50) || it.Count != 5 {
		t.Fatalf("%+v", it)
	}
	if len(it.Events) != eventsPerItem || it.Events[0] != "e1" || it.Events[1] != "e2" || it.Events[2] != "e3" || it.Events[3] != "x00" {
		t.Fatalf("a short list of distinct events, in the order seen: %v", it.Events)
	}
	if it.What != "deleted, read, wrote x3" {
		t.Fatalf("%q", it.What)
	}
}

func TestFilesBeyondTheLimitAreGroupedByDirectory(t *testing.T) {
	r := newRing()
	for i := 0; i < 30; i++ {
		r.add(graph.FileID("db1", fmt.Sprintf("/srv/data/f%02d", i)), "file", "db1", "renamed", 1, t0.Add(time.Duration(i)*time.Second), t0.Add(time.Duration(i)*time.Second), []string{fmt.Sprint("e", i)})
	}
	for i := 0; i < 5; i++ {
		r.add(graph.FileID("db1", fmt.Sprintf("/srv/other/g%d", i)), "file", "db1", "wrote", 2, t0.Add(h(1)), t0.Add(h(1)), nil)
	}
	r.add(graph.IPID("203.0.113.9"), "address", "", "connected", 1, t0, t0, nil)
	items, dropped := r.finish(10)
	if dropped != 0 || len(items) != 3 {
		t.Fatalf("%d items, %d dropped: %+v", len(items), dropped, items)
	}
	by := map[string]Item{}
	for _, it := range items {
		by[it.Node] = it
	}
	d := by["file:db1:/srv/data/"]
	if !d.Grouped || d.Kind != "directory" || d.Count != 30 || d.What != "30 files: renamed x30" || d.First != t0 || d.Last != t0.Add(29*time.Second) || len(d.Events) != eventsPerItem {
		t.Fatalf("%+v", d)
	}
	if o := by["file:db1:/srv/other/"]; o.Count != 5 || o.What != "5 files: wrote x10" {
		t.Fatalf("%+v", o)
	}
	if ip := by["ip:203.0.113.9"]; ip.Grouped || ip.Kind != "address" {
		t.Fatalf("an address is not grouped with files: %+v", ip)
	}
}

func TestTheMostActiveItemsSurviveTheLimit(t *testing.T) {
	r := newRing()
	for i := 0; i < 12; i++ {
		r.add(graph.IPID(fmt.Sprintf("203.0.113.%d", i+1)), "address", "", "connected", i+1, t0.Add(time.Duration(i)*time.Second), t0.Add(time.Duration(i)*time.Second), nil)
	}
	items, dropped := r.finish(5)
	if dropped != 7 || len(items) != 5 {
		t.Fatalf("%d items, %d dropped", len(items), dropped)
	}
	for i, it := range items {
		if want := fmt.Sprintf("ip:203.0.113.%d", 8+i); it.Node != want {
			t.Fatalf("item %d is %s, want %s (the five with the most connections, in time order)", i, it.Node, want)
		}
	}
}

func TestWhatNamesOperationsInOrder(t *testing.T) {
	if got := what(map[string]int{"wrote": 3, "created": 1, "read": 2}); got != "created, read x2, wrote x3" {
		t.Fatalf("%q", got)
	}
}

func TestWhatAProcessDidBeforeTheOnsetIsNotTheAttack(t *testing.T) {
	b := newTB(t)
	baseline(b)
	// A long-running program, never seen to start: it writes a log at 25h, and is used by the attacker at 30h.
	b.add(h(25), event.FileWrite, event.Event{PID: 500, Exe: "/usr/sbin/nginx", Path: "/var/log/nginx/access.log"})
	b.add(h(25), event.NetConn, event.Event{PID: 500, DstIP: "203.0.113.55", DstPort: 443})
	b.add(h(30), event.FileRead, event.Event{PID: 500, User: "www-data", Exe: "/bin/cat", Path: "/etc/shadow"})
	b.add(h(30)+m(1), event.FileWrite, event.Event{PID: 500, User: "www-data", Exe: "/bin/cat", Path: "/tmp/stolen"})
	b.add(h(30)+m(1), event.NetConn, event.Event{PID: 500, DstIP: "203.0.113.56", DstPort: 443})
	inc := b.result().Incidents[0]
	if _, ok := itemFor(inc.Radius.Direct, "file:web1:/var/log/nginx/access.log"); ok {
		t.Errorf("a write before the onset is in the radius")
	}
	if _, ok := itemFor(inc.Radius.Direct, "ip:203.0.113.55"); ok {
		t.Errorf("a connection before the onset is in the radius")
	}
	if _, ok := itemFor(inc.Radius.Direct, "file:web1:/tmp/stolen"); !ok {
		t.Errorf("what it wrote after the onset")
	}
	if _, ok := itemFor(inc.Radius.Direct, "ip:203.0.113.56"); !ok {
		t.Errorf("who it connected to after the onset: %+v", inc.Radius.Direct)
	}
}

func TestWhatTheFindingsCiteIsInTheRadiusWhoeverDidIt(t *testing.T) {
	b := newTB(t)
	baseline(b)
	b.add(h(1), event.IOC, event.Event{Host: "-", Attrs: kv{"ioc_type": "ip", "ioc_value": "198.51.100.9", "label": "scanner"}}).Time = time.Unix(0, 0).UTC()
	b.add(h(1), event.IOC, event.Event{Host: "-", Attrs: kv{"ioc_type": "domain", "ioc_value": "pool.example.net", "label": "pool"}}).Time = time.Unix(0, 0).UTC()
	b.add(h(30), event.NetConn, event.Event{SrcIP: "198.51.100.9", DstIP: "10.0.0.11", DstPort: 22, Attrs: kv{"direction": "in"}}) // from the scanner
	b.add(h(30)+m(1), event.DNSQuery, event.Event{SrcIP: "10.0.0.11", Domain: "x.pool.example.net"})
	b.add(h(30)+m(2), event.FileWrite, event.Event{Exe: "/bin/sh", Path: "/etc/cron.d/x"}) // no process known
	inc := b.result().Incidents[0]
	if it, ok := itemFor(inc.Radius.Direct, "ip:198.51.100.9"); !ok || it.What != "connected" {
		t.Errorf("an inbound connection names where it came from: %+v", inc.Radius.Direct)
	}
	if _, ok := itemFor(inc.Radius.Direct, "ip:10.0.0.11"); ok {
		t.Errorf("one of our own hosts is not in the radius as an address")
	}
	if it, ok := itemFor(inc.Radius.Direct, "domain:x.pool.example.net"); !ok || it.What != "queried" {
		t.Errorf("a domain looked up: %+v", inc.Radius.Direct)
	}
	if it, ok := itemFor(inc.Radius.Direct, "file:web1:/etc/cron.d/x"); !ok || it.What != "write" {
		t.Errorf("a file changed by a process nobody saw start: %+v", it)
	}
}

func TestTheHopsOwnConnectionIsNotAnAddressOfTheAttack(t *testing.T) {
	inc, _, _ := theIncident(t)
	for _, it := range inc.Radius.Direct {
		if strings.HasPrefix(it.Node, "ip:10.0.0.") {
			t.Fatalf("one of our hosts is listed: %+v", it)
		}
	}
}

func TestEveryCredentialReadIsExposedWhateverTheProgram(t *testing.T) {
	b := newTB(t)
	baseline(b)
	b.add(h(30), event.Exec, event.Event{PID: 5, User: "x", Exe: "/bin/cat", Cmd: "cat /home/bob/.aws/credentials /etc/shadow"})
	b.add(h(30), event.FileRead, event.Event{PID: 6, User: "x", Exe: "/bin/cp", Path: "/home/bob/.ssh/id_rsa"})
	inc := b.result().Incidents[0]
	for _, want := range []string{"file:web1:/home/bob/.aws/credentials", "file:web1:/home/bob/.ssh/id_rsa"} {
		if it, ok := itemFor(inc.Radius.Exposed, want); !ok || it.Kind != "credential" {
			t.Errorf("%s: %+v", want, inc.Radius.Exposed)
		}
	}
}

func TestFileNamesFromTheLogAreCleanedInDescriptions(t *testing.T) {
	r := newRing()
	r.add("file:h:/a", "file", "h", "renamed from \x1b[31mevil\u202e.docx", 1, t0, t0, nil)
	items, _ := r.finish(10)
	if strings.ContainsAny(items[0].What, "\x1b\u202e") {
		t.Fatalf("%q", items[0].What)
	}
}

func TestAMillionFilesDoNotBecomeAMillionItems(t *testing.T) {
	r := newRing()
	r.maxFiles = 50
	for i := 0; i < 5000; i++ {
		dir := fmt.Sprintf("/srv/d%d", i%3)
		r.add(graph.FileID("db1", fmt.Sprintf("%s/f%04d", dir, i)), "file", "db1", "renamed", 1, t0.Add(time.Duration(i)*time.Second), t0.Add(time.Duration(i)*time.Second), []string{fmt.Sprint("e", i)})
	}
	if len(r.items) > 60 {
		t.Fatalf("%d file items are kept in memory", len(r.items))
	}
	items, dropped := r.finish(100)
	if dropped != 0 || len(items) != 3 {
		t.Fatalf("%d items, %d dropped", len(items), dropped)
	}
	total := 0
	for _, it := range items {
		total += it.Count
		if !it.Grouped || it.Kind != "directory" || !strings.HasPrefix(it.What, fmt.Sprintf("%d files: renamed", it.Count)) {
			t.Fatalf("%+v", it)
		}
	}
	if total != 5000 {
		t.Fatalf("every file is counted: %d", total)
	}
}

func TestRepeatedOperationsOnOneFileAreNotManyFiles(t *testing.T) {
	r := newRing()
	r.maxFiles = 10
	for i := 0; i < 100; i++ {
		for f := 0; f < 3; f++ {
			r.add(graph.FileID("h", fmt.Sprintf("/srv/f%d", f)), "file", "h", "wrote", 1, t0, t0, nil)
		}
	}
	if r.grouped || len(r.items) != 3 {
		t.Fatalf("three files written many times stay three files: grouped %v, %d items", r.grouped, len(r.items))
	}
}

func TestADirectoryItemCountsFilesNotOperations(t *testing.T) {
	r := newRing()
	r.maxFiles = 5
	for f := 0; f < 20; f++ {
		node := graph.FileID("h", fmt.Sprintf("/srv/data/f%02d", f))
		r.add(node, "file", "h", "wrote", 1, t0, t0, nil)
		r.add(node, "file", "h", "renamed", 1, t0, t0, nil)
		r.add(node, "file", "h", "renamed", 1, t0, t0, nil)
	}
	items, _ := r.finish(50)
	if len(items) != 1 || items[0].Node != "file:h:/srv/data/" || items[0].Count != 20 || items[0].What != "20 files: renamed x40, wrote x20" {
		t.Fatalf("%+v", items)
	}
}
