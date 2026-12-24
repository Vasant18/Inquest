package source

import (
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
)

const sampleSTIX = `{
 "type":"bundle","id":"bundle--1","objects":[
  {"type":"identity","id":"identity--1","name":"someone"},
  {"type":"indicator","id":"indicator--a","name":"c2 address","pattern_type":"stix","valid_from":"2026-02-01T00:00:00Z","labels":["malicious-activity"],
   "pattern":"[ipv4-addr:value = '198.51.100.7']"},
  {"type":"indicator","id":"indicator--b","pattern_type":"stix","pattern":"[domain-name:value = 'Pool.Example.NET' OR domain-name:value = 'c2.example.net']"},
  {"type":"indicator","id":"indicator--c","pattern_type":"stix","pattern":"[file:hashes.'SHA-256' = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA']"},
  {"type":"indicator","id":"indicator--d","pattern_type":"stix","pattern":"[file:name = 'dropper.sh']"},
  {"type":"indicator","id":"indicator--e","pattern_type":"stix","pattern":"[ipv4-addr:value = '203.0.113.9' AND network-traffic:dst_port = 443]"},
  {"type":"indicator","id":"indicator--f","pattern_type":"snort","pattern":"[ipv4-addr:value = '192.0.2.50']"},
  {"type":"indicator","id":"indicator--g","pattern_type":"stix","pattern":"[ipv4-addr:value = 'not-an-ip']"},
  {"type":"indicator","id":"indicator--h","pattern_type":"stix","pattern":"[ipv4-addr:value != '192.0.2.1']"},
  {"type":"indicator","id":"indicator--i","pattern_type":"stix","pattern":"[url:value = 'http://example.com/a\\'b']"}
 ]}`

func TestSTIXBundle(t *testing.T) {
	evs, st := parseWith(t, "ioc", Meta{}, sampleSTIX)
	if len(evs) != 6 || st.Skipped != 4 || st.Ignored != 1 {
		t.Fatalf("%d events, %+v", len(evs), st)
	}
	ip := evs[0]
	if ip.Kind != event.IOC || ip.Attr("ioc_type") != "ip" || ip.Attr("ioc_value") != "198.51.100.7" || ip.Attr("label") != "malicious-activity" ||
		ip.Attr("name") != "c2 address" || !ip.Time.Equal(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v", ip)
	}
	if evs[1].Attr("ioc_value") != "pool.example.net" || evs[2].Attr("ioc_value") != "c2.example.net" || evs[1].ID == evs[2].ID {
		t.Fatalf("two values of one pattern are two events with their own IDs: %+v %+v", evs[1], evs[2])
	}
	if h := evs[3]; h.Attr("ioc_type") != "sha256" || h.Attr("ioc_value") != strings.Repeat("a", 64) {
		t.Fatalf("%+v", h)
	}
	if evs[4].Attr("ioc_type") != "filename" || evs[4].Attr("ioc_value") != "dropper.sh" {
		t.Fatalf("%+v", evs[4])
	}
	if u := evs[5]; u.Attr("ioc_type") != "url" || u.Attr("ioc_value") != "http://example.com/a'b" {
		t.Fatalf("%+v", u)
	}
}

func TestIndicatorCSV(t *testing.T) {
	in := "type,value,label\nip,198.51.100.7,c2\ndomain,Evil.Example.Net.,phish\nsha256," + strings.Repeat("B", 64) + ",malware\nfilename,x.sh,\nmd5,zz,bad\nfoo,bar,baz\nip,300.1.1.1,bad\n"
	evs, st := parseWith(t, "ioc", Meta{}, in)
	if len(evs) != 4 || st.Skipped != 3 {
		t.Fatalf("%d events, %+v", len(evs), st)
	}
	if evs[1].Attr("ioc_value") != "evil.example.net" || evs[2].Attr("ioc_value") != strings.Repeat("b", 64) || evs[0].Attr("label") != "c2" {
		t.Fatalf("%+v", evs)
	}
	if evs[0].Raw.Line != 2 {
		t.Fatalf("the line number counts the header: %d", evs[0].Raw.Line)
	}
	if !evs[0].Time.Equal(time.Unix(0, 0)) {
		t.Fatalf("an indicator with no start time is dated at the epoch: %v", evs[0].Time)
	}
}

func TestIndicatorCSVNeedsAHeader(t *testing.T) {
	p, _ := Get("ioc")
	if _, err := p.Parse(strings.NewReader("198.51.100.7,c2\n"), Meta{}, func(event.Event) error { return nil }); err == nil {
		t.Fatal("a CSV without type and value columns was read")
	}
}

func TestDetectsIndicators(t *testing.T) {
	for _, in := range []string{sampleSTIX, "type,value,label\nip,198.51.100.7,x\n", "Type, Value\nip,1.1.1.1\n"} {
		if name, err := Detect([]byte(in)); err != nil || name != "ioc" {
			t.Fatalf("%q %v", name, err)
		}
	}
}

func TestIndicatorValuesAreChecked(t *testing.T) {
	for typ, bad := range map[string]string{
		typeSHA256:   strings.Repeat("g", 64),
		typeSHA1:     strings.Repeat("z", 40),
		typeMD5:      strings.Repeat("-", 32),
		typeFilename: strings.Repeat("a", 600),
		typeDomain:   "has space.example.com",
		typeIP:       "198.51.100.0/24",
	} {
		if v, ok := normalise(typ, bad); ok {
			t.Errorf("%s %.20q was accepted as %q", typ, bad, v)
		}
	}
	if v, ok := normalise(typeSHA1, strings.Repeat("A", 40)); !ok || v != strings.Repeat("a", 40) {
		t.Errorf("sha1: %q %v", v, ok)
	}
}
