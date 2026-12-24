package source

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/inquest/event"
)

func inventory(ip string) string {
	switch ip {
	case "10.0.0.11":
		return "web1"
	case "10.0.0.12":
		return "db1"
	}
	return ""
}

const zeekConnJSON = `{"ts":1772330584.123456,"uid":"C1","id.orig_h":"10.0.0.11","id.orig_p":50000,"id.resp_h":"203.0.113.9","id.resp_p":443,"proto":"tcp","service":"ssl","orig_bytes":1200,"resp_bytes":340000,"conn_state":"SF"}
{"ts":1772330590.5,"uid":"C2","id.orig_h":"192.0.2.10","id.orig_p":4444,"id.resp_h":"10.0.0.11","id.resp_p":22,"proto":"tcp","orig_bytes":null}
{"ts":1772330600,"uid":"C3","id.orig_h":"10.0.0.11","id.orig_p":50001,"id.resp_h":"10.0.0.12","id.resp_p":5432,"proto":"tcp","orig_bytes":99,"resp_bytes":1}
{"ts":1772330610,"uid":"C4","id.orig_h":"198.51.100.1","id.orig_p":1,"id.resp_h":"198.51.100.2","id.resp_p":2,"proto":"udp"}
{"ts":"bad","id.orig_h":"10.0.0.11","id.resp_h":"203.0.113.9"}
{"ts":1772330620,"id.orig_h":"not-an-ip","id.resp_h":"203.0.113.9"}
`

func TestZeekConnJSON(t *testing.T) {
	evs, st := parseWith(t, "zeek", Meta{Host: "sensor", HostOf: inventory}, zeekConnJSON)
	if len(evs) != 4 || st.Skipped != 2 {
		t.Fatalf("%d events, %+v", len(evs), st)
	}
	out := evs[0]
	if out.Kind != event.NetConn || out.Host != "web1" || out.SrcIP != "10.0.0.11" || out.DstIP != "203.0.113.9" || out.DstPort != 443 ||
		out.BytesOut != 1200 || out.BytesIn != 340000 || out.Attr("direction") != "out" || out.Proto != "tcp" {
		t.Fatalf("outbound: %+v", out)
	}
	if !out.Time.Equal(time.Unix(1772330584, 123456000).UTC()) {
		t.Fatalf("time %v", out.Time)
	}
	if in := evs[1]; in.Host != "web1" || in.Attr("direction") != "in" || in.SrcIP != "192.0.2.10" || in.BytesOut != 0 {
		t.Fatalf("inbound: %+v", in)
	}
	if lat := evs[2]; lat.Host != "web1" || lat.Attr("direction") != "out" || lat.Attr("peer_host") != "db1" {
		t.Fatalf("between inventory hosts: %+v", lat)
	}
	if far := evs[3]; far.Host != "sensor" || far.Attr("direction") != "" {
		t.Fatalf("neither end known: %+v", far)
	}
}

func TestZeekDNSJSON(t *testing.T) {
	in := `{"ts":1772330584.1,"uid":"D1","id.orig_h":"10.0.0.11","id.orig_p":5353,"id.resp_h":"10.0.0.2","id.resp_p":53,"proto":"udp","query":"Pool.Example.NET.","qtype_name":"A","rcode_name":"NOERROR","answers":["203.0.113.9","alias.example.net"]}
{"ts":1772330585,"id.orig_h":"10.0.0.11","id.resp_h":"10.0.0.2","query":"","answers":[]}
`
	evs, st := parseWith(t, "zeek", Meta{HostOf: inventory}, in)
	if len(evs) != 1 || st.Skipped != 1 {
		t.Fatalf("%d events, %+v", len(evs), st)
	}
	e := evs[0]
	if e.Kind != event.DNSQuery || e.Domain != "pool.example.net" || len(e.Answers) != 2 || e.Answers[0] != "203.0.113.9" || e.Host != "web1" || e.Attr("rcode") != "NOERROR" {
		t.Fatalf("%+v", e)
	}
}

const zeekTSV = "#separator \\x09\n" +
	"#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tconn\n#open\t2026-03-01-02-00-00\n" +
	"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\n" +
	"#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\n" +
	"1772330584.123456\tC1\t10.0.0.11\t50000\t203.0.113.9\t443\ttcp\tssl\t1.5\t1200\t-\n" +
	"1772330585.000000\tC2\t10.0.0.12\t50001\t198.51.100.7\t80\ttcp\t-\t-\t-\t(empty)\n" +
	"#close\t2026-03-01-03-00-00\n" +
	"#separator \\x09\n#path\tdns\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\tqtype_name\trcode_name\tanswers\n" +
	"1772330586.0\tD1\t10.0.0.11\t5353\t10.0.0.2\t53\tudp\tpool.example.net\tA\tNOERROR\t203.0.113.9,203.0.113.10\n" +
	"#path\tssh\n#fields\tts\tuid\n1772330587.0\tS1\n"

func TestZeekTSV(t *testing.T) {
	evs, st := parseWith(t, "zeek", Meta{HostOf: inventory}, zeekTSV)
	if len(evs) != 3 || st.Skipped != 0 {
		t.Fatalf("%d events, %+v", len(evs), st)
	}
	if e := evs[0]; e.Kind != event.NetConn || e.BytesOut != 1200 || e.BytesIn != 0 || e.Host != "web1" || e.DstPort != 443 {
		t.Fatalf("%+v", e)
	}
	if e := evs[1]; e.Host != "db1" || e.BytesOut != 0 {
		t.Fatalf("%+v", e)
	}
	if e := evs[2]; e.Kind != event.DNSQuery || len(e.Answers) != 2 || e.Answers[1] != "203.0.113.10" {
		t.Fatalf("%+v", e)
	}
	if st.Ignored == 0 {
		t.Fatal("header lines and other logs are counted as ignored")
	}
}

func TestZeekRowBeforeFields(t *testing.T) {
	evs, st := parseWith(t, "zeek", Meta{}, "1772330584\tC1\t10.0.0.1\n")
	if len(evs) != 0 || st.Skipped != 1 {
		t.Fatalf("%d events, %+v", len(evs), st)
	}
}

func TestDetectsZeek(t *testing.T) {
	for _, in := range []string{zeekConnJSON, zeekTSV} {
		if name, err := Detect([]byte(in)); err != nil || name != "zeek" {
			t.Fatalf("%q %v", name, err)
		}
	}
}

func TestZeekAnswersAreBoundedAndDashIsEmpty(t *testing.T) {
	many := make([]string, 100)
	for i := range many {
		many[i] = fmt.Sprintf(`"203.0.113.%d"`, i)
	}
	in := `{"ts":1772330584,"id.orig_h":"10.0.0.11","id.resp_h":"10.0.0.2","query":"a.example.net","answers":[` + strings.Join(many, ",") + `]}` + "\n" +
		`{"ts":1772330585,"id.orig_h":"10.0.0.11","id.resp_h":"10.0.0.2","query":"b.example.net","answers":"-"}` + "\n" +
		`{"ts":1772330586,"id.orig_h":"10.0.0.11","id.resp_h":"10.0.0.2","query":"c.example.net","answers":"(empty)"}` + "\n"
	evs, _ := parseWith(t, "zeek", Meta{}, in)
	if len(evs) != 3 || len(evs[0].Answers) != 64 || evs[1].Answers != nil || evs[2].Answers != nil {
		t.Fatalf("%d events, answers %d %v %v", len(evs), len(evs[0].Answers), evs[1].Answers, evs[2].Answers)
	}
	tsv := "#separator \\x09\n#path\tdns\n#fields\tts\tid.orig_h\tid.resp_h\tquery\tanswers\n1772330584\t10.0.0.11\t10.0.0.2\ta.example.net\t-\n1772330585\t10.0.0.11\t10.0.0.2\tb.example.net\t(empty)\n"
	evs, _ = parseWith(t, "zeek", Meta{}, tsv)
	if len(evs) != 2 || evs[0].Answers != nil || evs[1].Answers != nil {
		t.Fatalf("%+v", evs)
	}
}

func TestZeekTSVAnswersAreBounded(t *testing.T) {
	var a []string
	for i := 0; i < 100; i++ {
		a = append(a, fmt.Sprintf("203.0.113.%d", i))
	}
	tsv := "#separator \\x09\n#path\tdns\n#fields\tts\tid.orig_h\tid.resp_h\tquery\tanswers\n1772330584\t10.0.0.11\t10.0.0.2\ta.example.net\t" + strings.Join(a, ",") + "\n"
	if evs, _ := parseWith(t, "zeek", Meta{}, tsv); len(evs) != 1 || len(evs[0].Answers) != 64 {
		t.Fatalf("%+v", evs)
	}
}
