package source

import (
	"encoding/json"
	"io"
	"strings"

	"github.com/Vasant18/inquest/event"
)

type zeek struct{}

func (zeek) Name() string { return "zeek" }

// zrow is the fields of conn.log and dns.log an investigation reads, by their
// Zeek names. Both the JSON and the TSV forms are turned into one.
type zrow struct {
	ts, origH, origP, respH, respP, proto string
	origBytes, respBytes                  string
	query, qtype, rcode, answers          string
}

type zjson struct {
	TS        json.Number `json:"ts"`
	OrigH     string      `json:"id.orig_h"`
	OrigP     json.Number `json:"id.orig_p"`
	RespH     string      `json:"id.resp_h"`
	RespP     json.Number `json:"id.resp_p"`
	Proto     string      `json:"proto"`
	OrigBytes json.Number `json:"orig_bytes"`
	RespBytes json.Number `json:"resp_bytes"`
	Query     *string     `json:"query"`
	QType     string      `json:"qtype_name"`
	RCode     string      `json:"rcode_name"`
	Answers   any         `json:"answers"`
}

func answersText(v any) []string {
	switch a := v.(type) {
	case []any:
		var out []string
		for _, x := range a {
			if s, ok := x.(string); ok && len(out) < 64 {
				out = append(out, clip(s))
			}
		}
		return out
	case string:
		return splitAnswers(a)
	}
	return nil
}

func splitAnswers(s string) []string {
	if s == "" || s == "-" || s == "(empty)" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" && len(out) < 64 {
			out = append(out, clip(p))
		}
	}
	return out
}

// place says which inventory host a connection belongs to, and which way it
// went: out when the originator is a known host, in when only the responder is.
func place(m Meta, orig, resp string) (host, dir, peer string) {
	switch o, r := m.hostOf(orig), m.hostOf(resp); {
	case o != "":
		return o, "out", r
	case r != "":
		return r, "in", ""
	}
	return m.Host, "", ""
}

func (z zeek) event(m Meta, kind string, ts string, orig, resp, origP, respP, proto string, row zrow, answers []string) (event.Event, bool) {
	t, ok := epoch(ts)
	if !ok {
		return event.Event{}, false
	}
	oip, rip := canonIP(orig), canonIP(resp)
	if oip == "" || rip == "" {
		return event.Event{}, false
	}
	host, dir, peer := place(m, oip, rip)
	e := event.Event{Time: t, Host: clip(host), SrcIP: oip, DstIP: rip, SrcPort: port(origP), DstPort: port(respP), Proto: clip(proto)}
	e.SetAttr("direction", dir)
	e.SetAttr("peer_host", peer)
	switch kind {
	case "conn":
		e.Kind = event.NetConn
		e.BytesOut, e.BytesIn = atoi64(row.origBytes), atoi64(row.respBytes)
	case "dns":
		e.Kind = event.DNSQuery
		e.Domain = strings.ToLower(strings.TrimSuffix(clip(row.query), "."))
		e.Answers = answers
		e.SetAttr("qtype", clip(row.qtype))
		e.SetAttr("rcode", clip(row.rcode))
		if e.Domain == "" {
			return event.Event{}, false
		}
	}
	return e, true
}

func num(n json.Number) string {
	s := n.String()
	if s == "" || s == "null" {
		return ""
	}
	return s
}

func (z zeek) Parse(r io.Reader, m Meta, emit Emit) (Stats, error) {
	var st Stats
	var path string
	var fields []string
	sep := "\t"
	unset, empty := "-", "(empty)"
	err := lines(r, func(n int, line string, tooLong bool) error {
		if strings.TrimSpace(line) == "" {
			return nil
		}
		st.Lines++
		if tooLong {
			st.TooLong++
			st.skip(n, "line longer than the limit")
			return nil
		}
		if strings.HasPrefix(line, "#") {
			st.Ignored++
			name, val, _ := strings.Cut(line[1:], " ")
			if name == "separator" {
				if v := strings.ReplaceAll(val, `\x09`, "\t"); v != "" {
					sep = v
				}
				return nil
			}
			name, val, _ = strings.Cut(line[1:], sep)
			switch name {
			case "path":
				path = val
			case "fields":
				fields = strings.Split(val, sep)
			case "unset_field":
				unset = val
			case "empty_field":
				empty = val
			}
			return nil
		}
		if strings.HasPrefix(line, "{") {
			var j zjson
			if err := json.Unmarshal([]byte(line), &j); err != nil {
				st.skip(n, "not JSON: "+err.Error())
				return nil
			}
			kind := "conn"
			if j.Query != nil {
				kind = "dns"
			}
			row := zrow{origBytes: num(j.OrigBytes), respBytes: num(j.RespBytes), qtype: j.QType, rcode: j.RCode}
			if j.Query != nil {
				row.query = *j.Query
			}
			e, ok := z.event(m, kind, num(j.TS), j.OrigH, j.RespH, num(j.OrigP), num(j.RespP), j.Proto, row, answersText(j.Answers))
			if !ok {
				st.skip(n, "no usable time or addresses")
				return nil
			}
			m.Stamp(&e, n, 0, line)
			st.Events++
			return emit(e)
		}
		if fields == nil || (path != "conn" && path != "dns") {
			if fields == nil {
				st.skip(n, "a row before any #fields line")
			} else {
				st.Ignored++
			}
			return nil
		}
		vals := strings.Split(line, sep)
		get := func(name string) string {
			for i, f := range fields {
				if f == name && i < len(vals) {
					if v := vals[i]; v != unset && v != empty {
						return v
					}
					return ""
				}
			}
			return ""
		}
		row := zrow{origBytes: get("orig_bytes"), respBytes: get("resp_bytes"), query: get("query"), qtype: get("qtype_name"), rcode: get("rcode_name")}
		e, ok := z.event(m, path, get("ts"), get("id.orig_h"), get("id.resp_h"), get("id.orig_p"), get("id.resp_p"), get("proto"), row, splitAnswers(get("answers")))
		if !ok {
			st.skip(n, "no usable time or addresses")
			return nil
		}
		m.Stamp(&e, n, 0, line)
		st.Events++
		return emit(e)
	})
	return st, err
}

func init() {
	Register(zeek{})
	detectors = append(detectors, func(first, head []byte) string {
		s := string(first)
		if strings.HasPrefix(s, "#separator") || (strings.HasPrefix(s, "{") && strings.Contains(s, `"id.orig_h"`)) {
			return "zeek"
		}
		return ""
	})
}
