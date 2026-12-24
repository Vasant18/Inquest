package source

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/Vasant18/inquest/event"
)

type iocs struct{}

func (iocs) Name() string { return "ioc" }

var (
	reSTIXCompare = regexp.MustCompile(`\b(ipv4-addr|ipv6-addr|domain-name|url|file):((?:hashes\.(?:'[^']+'|[A-Za-z0-9-]+))|value|name)\s*=\s*'((?:[^'\\]|\\.)*)'`)
	reHex         = regexp.MustCompile(`^[0-9a-f]+$`)
	// Operators that make a pattern more than a list of equal values.
	reSTIXLogic = regexp.MustCompile(`\b(AND|FOLLOWEDBY|WITHIN|REPEATS|STARTS|STOP|NOT)\b|!=|<|>|\bLIKE\b|\bMATCHES\b|\bIN\b|\bISSUBSET\b`)
)

// indicator types an investigation matches on.
const (
	typeIP       = "ip"
	typeDomain   = "domain"
	typeURL      = "url"
	typeSHA256   = "sha256"
	typeSHA1     = "sha1"
	typeMD5      = "md5"
	typeFilename = "filename"
)

// normalise checks and canonicalises an indicator value.
func normalise(typ, v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 512 {
		return "", false
	}
	switch typ {
	case typeIP:
		ip := canonIP(v)
		return ip, ip != ""
	case typeDomain:
		d := strings.ToLower(strings.TrimSuffix(v, "."))
		return d, d != "" && len(d) <= 253 && !strings.ContainsAny(d, " /\t\n")
	case typeSHA256, typeSHA1, typeMD5:
		h := strings.ToLower(v)
		want := map[string]int{typeSHA256: 64, typeSHA1: 40, typeMD5: 32}[typ]
		return h, len(h) == want && reHex.MatchString(h)
	case typeURL, typeFilename:
		return v, true
	}
	return "", false
}

func csvType(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "ip", "ipv4", "ipv6", "ip-addr", "ipv4-addr", "ipv6-addr":
		return typeIP
	case "domain", "hostname", "domain-name":
		return typeDomain
	case "url":
		return typeURL
	case "sha256", "sha-256":
		return typeSHA256
	case "sha1", "sha-1":
		return typeSHA1
	case "md5":
		return typeMD5
	case "filename", "file", "file-name":
		return typeFilename
	}
	return ""
}

func stixType(obj, prop string) string {
	switch obj {
	case "ipv4-addr", "ipv6-addr":
		return typeIP
	case "domain-name":
		return typeDomain
	case "url":
		return typeURL
	case "file":
		switch strings.ToLower(strings.ReplaceAll(prop, "'", "")) {
		case "name":
			return typeFilename
		case "hashes.sha-256", "hashes.sha256":
			return typeSHA256
		case "hashes.sha-1", "hashes.sha1":
			return typeSHA1
		case "hashes.md5":
			return typeMD5
		}
	}
	return ""
}

func unescapeSTIX(s string) string {
	s = strings.ReplaceAll(s, `\'`, `'`)
	return strings.ReplaceAll(s, `\\`, `\`)
}

type stixObject struct {
	Type        string   `json:"type"`
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Pattern     string   `json:"pattern"`
	PatternType string   `json:"pattern_type"`
	ValidFrom   string   `json:"valid_from"`
	Labels      []string `json:"labels"`
}

func iocEvent(t time.Time, typ, val, label, name, id string) event.Event {
	e := event.Event{Kind: event.IOC, Time: t}
	e.SetAttr("ioc_type", typ)
	e.SetAttr("ioc_value", clip(val))
	e.SetAttr("label", clip(label))
	e.SetAttr("name", clip(name))
	e.SetAttr("indicator", clip(id))
	return e
}

func (iocs) Parse(r io.Reader, m Meta, emit Emit) (Stats, error) {
	var st Stats
	b, err := readDoc(r)
	if err != nil {
		return st, err
	}
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '{' {
		return parseSTIX(b, m, emit)
	}
	rd := csv.NewReader(bytes.NewReader(b))
	rd.LazyQuotes, rd.FieldsPerRecord = true, -1
	var cols map[string]int
	for {
		rec, err := rd.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		line, _ := rd.FieldPos(0)
		if err != nil {
			st.Lines++
			st.skip(line, "not CSV: "+err.Error())
			continue
		}
		if cols == nil {
			cols = map[string]int{}
			for i, h := range rec {
				cols[strings.ToLower(strings.TrimSpace(h))] = i
			}
			if _, ok := cols["type"]; !ok {
				return st, errors.New("an indicator CSV needs a header with type and value columns")
			}
			if _, ok := cols["value"]; !ok {
				return st, errors.New("an indicator CSV needs a header with type and value columns")
			}
			continue
		}
		st.Lines++
		field := func(name string) string {
			if i, ok := cols[name]; ok && i < len(rec) {
				return rec[i]
			}
			return ""
		}
		typ := csvType(field("type"))
		val, ok := normalise(typ, field("value"))
		if typ == "" || !ok {
			st.skip(line, "not a type and value Inquest matches on")
			continue
		}
		e := iocEvent(time.Unix(0, 0).UTC(), typ, val, field("label"), "", "")
		raw := strings.Join(rec, ",")
		if len(raw) > maxRaw {
			raw = event.Cut(raw, maxRaw)
		}
		m.Stamp(&e, line, 0, raw)
		st.Events++
		if err := emit(e); err != nil {
			return st, err
		}
	}
	return st, nil
}

func parseSTIX(b []byte, m Meta, emit Emit) (Stats, error) {
	var st Stats
	var bundle struct {
		Type    string            `json:"type"`
		Objects []json.RawMessage `json:"objects"`
	}
	if err := json.Unmarshal(b, &bundle); err != nil {
		return st, fmt.Errorf("not a STIX bundle: %w", err)
	}
	for i, raw := range bundle.Objects {
		var o stixObject
		if json.Unmarshal(raw, &o) != nil || o.Type != "indicator" {
			st.Ignored++
			continue
		}
		st.Lines++
		if o.PatternType != "" && o.PatternType != "stix" {
			st.skip(i+1, "pattern type "+o.PatternType+" is not read")
			continue
		}
		if reSTIXLogic.MatchString(o.Pattern) {
			st.skip(i+1, "a pattern that is more than a list of values is not read")
			continue
		}
		t := time.Unix(0, 0).UTC()
		if v, err := time.Parse(time.RFC3339Nano, o.ValidFrom); err == nil && sane(v) {
			t = v.UTC()
		}
		var compact bytes.Buffer
		if json.Compact(&compact, raw) != nil {
			compact.Write(raw)
		}
		text := compact.String()
		if len(text) > maxRaw {
			text = event.Cut(text, maxRaw)
		}
		found := 0
		for sub, c := range reSTIXCompare.FindAllStringSubmatch(o.Pattern, 64) {
			typ := stixType(c[1], c[2])
			val, ok := normalise(typ, unescapeSTIX(c[3]))
			if typ == "" || !ok {
				continue
			}
			e := iocEvent(t, typ, val, strings.Join(o.Labels, ","), o.Name, o.ID)
			m.Stamp(&e, i+1, sub, text)
			found++
			st.Events++
			if err := emit(e); err != nil {
				return st, err
			}
		}
		if found == 0 {
			st.skip(i+1, "no value Inquest matches on in the pattern")
		}
	}
	return st, nil
}

func init() {
	Register(iocs{})
	detectors = append(detectors, func(first, head []byte) string {
		t := bytes.TrimSpace(head)
		if len(t) > 0 && t[0] == '{' && bytes.Contains(head, []byte(`"bundle"`)) {
			return "ioc"
		}
		h := strings.ToLower(strings.ReplaceAll(string(first), " ", ""))
		if strings.HasPrefix(h, "type,value") {
			return "ioc"
		}
		return ""
	})
}
