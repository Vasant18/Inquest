package source

import (
	"encoding/json"
	"io"
	"strings"
)

type journald struct{}

func (journald) Name() string { return "journald" }

// jrec is one line of `journalctl -o json`. Journal fields are strings,
// except that a value which is not valid UTF-8 is an array of byte values.
type jrec struct {
	Realtime string          `json:"__REALTIME_TIMESTAMP"`
	Hostname string          `json:"_HOSTNAME"`
	PID      string          `json:"_PID"`
	Ident    string          `json:"SYSLOG_IDENTIFIER"`
	Comm     string          `json:"_COMM"`
	Message  json.RawMessage `json:"MESSAGE"`
	Unit     string          `json:"UNIT"`
}

func jtext(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, true
	}
	var bytes []int
	if json.Unmarshal(raw, &bytes) == nil {
		b := make([]byte, 0, len(bytes))
		for _, v := range bytes {
			if v < 0 || v > 255 {
				return "", false
			}
			b = append(b, byte(v))
		}
		return strings.ToValidUTF8(string(b), "?"), true
	}
	return "", false
}

// Parse reads journalctl's JSON output. Its messages are the ones syslog
// carries, so they go through the same reading as the auth log.
func (journald) Parse(r io.Reader, m Meta, emit Emit) (Stats, error) {
	var st Stats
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
		var j jrec
		if err := json.Unmarshal([]byte(line), &j); err != nil {
			st.skip(n, "not JSON: "+err.Error())
			return nil
		}
		us, err := parseMicros(j.Realtime)
		if err != nil {
			st.skip(n, "no usable __REALTIME_TIMESTAMP")
			return nil
		}
		msg, ok := jtext(j.Message)
		if !ok {
			st.Ignored++
			return nil
		}
		prog := j.Ident
		if prog == "" {
			prog = j.Comm
		}
		e, ok := interpret(prog, msg)
		if !ok {
			st.Ignored++
			return nil
		}
		e.Time, e.Host, e.PID = us, clip(j.Hostname), atoi(j.PID)
		if e.Exe == "" {
			e.Exe = clip(prog)
		}
		m.Stamp(&e, n, 0, line)
		st.Events++
		return emit(e)
	})
	return st, err
}

func init() {
	Register(journald{})
	detectors = append(detectors, func(first, head []byte) string {
		if len(first) > 0 && first[0] == '{' && strings.Contains(string(first), `"__REALTIME_TIMESTAMP"`) {
			return "journald"
		}
		return ""
	})
}
