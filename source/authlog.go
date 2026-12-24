package source

import (
	"io"
	"strings"
)

type authlog struct{}

func (authlog) Name() string { return "authlog" }

// Parse reads syslog auth logs (/var/log/auth.log, /var/log/secure) in the
// classic, RFC 3339-stamped and RFC 5424 forms.
func (authlog) Parse(r io.Reader, m Meta, emit Emit) (Stats, error) {
	var st Stats
	clk := &clock{year: m.Year, zone: m.zone()}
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
		h, ok := clk.parseHeader(line)
		if !ok {
			st.skip(n, "not a syslog line: "+line)
			return nil
		}
		e, ok := interpret(h.prog, h.msg)
		if !ok {
			st.Ignored++
			return nil
		}
		e.Time, e.Host, e.PID = h.time, clip(h.host), h.pid
		if e.Exe == "" {
			e.Exe = clip(h.prog)
		}
		m.Stamp(&e, n, 0, line)
		st.Events++
		return emit(e)
	})
	return st, err
}

func init() {
	Register(authlog{})
	detectors = append(detectors, func(first, head []byte) string {
		if looksLikeSyslog(string(first)) {
			return "authlog"
		}
		return ""
	})
}
