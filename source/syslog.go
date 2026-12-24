package source

import (
	"regexp"
	"time"
)

var months = map[string]time.Month{
	"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
	"Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

var (
	reClassic = regexp.MustCompile(`^(?:<\d{1,3}>)?([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d:\d\d:\d\d) (\S+) ([^\s\[:]+)(?:\[(\d+)\])?: ?(.*)$`)
	reISO     = regexp.MustCompile(`^(?:<\d{1,3}>)?(\d{4}-\d\d-\d\dT\S+) (\S+) ([^\s\[:]+)(?:\[(\d+)\])?: ?(.*)$`)
	re5424    = regexp.MustCompile(`^<\d{1,3}>\d (\S+) (\S+) (\S+) (\S+) (\S+) (?:-|\[.*?\]) ?(.*)$`)
)

// clock turns syslog's year-less timestamps into times. Months running
// backwards by more than half a year mean the file crossed a year end.
type clock struct {
	year  int
	zone  *time.Location
	last  time.Month
	begun bool
}

func (c *clock) classic(mon, day, hms string) (time.Time, bool) {
	m, ok := months[mon]
	if !ok {
		return time.Time{}, false
	}
	if c.begun && c.last-m > 6 {
		c.year++
	}
	c.last, c.begun = m, true
	t, err := time.ParseInLocation("2006 Jan 2 15:04:05", itoa4(c.year)+" "+mon+" "+day+" "+hms, c.zone)
	if err != nil || !sane(t) {
		return time.Time{}, false
	}
	return t, true
}

func itoa4(n int) string {
	b := []byte("0000")
	for i := 3; i >= 0 && n > 0; i-- {
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b)
}

// header is the part of a syslog line before the message.
type header struct {
	time time.Time
	host string
	prog string
	pid  int
	msg  string
}

// parseHeader reads RFC 3164, RFC 3339-stamped and RFC 5424 lines.
func (c *clock) parseHeader(line string) (header, bool) {
	if m := reClassic.FindStringSubmatch(line); m != nil {
		t, ok := c.classic(m[1], m[2], m[3])
		if !ok {
			return header{}, false
		}
		return header{t, m[4], m[5], atoi(m[6]), m[7]}, true
	}
	if m := reISO.FindStringSubmatch(line); m != nil {
		t, err := time.Parse(time.RFC3339Nano, m[1])
		if err != nil || !sane(t) {
			return header{}, false
		}
		return header{t, m[2], m[3], atoi(m[4]), m[5]}, true
	}
	if m := re5424.FindStringSubmatch(line); m != nil {
		t, err := time.Parse(time.RFC3339Nano, m[1])
		if err != nil || !sane(t) {
			return header{}, false
		}
		return header{t, m[2], m[3], atoi(m[4]), m[6]}, true
	}
	return header{}, false
}

// looksLikeSyslog is used by format detection.
func looksLikeSyslog(line string) bool {
	return reClassic.MatchString(line) || reISO.MatchString(line) || re5424.MatchString(line)
}
