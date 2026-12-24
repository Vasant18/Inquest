package source

import (
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/inquest/event"
)

// maxRaw bounds the raw text an event keeps for citations.
const maxRaw = 8 << 10

// MaxField bounds any single text field an event takes from evidence.
const MaxField = 4 << 10

func clip(s string) string {
	if len(s) <= MaxField {
		return s
	}
	return event.Cut(s, MaxField)
}

// canonIP returns the canonical text of an address, or "" if s is not one.
func canonIP(s string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return a.Unmap().String()
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 1<<31 {
		return 0
	}
	return n
}

func atoi64(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func port(s string) int {
	n := atoi(s)
	if n > 65535 {
		return 0
	}
	return n
}

// epoch turns seconds with an optional fraction into a time, without going
// through float64 so nanoseconds survive.
func epoch(s string) (time.Time, bool) {
	whole, frac, _ := strings.Cut(strings.TrimSpace(s), ".")
	sec, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || sec < 0 || sec > 4102444800 {
		return time.Time{}, false
	}
	var ns int64
	if frac != "" {
		if len(frac) > 9 {
			frac = frac[:9]
		}
		n, err := strconv.ParseInt(frac, 10, 64)
		if err != nil || n < 0 {
			return time.Time{}, false
		}
		for i := len(frac); i < 9; i++ {
			n *= 10
		}
		ns = n
	}
	return time.Unix(sec, ns).UTC(), true
}

// unhex decodes an upper- or lower-case hex string, refusing anything over max bytes.
func unhex(s string, max int) ([]byte, bool) {
	if len(s) == 0 || len(s)/2 > max {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	return b, err == nil
}

// base returns the last path element.
func base(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// firstWord returns the first space-separated word.
func firstWord(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i]
	}
	return s
}

// parseMicros reads journald's microseconds since the epoch.
func parseMicros(s string) (time.Time, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > 4102444800*1_000_000 {
		return time.Time{}, strconv.ErrSyntax
	}
	return time.Unix(n/1_000_000, (n%1_000_000)*1000).UTC(), nil
}

// sane reports whether t is a time evidence could plausibly carry.
func sane(t time.Time) bool { return t.Year() >= 1970 && t.Year() <= 2100 }
