// Package source turns evidence files into events. Each format has a Parser;
// Detect picks one from a file's first bytes when the operator names none.
package source

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/Vasant18/inquest/event"
)

// MaxLine is the longest line read; a longer one is counted and skipped.
const MaxLine = 64 << 10

// Meta is what a parser knows about the file besides its bytes.
type Meta struct {
	// Label names the source in events and citations, e.g. "authlog:web1/auth.log".
	Label string
	// Digest is the file's SHA-256, hex; it goes into every event ID.
	Digest string
	// Host is the host the file was taken from, for formats whose lines do not say.
	Host string
	// Year is the year of the first line, for syslog lines that carry none.
	Year int
	// Zone is the time zone of timestamps that carry none.
	Zone *time.Location
	// HostOf maps an address to the inventory host that owns it, or "".
	HostOf func(ip string) string
}

func (m Meta) zone() *time.Location {
	if m.Zone == nil {
		return time.UTC
	}
	return m.Zone
}

func (m Meta) hostOf(ip string) string {
	if m.HostOf == nil || ip == "" {
		return ""
	}
	return m.HostOf(ip)
}

// Stamp fills the fields every event gets from where it was read.
func (m Meta) Stamp(e *event.Event, line, sub int, raw string) {
	e.Raw = event.Raw{Source: m.Label, Line: line, Sub: sub, Text: raw}
	e.ID = event.ID(m.Digest, line, sub, raw)
	e.Source = m.Label
	if e.Host == "" {
		e.Host = m.Host
	}
	e.Time = e.Time.UTC()
}

// Stats counts what happened to a file's lines.
type Stats struct {
	Lines  int `json:"lines"`
	Events int `json:"events"`
	// Ignored lines parsed but say nothing an investigation uses.
	Ignored int `json:"ignored"`
	// Skipped lines did not parse.
	Skipped int `json:"skipped"`
	TooLong int `json:"too_long,omitempty"`
	// Examples holds the first few lines that did not parse, by number.
	Examples []string `json:"examples,omitempty"`
}

func (s *Stats) skip(n int, why string) {
	s.Skipped++
	if len(s.Examples) < 5 {
		s.Examples = append(s.Examples, fmt.Sprintf("line %d: %s", n, event.Cut(event.Printable(why), 200)))
	}
}

// Emit receives each event a parser reads. Returning an error stops the parse.
type Emit func(event.Event) error

// Parser reads one format.
type Parser interface {
	Name() string
	Parse(r io.Reader, m Meta, emit Emit) (Stats, error)
}

var parsers = map[string]Parser{}

// Register adds a parser; a later one with the same name replaces it.
func Register(p Parser) { parsers[p.Name()] = p }

// Get returns the parser with this name.
func Get(name string) (Parser, bool) {
	p, ok := parsers[name]
	return p, ok
}

// Names lists the parsers, sorted.
func Names() []string {
	var out []string
	for n := range parsers {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ErrUnknown is returned by Detect when no format matches.
var ErrUnknown = errors.New("not a format Inquest knows; name the parser")

// Detect picks a parser from the start of a file.
func Detect(head []byte) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(head))
	sc.Buffer(make([]byte, 0, 4096), len(head)+1)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		for _, d := range detectors {
			if name := d(line, head); name != "" {
				return name, nil
			}
		}
		break
	}
	return "", ErrUnknown
}

// detectors are tried in order on a file's first non-empty line.
var detectors []func(first, head []byte) string

// lines calls fn for each line, with its 1-based number. A line over MaxLine
// is passed with tooLong set and its text cut.
func lines(r io.Reader, fn func(n int, line string, tooLong bool) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	n := 0
	var buf []byte
	for {
		part, isPrefix, err := br.ReadLine()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		n++
		if !isPrefix {
			if err := fn(n, string(part), false); err != nil {
				return err
			}
			continue
		}
		buf = append(buf[:0], part...)
		long := false
		for isPrefix {
			part, isPrefix, err = br.ReadLine()
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			if !long {
				buf = append(buf, part...)
				if len(buf) > MaxLine {
					buf, long = buf[:MaxLine], true
				}
			}
			if err != nil {
				break
			}
		}
		if err := fn(n, string(buf), long); err != nil {
			return err
		}
	}
}
