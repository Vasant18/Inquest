// Package casefile keeps an investigation's evidence in a directory: what
// files were read and how, and every event they gave. Verify re-reads the
// files and checks nothing changed since.
package casefile

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/inquest/event"
	"github.com/Vasant18/inquest/source"
)

// MaxEvents bounds a case, so a hostile or runaway file cannot exhaust memory.
const MaxEvents = 10_000_000

// Meta is case.json.
type Meta struct {
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
	// Hosts maps each inventory host to its addresses.
	Hosts map[string][]string `json:"hosts,omitempty"`
}

// Source is one evidence file, as it was read.
type Source struct {
	Path   string       `json:"path"`
	Label  string       `json:"label"`
	SHA256 string       `json:"sha256"`
	Size   int64        `json:"size"`
	Parser string       `json:"parser"`
	Host   string       `json:"host,omitempty"`
	Year   int          `json:"year,omitempty"`
	Zone   string       `json:"zone,omitempty"`
	Stats  source.Stats `json:"stats"`
	// Binding ties the settings a file is parsed with to the file itself; see binding.
	Binding string `json:"binding"`
}

// Case is a loaded case.
type Case struct {
	Dir     string
	Meta    Meta
	Sources []Source
	Events  []event.Event

	index map[string]int
	ips   map[string]string
}

// Options say how to read one file; empty fields are worked out.
type Options struct {
	Parser string
	Host   string
	Year   int
	Zone   string
}

const (
	metaFile    = "case.json"
	sourcesFile = "sources.json"
	eventsFile  = "events.jsonl"
	notesFile   = "notes.jsonl"
)

// Create makes a new case in dir, which must not hold one already.
func Create(dir, name string, hosts map[string][]string) (*Case, error) {
	if _, err := os.Stat(filepath.Join(dir, metaFile)); err == nil {
		return nil, fmt.Errorf("%s already holds a case", dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	for h, addrs := range hosts {
		for _, a := range addrs {
			if _, err := netip.ParseAddr(a); err != nil {
				return nil, fmt.Errorf("host %s: %q is not an address", h, a)
			}
		}
	}
	c := &Case{Dir: dir, Meta: Meta{Name: name, Created: time.Now().UTC().Truncate(time.Second), Hosts: hosts}}
	if err := c.reindex(); err != nil {
		return nil, err
	}
	if err := writeJSON(filepath.Join(dir, metaFile), c.Meta); err != nil {
		return nil, err
	}
	return c, c.Save()
}

// Open loads a case.
func Open(dir string) (*Case, error) {
	c := &Case{Dir: dir}
	if err := readJSON(filepath.Join(dir, metaFile), &c.Meta); err != nil {
		return nil, fmt.Errorf("%s is not a case: %w", dir, err)
	}
	if err := readJSON(filepath.Join(dir, sourcesFile), &c.Sources); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.Open(filepath.Join(dir, eventsFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if f != nil {
		defer f.Close()
		dec := json.NewDecoder(bufio.NewReaderSize(f, 1<<20))
		for {
			var e event.Event
			if err := dec.Decode(&e); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return nil, fmt.Errorf("%s: %w", eventsFile, err)
			}
			if len(c.Events) >= MaxEvents {
				return nil, fmt.Errorf("%s holds more than %d events", eventsFile, MaxEvents)
			}
			c.Events = append(c.Events, e)
		}
	}
	if err := c.reindex(); err != nil {
		return nil, fmt.Errorf("%s: %w", eventsFile, err)
	}
	return c, nil
}

// reindex rebuilds the lookups. A repeated event ID is refused: Verify and
// every citation go by ID, so two events with one ID would shadow each other.
func (c *Case) reindex() error {
	c.index = make(map[string]int, len(c.Events))
	var dup error
	for i, e := range c.Events {
		if _, seen := c.index[e.ID]; seen && dup == nil {
			dup = fmt.Errorf("event %s appears more than once", e.ID)
		}
		c.index[e.ID] = i
	}
	c.ips = map[string]string{}
	for h, addrs := range c.Meta.Hosts {
		for _, a := range addrs {
			if p, err := netip.ParseAddr(a); err == nil {
				c.ips[p.Unmap().String()] = h
			}
		}
	}
	return dup
}

// HostOf returns the inventory host that owns an address, or "".
func (c *Case) HostOf(ip string) string {
	p, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	return c.ips[p.Unmap().String()]
}

// AddressesOf returns a host's inventory addresses.
func (c *Case) AddressesOf(host string) []string { return c.Meta.Hosts[host] }

// Event returns the event with this ID.
func (c *Case) Event(id string) (*event.Event, bool) {
	i, ok := c.index[id]
	if !ok {
		return nil, false
	}
	return &c.Events[i], true
}

// Add reads one evidence file into the case. Call Save to keep it.
func (c *Case) Add(path string, o Options) (Source, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return Source{}, err
	}
	sum, size, head, err := digest(abs)
	if err != nil {
		return Source{}, err
	}
	for _, s := range c.Sources {
		if s.SHA256 == sum {
			return Source{}, fmt.Errorf("%s is already in the case, as %s", path, s.Label)
		}
	}
	if o.Parser == "" {
		if o.Parser, err = source.Detect(head); err != nil {
			return Source{}, fmt.Errorf("%s: %w", path, err)
		}
	}
	if _, ok := source.Get(o.Parser); !ok {
		return Source{}, fmt.Errorf("no parser %q (have %s)", o.Parser, strings.Join(source.Names(), ", "))
	}
	if o.Year == 0 {
		o.Year = c.Meta.Created.Year()
	}
	if o.Zone == "" {
		o.Zone = "UTC"
	}
	s := Source{Path: abs, SHA256: sum, Size: size, Parser: o.Parser, Host: o.Host, Year: o.Year, Zone: o.Zone}
	s.Label = c.label(s)
	s.Binding = c.binding(s)
	evs, stats, err := c.parse(s)
	if err != nil {
		return Source{}, fmt.Errorf("%s: %w", path, err)
	}
	if len(c.Events)+len(evs) > MaxEvents {
		return Source{}, fmt.Errorf("%s: the case would hold more than %d events", path, MaxEvents)
	}
	s.Stats = stats
	merged := slices.Concat(c.Events, evs)
	event.Sort(merged)
	sources := append(slices.Clone(c.Sources), s)
	old := *c
	c.Events, c.Sources = merged, sources
	if err := c.reindex(); err != nil {
		*c = old
		return Source{}, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// binding is a hash over everything that decides how a file is read: its
// digest, its label, and the parser, host, year, zone and host inventory used.
// Verify re-parses with the recorded settings, so without this an edit to a
// setting, with the events rewritten to match, would pass. It is not a secret:
// someone who rewrites the whole case directory consistently can recompute it.
func (c *Case) binding(s Source) string {
	h := sha256.New()
	h.Write([]byte("inquest source v1\x00"))
	for _, f := range []string{s.SHA256, s.Label, s.Parser, s.Host, strconv.Itoa(s.Year), s.Zone, c.inventoryText()} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		h.Write(n[:])
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// inventoryText is the host inventory in a fixed order.
func (c *Case) inventoryText() string {
	hosts := make([]string, 0, len(c.Meta.Hosts))
	for h := range c.Meta.Hosts {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	var b strings.Builder
	for _, h := range hosts {
		addrs := c.Meta.Hosts[h]
		fmt.Fprintf(&b, "%d:%s=%d:%s;", len(h), h, len(addrs), strings.Join(addrs, ","))
	}
	return b.String()
}

func (c *Case) label(s Source) string {
	base := s.Parser + ":"
	if s.Host != "" {
		base += s.Host + "/"
	}
	base += filepath.Base(s.Path)
	label, n := base, 1
	for slices.ContainsFunc(c.Sources, func(x Source) bool { return x.Label == label }) {
		n++
		label = fmt.Sprintf("%s#%d", base, n)
	}
	return label
}

func (c *Case) parse(s Source) ([]event.Event, source.Stats, error) {
	p, ok := source.Get(s.Parser)
	if !ok {
		return nil, source.Stats{}, fmt.Errorf("no parser %q", s.Parser)
	}
	zone, err := LoadZone(s.Zone)
	if err != nil {
		return nil, source.Stats{}, err
	}
	f, err := os.Open(s.Path)
	if err != nil {
		return nil, source.Stats{}, err
	}
	defer f.Close()
	meta := source.Meta{Label: s.Label, Digest: s.SHA256, Host: s.Host, Year: s.Year, Zone: zone, HostOf: c.HostOf}
	var evs []event.Event
	h := sha256.New()
	stats, err := p.Parse(io.TeeReader(f, h), meta, func(e event.Event) error {
		if len(evs) >= MaxEvents {
			return fmt.Errorf("more than %d events in one file", MaxEvents)
		}
		evs = append(evs, e)
		return nil
	})
	if err != nil {
		return nil, stats, err
	}
	// The parser may stop early; the digest must cover the whole file.
	if _, err := io.Copy(h, f); err != nil {
		return nil, stats, err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != s.SHA256 {
		return nil, stats, fmt.Errorf("the file changed while it was read")
	}
	stats.Events = len(evs)
	return evs, stats, nil
}

// LoadZone reads "UTC", an IANA name, or an offset like "+05:30".
func LoadZone(z string) (*time.Location, error) {
	if z == "" || z == "UTC" || z == "Z" {
		return time.UTC, nil
	}
	if len(z) == 6 && (z[0] == '+' || z[0] == '-') && z[3] == ':' {
		t, err := time.Parse("-07:00", z)
		if err == nil {
			_, off := t.Zone()
			return time.FixedZone(z, off), nil
		}
	}
	loc, err := time.LoadLocation(z)
	if err != nil {
		return nil, fmt.Errorf("zone %q: %w", z, err)
	}
	return loc, nil
}

func digest(path string) (sum string, size int64, head []byte, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", 0, nil, err
	}
	if !st.Mode().IsRegular() {
		return "", 0, nil, fmt.Errorf("%s is not a regular file", path)
	}
	h := sha256.New()
	head = make([]byte, 8192)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	h.Write(head)
	m, err := io.Copy(h, f)
	if err != nil {
		return "", 0, nil, err
	}
	return hex.EncodeToString(h.Sum(nil)), int64(n) + m, head, nil
}

// Save writes the sources and events. Each file is replaced whole.
func (c *Case) Save() error {
	if err := writeJSON(filepath.Join(c.Dir, sourcesFile), c.Sources); err != nil {
		return err
	}
	return writeFile(filepath.Join(c.Dir, eventsFile), func(w *bufio.Writer) error {
		enc := json.NewEncoder(w)
		for i := range c.Events {
			if err := enc.Encode(&c.Events[i]); err != nil {
				return err
			}
		}
		return nil
	})
}

// Problem is one thing Verify found wrong.
type Problem struct {
	Source string `json:"source,omitempty"`
	What   string `json:"what"`
}

// Verify re-reads every source and checks its digest and settings, that the
// events the case holds are exactly the ones the sources give, and that no
// event ID is held twice.
func (c *Case) Verify() []Problem {
	var out []Problem
	want := map[string]bool{}
	held := map[string]int{}
	for _, e := range c.Events {
		held[e.ID]++
	}
	for id, n := range held {
		if n > 1 {
			out = append(out, Problem{What: fmt.Sprintf("event %s appears %d times", id, n)})
		}
	}
	// Events of a source already reported as unreadable or changed are not
	// reported again one by one.
	failed := map[string]bool{}
	total, allRead := 0, true
	bad := func(label, what string) {
		out = append(out, Problem{label, what})
		failed[label] = true
		allRead = false
	}
	for _, s := range c.Sources {
		sum, size, _, err := digest(s.Path)
		switch {
		case err != nil:
			bad(s.Label, "cannot be read: "+err.Error())
			continue
		case sum != s.SHA256:
			bad(s.Label, "has changed since it was taken: its digest is now "+sum[:16])
			continue
		case size != s.Size:
			bad(s.Label, "has changed size")
			continue
		case s.Binding != c.binding(s):
			bad(s.Label, "its settings (parser, host, year, zone, label or the host inventory) differ from what was recorded when it was taken")
			continue
		}
		evs, _, err := c.parse(s)
		if err != nil {
			bad(s.Label, "does not parse any more: "+err.Error())
			continue
		}
		total += len(evs)
		for _, e := range evs {
			want[e.ID] = true
			got, ok := c.Event(e.ID)
			if !ok {
				out = append(out, Problem{s.Label, fmt.Sprintf("event %s (line %d) is missing from the case", e.ID, e.Raw.Line)})
				continue
			}
			if !sameEvent(*got, e) {
				out = append(out, Problem{s.Label, fmt.Sprintf("event %s (line %d) was edited", e.ID, e.Raw.Line)})
			}
		}
	}
	for _, e := range c.Events {
		if !want[e.ID] && !failed[e.Source] {
			out = append(out, Problem{e.Source, fmt.Sprintf("event %s comes from no source", e.ID)})
		}
	}
	if allRead && len(c.Events) != total {
		out = append(out, Problem{What: fmt.Sprintf("the case holds %d events, but re-reading its sources gives %d", len(c.Events), total)})
	}
	if len(out) > 1000 {
		out = append(out[:1000], Problem{What: fmt.Sprintf("and %d more", len(out)-1000)})
	}
	return out
}

func sameEvent(a, b event.Event) bool {
	ja, err1 := json.Marshal(a)
	jb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(ja) == string(jb)
}

// Note is one line of notes.jsonl.
type Note struct {
	Time time.Time       `json:"time"`
	Kind string          `json:"kind"`
	Body json.RawMessage `json:"body"`
}

// AppendNote adds a note to notes.jsonl.
func (c *Case) AppendNote(kind string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	line, err := json.Marshal(Note{Time: time.Now().UTC(), Kind: kind, Body: b})
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(c.Dir, notesFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func writeJSON(path string, v any) error {
	return writeFile(path, func(w *bufio.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	})
}

func writeFile(path string, fill func(*bufio.Writer) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	w := bufio.NewWriterSize(tmp, 1<<20)
	if err := fill(w); err != nil {
		tmp.Close()
		return err
	}
	if err := w.Flush(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
