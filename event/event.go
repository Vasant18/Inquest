// Package event is the normalised form every parser produces: one Event per
// thing that happened, with a stable ID that points back at the raw line.
package event

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Kind is what an event records.
type Kind string

const (
	AuthFail       Kind = "auth.fail"
	AuthOK         Kind = "auth.ok"
	SessionOpen    Kind = "session.open"
	SessionClose   Kind = "session.close"
	Sudo           Kind = "sudo"
	PrivChange     Kind = "priv.change"
	Exec           Kind = "exec"
	FileRead       Kind = "file.read"
	FileWrite      Kind = "file.write"
	FileCreate     Kind = "file.create"
	FileDelete     Kind = "file.delete"
	FileRename     Kind = "file.rename"
	FileChmod      Kind = "file.chmod"
	AccountCreate  Kind = "account.create"
	AccountModify  Kind = "account.modify"
	ServiceChange  Kind = "service.change"
	NetConn        Kind = "net.conn"
	DNSQuery       Kind = "dns.query"
	LogTamper      Kind = "log.tamper"
	BackupSnapshot Kind = "backup.snapshot"
	IOC            Kind = "ioc"
)

// Kinds lists every kind, for validation and help text.
var Kinds = []Kind{AuthFail, AuthOK, SessionOpen, SessionClose, Sudo, PrivChange, Exec,
	FileRead, FileWrite, FileCreate, FileDelete, FileRename, FileChmod, AccountCreate,
	AccountModify, ServiceChange, NetConn, DNSQuery, LogTamper, BackupSnapshot, IOC}

// IsFile reports whether k is one of the file kinds.
func (k Kind) IsFile() bool { return strings.HasPrefix(string(k), "file.") }

// Raw is where an event came from: the source's label, the line number (for a
// JSON document, the element's ordinal), and the text itself.
type Raw struct {
	Source string `json:"source"`
	Line   int    `json:"line"`
	// Sub tells apart several events read from one line.
	Sub  int    `json:"sub,omitempty"`
	Text string `json:"text"`
}

// Event is one normalised fact. Fields that a format does not have stay empty.
type Event struct {
	ID     string    `json:"id"`
	Time   time.Time `json:"time"`
	Host   string    `json:"host,omitempty"`
	Source string    `json:"source"`
	Kind   Kind      `json:"kind"`

	User string `json:"user,omitempty"`
	UID  string `json:"uid,omitempty"`
	// AUID is the login user, which survives sudo and su.
	AUID string `json:"auid,omitempty"`

	PID  int    `json:"pid,omitempty"`
	PPID int    `json:"ppid,omitempty"`
	Exe  string `json:"exe,omitempty"`
	Cmd  string `json:"cmd,omitempty"`

	Path    string `json:"path,omitempty"`
	NewPath string `json:"new_path,omitempty"`

	SrcIP    string `json:"src_ip,omitempty"`
	SrcPort  int    `json:"src_port,omitempty"`
	DstIP    string `json:"dst_ip,omitempty"`
	DstPort  int    `json:"dst_port,omitempty"`
	Proto    string `json:"proto,omitempty"`
	BytesOut int64  `json:"bytes_out,omitempty"`
	BytesIn  int64  `json:"bytes_in,omitempty"`

	Domain  string   `json:"domain,omitempty"`
	Answers []string `json:"answers,omitempty"`

	Outcome string            `json:"outcome,omitempty"`
	Attrs   map[string]string `json:"attrs,omitempty"`
	Raw     Raw               `json:"raw"`
}

// IDLen is the length of an ID in bytes; its hex form is twice this.
const IDLen = 12

// ID names an event by its source's digest, its position and its raw text,
// so it is the same on every parse and changes if the source does.
func ID(digest string, line, sub int, raw string) string {
	h := sha256.New()
	h.Write([]byte(digest))
	h.Write([]byte{0})
	var n [16]byte
	binary.BigEndian.PutUint64(n[:8], uint64(line))
	binary.BigEndian.PutUint64(n[8:], uint64(sub))
	h.Write(n[:])
	h.Write([]byte(raw))
	return hex.EncodeToString(h.Sum(nil)[:IDLen])
}

// ValidID reports whether s has the form of an event ID.
func ValidID(s string) bool {
	if len(s) != 2*IDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Attr returns an attribute, or "".
func (e *Event) Attr(k string) string {
	if e.Attrs == nil {
		return ""
	}
	return e.Attrs[k]
}

// SetAttr sets an attribute, making the map when needed; an empty value is not stored.
func (e *Event) SetAttr(k, v string) {
	if v == "" {
		return
	}
	if e.Attrs == nil {
		e.Attrs = map[string]string{}
	}
	e.Attrs[k] = v
}

// Sort orders events by time, then ID, which is the order a case keeps.
func Sort(es []Event) {
	slices.SortStableFunc(es, Compare)
}

// Compare orders by time, then ID.
func Compare(a, b Event) int {
	if c := a.Time.Compare(b.Time); c != 0 {
		return c
	}
	return strings.Compare(a.ID, b.ID)
}

// Strings returns every text field, for search and for spotting text that
// reads like an instruction.
func (e *Event) Strings() []string {
	out := []string{e.Host, e.User, e.UID, e.AUID, e.Exe, e.Cmd, e.Path, e.NewPath, e.Domain, e.SrcIP, e.DstIP}
	out = append(out, e.Answers...)
	for _, k := range sortedKeys(e.Attrs) {
		out = append(out, e.Attrs[k])
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}

// Printable replaces control and format characters (which could drive a
// terminal or hide text from a reader) and invalid UTF-8 with '?'.
func Printable(s string) string {
	if isPlain(s) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || r == utf8.RuneError {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

// Visible shows what Printable would hide: control, format, line and
// paragraph separator characters and invalid bytes become \xNN or \u{NNNN}, so
// a reader can see them and they cannot drive a terminal or hide text.
func Visible(s string) string {
	if isPlain(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
			if r < 0x100 {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else {
				fmt.Fprintf(&b, `\u{%04x}`, r)
			}
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// IDText is Visible for text inside an identifier: a backslash is doubled too,
// so two different texts never give the same identifier.
func IDText(s string) string { return Visible(strings.ReplaceAll(s, `\`, `\\`)) }

func isPlain(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

// Cut shortens s to at most max bytes on a rune boundary, saying how much was
// left out.
func Cut(s string, max int) string {
	if len(s) <= max {
		return s
	}
	n := max
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…[" + itoa(len(s)-n) + " more bytes]"
}

// Truncated reports whether s ends with the note Cut leaves, and how many
// bytes it says were left out. A parser cuts a long field, so a reader that
// needs the whole of it must treat what follows as unknown, not as absent.
func Truncated(s string) (left int, cut bool) {
	const tail = " more bytes]"
	if !strings.HasSuffix(s, tail) {
		return 0, false
	}
	i := strings.LastIndex(s, "…[")
	if i < 0 {
		return 0, false
	}
	digits := s[i+len("…[") : len(s)-len(tail)]
	if digits == "" || len(digits) > 12 {
		return 0, false
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return 0, false
		}
		left = left*10 + int(c-'0')
	}
	return left, true
}

func itoa(n int) string {
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			break
		}
	}
	return string(b[i:])
}
