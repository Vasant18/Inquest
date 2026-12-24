package source

import (
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/Vasant18/inquest/event"
)

type fileEvents struct{}

func (fileEvents) Name() string { return "files" }

// frow is one line of a file-event export: what a file monitor (fanotify,
// osquery, an EDR) reports.
type frow struct {
	TS      json.RawMessage `json:"ts"`
	Host    string          `json:"host"`
	Op      string          `json:"op"`
	Path    string          `json:"path"`
	NewPath string          `json:"new_path"`
	PID     json.Number     `json:"pid"`
	UID     json.Number     `json:"uid"`
	User    string          `json:"user"`
	Exe     string          `json:"exe"`
	Cmd     string          `json:"cmd"`
	SHA256  string          `json:"sha256"`
	Size    json.Number     `json:"size"`
	Mode    string          `json:"mode"`
}

var fileOps = map[string]event.Kind{
	"create": event.FileCreate, "created": event.FileCreate,
	"write": event.FileWrite, "modify": event.FileWrite, "modified": event.FileWrite, "close_write": event.FileWrite, "open_write": event.FileWrite,
	"read": event.FileRead, "open": event.FileRead, "access": event.FileRead,
	"delete": event.FileDelete, "deleted": event.FileDelete, "unlink": event.FileDelete, "remove": event.FileDelete,
	"rename": event.FileRename, "move": event.FileRename, "moved": event.FileRename,
	"chmod": event.FileChmod, "attrib": event.FileChmod, "setattr": event.FileChmod,
}

// parseTime reads an epoch number (seconds, with a fraction) or an RFC 3339 string.
func parseTime(raw json.RawMessage) (time.Time, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return time.Time{}, false
	}
	if strings.HasPrefix(s, `"`) {
		var str string
		if json.Unmarshal(raw, &str) != nil {
			return time.Time{}, false
		}
		if t, err := time.Parse(time.RFC3339Nano, str); err == nil {
			return t.UTC(), sane(t)
		}
		return epoch(str)
	}
	return epoch(s)
}

func (fileEvents) Parse(r io.Reader, m Meta, emit Emit) (Stats, error) {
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
		var f frow
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			st.skip(n, "not JSON: "+err.Error())
			return nil
		}
		kind, ok := fileOps[strings.ToLower(f.Op)]
		t, tok := parseTime(f.TS)
		if !ok || !tok || f.Path == "" {
			st.skip(n, "no usable op, time or path")
			return nil
		}
		e := event.Event{Kind: kind, Time: t, Host: clip(f.Host), Path: clip(f.Path), NewPath: clip(f.NewPath),
			PID: atoi(f.PID.String()), UID: f.UID.String(), User: clip(f.User), Exe: clip(f.Exe), Cmd: clip(f.Cmd), Outcome: "success"}
		if kind == event.FileRename && e.NewPath == "" {
			st.skip(n, "a rename without new_path")
			return nil
		}
		e.SetAttr("sha256", strings.ToLower(clip(f.SHA256)))
		e.SetAttr("size", f.Size.String())
		e.SetAttr("mode", clip(f.Mode))
		m.Stamp(&e, n, 0, line)
		st.Events++
		return emit(e)
	})
	return st, err
}

func init() {
	Register(fileEvents{})
	detectors = append(detectors, func(first, head []byte) string {
		s := string(first)
		if strings.HasPrefix(s, "{") && strings.Contains(s, `"op"`) && strings.Contains(s, `"path"`) {
			return "files"
		}
		return ""
	})
}
