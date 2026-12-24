package source

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Vasant18/inquest/event"
)

type backups struct{}

func (backups) Name() string { return "backups" }

// maxDoc bounds a document read whole.
const maxDoc = 32 << 20

type brow struct {
	ID      string          `json:"id"`
	Host    string          `json:"host"`
	Asset   string          `json:"asset"`
	Time    json.RawMessage `json:"time"`
	Verdict string          `json:"verdict"`
	Notes   string          `json:"notes"`
}

func readDoc(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxDoc+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxDoc {
		return nil, fmt.Errorf("a document over %d MiB is not read", maxDoc>>20)
	}
	return b, nil
}

// Parse reads a snapshot catalog: a JSON array, or one object per line.
func (backups) Parse(r io.Reader, m Meta, emit Emit) (Stats, error) {
	var st Stats
	b, err := readDoc(r)
	if err != nil {
		return st, err
	}
	var items []json.RawMessage
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '[' {
		if err := json.Unmarshal(t, &items); err != nil {
			return st, fmt.Errorf("not a JSON array: %w", err)
		}
	} else {
		dec := json.NewDecoder(bytes.NewReader(b))
		for {
			var it json.RawMessage
			if err := dec.Decode(&it); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return st, fmt.Errorf("not JSON: %w", err)
			}
			items = append(items, it)
		}
	}
	for i, it := range items {
		st.Lines++
		var row brow
		if err := json.Unmarshal(it, &row); err != nil {
			st.skip(i+1, "not a snapshot record: "+err.Error())
			continue
		}
		t, ok := parseTime(row.Time)
		if row.ID == "" || !ok {
			st.skip(i+1, "a snapshot needs an id and a time")
			continue
		}
		e := event.Event{Kind: event.BackupSnapshot, Time: t, Host: clip(row.Host)}
		e.SetAttr("id", clip(row.ID))
		e.SetAttr("asset", clip(row.Asset))
		e.SetAttr("notes", clip(row.Notes))
		switch v := strings.ToLower(strings.TrimSpace(row.Verdict)); v {
		case "clean", "suspect", "infected":
			e.SetAttr("verdict", v)
		case "":
		default:
			e.SetAttr("verdict_raw", clip(row.Verdict))
		}
		var compact bytes.Buffer
		if json.Compact(&compact, it) != nil {
			compact.Reset()
			compact.Write(it)
		}
		raw := compact.String()
		if len(raw) > maxRaw {
			raw = event.Cut(raw, maxRaw)
		}
		m.Stamp(&e, i+1, 0, raw)
		st.Events++
		if err := emit(e); err != nil {
			return st, err
		}
	}
	return st, nil
}

func init() {
	Register(backups{})
	detectors = append(detectors, func(first, head []byte) string {
		t := bytes.TrimSpace(head)
		if len(t) > 0 && t[0] == '[' && (bytes.Contains(head, []byte(`"verdict"`)) || bytes.Contains(head, []byte(`"asset"`))) {
			return "backups"
		}
		s := string(first)
		if strings.HasPrefix(s, "{") && strings.Contains(s, `"asset"`) && strings.Contains(s, `"id"`) {
			return "backups"
		}
		return ""
	})
}
