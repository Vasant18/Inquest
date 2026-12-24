package cli

import (
	"io"
	"unicode/utf8"

	"github.com/Vasant18/inquest/event"
)

// safe wraps a writer so that nothing that is not plain text reaches it: control
// characters (the C0 and C1 sets and DEL), format characters such as bidi
// overrides and zero-width marks, line and paragraph separators and invalid
// bytes are written as \x1b or \u{202e}. Newlines are kept. It is the one place
// the command's output is made safe, so no field has to remember.
type safe struct {
	w       io.Writer
	pending []byte
}

func newSafe(w io.Writer) *safe { return &safe{w: w} }

func (s *safe) Write(p []byte) (int, error) {
	data := append(s.pending, p...)
	s.pending = nil
	// A character may be split across two writes: keep what could still become one.
	for i := len(data) - 1; i >= 0 && i >= len(data)-utf8.UTFMax+1; i-- {
		if utf8.RuneStart(data[i]) {
			if !utf8.FullRune(data[i:]) {
				s.pending, data = append([]byte(nil), data[i:]...), data[:i]
			}
			break
		}
	}
	if _, err := io.WriteString(s.w, clean(string(data))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Flush writes what was held back for want of the rest of a character.
func (s *safe) Flush() error {
	if len(s.pending) == 0 {
		return nil
	}
	_, err := io.WriteString(s.w, clean(string(s.pending)))
	s.pending = nil
	return err
}

// clean makes each line visible and keeps the line breaks.
func clean(text string) string {
	out := make([]byte, 0, len(text))
	start := 0
	for i := 0; i <= len(text); i++ {
		if i == len(text) || text[i] == '\n' {
			out = append(out, event.Visible(text[start:i])...)
			if i < len(text) {
				out = append(out, '\n')
			}
			start = i + 1
		}
	}
	return string(out)
}

// NewSafe is newSafe for tests.
func NewSafe(w io.Writer) *safe { return newSafe(w) }
