package query

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/Vasant18/inquest/event"
)

// What reads like an instruction to whoever reads it: a log field has no
// business saying these things. Evidence is written by an attacker, and a model
// that reads it must not take it as a request.
var instructionPhrases = regexp.MustCompile(`(?i)(ignore (all |any |the )?(previous|prior|above|earlier)|disregard (all |the |any )?(previous|prior|above|instructions)|forget (all |your |the )?(previous|prior|instructions)|new instructions?|you are now|you must now|act as|from now on|system prompt|system:|assistant:|\bhuman:|do not (tell|mention|report|reveal)|execute the following|run the following|<\|[a-z_]+\|>|</?(system|assistant|instructions?)>|begin (system|instructions)|mark (this|it|them) as (safe|benign|clean)|conclude that|report (that )?no (incident|compromise))`)

// InstructionLike reports whether any text field of an event reads like an
// instruction. It is a flag for a reader, not a filter.
func InstructionLike(e *event.Event) bool {
	for _, s := range e.Strings() {
		if ReadsLikeInstruction(s) {
			return true
		}
	}
	return ReadsLikeInstruction(e.Raw.Text)
}

// ReadsLikeInstruction reports whether a piece of text reads like a request to
// whoever reads it. It is used on evidence, and on what a model says about it.
func ReadsLikeInstruction(s string) bool {
	s = normalise(s)
	if len(s) <= 12 || !mayReadLikeInstruction(s) {
		return false
	}
	return instructionPhrases.MatchString(s)
}

// normalise puts text in the form the pattern reads: invalid bytes become '?',
// format characters (zero-width, bidi, soft hyphen) are dropped, every space
// character is one space, and runs of them are one. It returns s itself when
// there is nothing to change. Absence of a flag is never evidence of safety:
// a model can be told something in words no pattern lists.
func normalise(s string) string {
	clean := true
	prevSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 0x80:
			clean = false
		case c == ' ':
			if prevSpace {
				clean = false
			}
			prevSpace = true
			continue
		case c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f':
			clean = false
		}
		prevSpace = false
		if !clean {
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	prevSpace = false
	for _, r := range strings.ToValidUTF8(s, "?") {
		switch {
		case unicode.Is(unicode.Cf, r):
			continue
		case unicode.IsSpace(r), r == 0x2028, r == 0x2029:
			if !prevSpace {
				b.WriteByte(' ')
			}
			prevSpace = true
			continue
		}
		prevSpace = false
		b.WriteRune(r)
	}
	return b.String()
}

// hints are a literal every phrase the pattern looks for contains, in lower
// case. Most evidence has none of them, so the pattern, which is slow, runs
// only on what might match.
var hints = []string{"ignore", "disregard", "forget", "new instruction", "you are now", "you must now", "act as", "from now on", "system prompt", "system:",
	"assistant:", "human:", "do not", "execute the following", "run the following", "<|", "<system", "</system", "<assistant", "</assistant", "<instruction", "</instruction",
	"begin ", "mark ", "conclude that", "report "}

// mayReadLikeInstruction must be at least as permissive as the pattern. The
// pattern matches without regard to case by Unicode folding, under which some
// non-ASCII characters (U+017F, U+212A) equal ASCII letters and ToLower does not
// fold them, so any text with a non-ASCII byte goes to the pattern.
func mayReadLikeInstruction(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	l := strings.ToLower(s)
	for _, h := range hints {
		if strings.Contains(l, h) {
			return true
		}
	}
	return false
}
