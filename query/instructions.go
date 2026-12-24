package query

import (
	"regexp"
	"strings"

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
	return len(s) > 12 && instructionPhrases.MatchString(strings.ToValidUTF8(s, "?"))
}
