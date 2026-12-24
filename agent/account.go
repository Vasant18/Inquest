// Package agent is the investigator: a WAYNE agent whose tools are the query
// layer. It reads evidence, which may be hostile, and gives an account in
// claims that each cite events. It cannot change a case, and nothing it says
// is believed until the checker has held it to the evidence.
package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Kinds are the kinds of claim an account may make.
var Kinds = []string{"actor", "initial_access", "affected", "lateral", "exfiltration", "persistence", "recovery_point", "other"}

// Limits on an account. Anything larger is refused or cut, never trusted.
const (
	MaxAccountBytes = 256 << 10
	MaxClaims       = 50
	MaxSummary      = 4000
	MaxClaimText    = 1000
	MaxSubject      = 300
	MaxCited        = 50
)

// Claim is one statement the investigator makes, with the events it rests on.
type Claim struct {
	Kind    string   `json:"kind"`
	Subject string   `json:"subject"`
	Text    string   `json:"text"`
	Events  []string `json:"events"`
}

// Account is what the investigator concluded.
type Account struct {
	Summary string  `json:"summary"`
	Claims  []Claim `json:"claims"`
	// Dropped is how many claims past MaxClaims were not read.
	Dropped int `json:"-"`
}

var accountStart = regexp.MustCompile(`\{\s*"summary"`)

// ParseAccount reads the account at the end of the investigator's last turn:
// one JSON object, in a fenced block or bare, and nothing after it. Unknown
// fields are an error, and so is anything left over.
func ParseAccount(out string) (Account, error) {
	var a Account
	s := strings.TrimSpace(out)
	if len(s) > MaxAccountBytes {
		return a, fmt.Errorf("the account is %d bytes; the most read is %d", len(s), MaxAccountBytes)
	}
	var block string
	if strings.HasSuffix(s, "```") {
		body := strings.TrimSuffix(s, "```")
		i := strings.LastIndex(body, "```")
		if i < 0 {
			return a, errors.New("the account's code fence is not opened")
		}
		block = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body[i+3:]), "json"))
	} else {
		locs := accountStart.FindAllStringIndex(s, -1)
		if len(locs) == 0 {
			return a, errors.New("the investigator gave no account: no JSON object with a summary")
		}
		block = s[locs[len(locs)-1][0]:]
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(block)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return Account{}, fmt.Errorf("the account is not valid: %w", err)
	}
	if block[dec.InputOffset():] != "" {
		return Account{}, errors.New("the account has text after the JSON object")
	}
	if len(a.Claims) > MaxClaims {
		a.Dropped = len(a.Claims) - MaxClaims
		a.Claims = a.Claims[:MaxClaims]
	}
	a.Summary = cut(a.Summary, MaxSummary)
	for i := range a.Claims {
		c := &a.Claims[i]
		c.Kind, c.Subject, c.Text = cut(c.Kind, 40), cut(c.Subject, MaxSubject), cut(c.Text, MaxClaimText)
		for j := range c.Events {
			c.Events[j] = cut(c.Events[j], 80)
		}
	}
	return a, nil
}

func cut(s string, max int) string {
	if len(s) <= max {
		return s
	}
	n := max
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
