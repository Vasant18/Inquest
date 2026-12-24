package mcp

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNothingFromARequestIsEchoedRaw(t *testing.T) {
	const evil = "x\x7f‮​  y"
	in := `{"jsonrpc":"2.0","id":1,"method":"` + evil + `"}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + evil + `"}}` + "\n" +
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"event","arguments":{"id":"` + evil + `"}}}` + "\n"
	var raw strings.Builder
	for _, r := range serve(t, theCase(), in) {
		b, _ := json.Marshal(r)
		raw.Write(b)
	}
	for _, r := range raw.String() {
		if r == 0x7f || r == 0x85 || r == 0x202e || r == 0x200b || r == 0x2028 {
			t.Errorf("%U is echoed back", r)
		}
	}
	if !strings.Contains(raw.String(), "x?") {
		t.Errorf("the name is shown with the shared filter: %.200s", raw.String())
	}
}
