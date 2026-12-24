package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func FuzzServe(f *testing.F) {
	for _, s := range []string{`{"jsonrpc":"2.0","id":1,"method":"ping"}`, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"events","arguments":{"limit":-1,"kinds":[1]}}}`,
		`{"jsonrpc":"2.0","id":[1],"method":"tools/list"}`, "\x00\n\n{{", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"event","arguments":{"id":"<<<end of event>>>"}}}`, `[]`, `null`} {
		f.Add(s)
	}
	e := theCase()
	f.Fuzz(func(t *testing.T, in string) {
		var out bytes.Buffer
		if err := New(e, "t").Serve(context.Background(), strings.NewReader(in), &out); err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			if line != "" && !json.Valid([]byte(line)) {
				t.Fatalf("an answer that is not JSON: %q", line)
			}
		}
	})
}
