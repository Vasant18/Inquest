package detect

import (
	"fmt"
	"strings"

	"github.com/Vasant18/inquest/event"
)

// ambiguousLines: log lines whose free text reads like part of another line.
// Whoever wrote them shaped the log, so each is a finding, and none of them
// counts as evidence of where a login came from.
func (r *run) ambiguousLines() []Finding {
	byHost := map[string][]*event.Event{}
	r.each(func(e *event.Event) {
		if e.Attr("ambiguous") == "yes" {
			byHost[e.Host] = append(byHost[e.Host], e)
		}
	})
	var out []Finding
	for _, host := range sortedKeys(byHost) {
		es := byHost[host]
		claimed := map[string]bool{}
		for _, e := range es {
			if c := e.Attr("src_claimed"); c != "" {
				claimed[c] = true
			}
		}
		sum := fmt.Sprintf("%s on %s whose free text reads like part of another line", plural(len(es), "log line"), host)
		if len(claimed) > 0 {
			sum += ", naming " + strings.Join(sortedKeys(claimed), ", ")
		}
		f := r.newFinding(Medium, Forgery, "T1070", host, sum, es)
		f.Attrs = map[string]string{"claimed": strings.Join(sortedKeys(claimed), ",")}
		out = append(out, f)
	}
	return out
}
