package detect

import (
	"regexp"
	"strings"

	"github.com/Vasant18/inquest/event"
)

// A glob: * matches within one path element, ** across elements.
type glob struct {
	pat string
	re  *regexp.Regexp
	// base is the pattern's last element, used when only the name of a path is known.
	base *regexp.Regexp
}

func compileGlob(p string) glob {
	g := glob{pat: p, re: regexp.MustCompile("^" + globRegexp(p) + "$")}
	// A pattern that ends in only a wildcard says nothing about a file's name.
	if strings.Trim(lastElem(p), "*") != "" {
		g.base = regexp.MustCompile("^" + globRegexp(lastElem(p)) + "$")
	}
	return g
}

func lastElem(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func globRegexp(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		switch c := p[i]; {
		case c == '*' && i+1 < len(p) && p[i+1] == '*':
			if i+2 < len(p) && p[i+2] == '/' {
				b.WriteString("(?:.*/)?")
				i += 2
			} else {
				b.WriteString(".*")
				i++
			}
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return b.String()
}

// pathSet matches paths against globs.
type pathSet []glob

func paths(pats ...string) pathSet {
	var s pathSet
	for _, p := range pats {
		s = append(s, compileGlob(p))
	}
	return s
}

// match reports whether path p matches. An unresolved path is only a name (a
// relative path with no known directory), so it is matched by its last
// element: it may be the sensitive file, and a miss would hide it.
func (s pathSet) match(p string, unresolved bool) bool {
	for _, g := range s {
		if unresolved {
			if g.base != nil && g.base.MatchString(lastElem(p)) {
				return true
			}
			continue
		}
		if g.re.MatchString(p) {
			return true
		}
	}
	return false
}

// matchEvent matches an event's path, or its new path.
func (s pathSet) matchEvent(e *event.Event, newPath bool) bool {
	p := e.Path
	if newPath {
		p = e.NewPath
	}
	return s.match(p, e.Attr("path_unresolved") == "yes")
}

func unresolved(e *event.Event) bool { return e.Attr("path_unresolved") == "yes" }

// base returns the last element of a path.
func baseName(p string) string { return lastElem(p) }

// inDir reports whether p is inside dir.
func inDir(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}
