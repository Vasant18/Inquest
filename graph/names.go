// Package graph links the actors and things in a case's events: users,
// sessions, processes, files, addresses, domains and hosts. Every edge keeps
// the IDs of the events that made it, so any link can be traced to raw lines.
package graph

import (
	"strings"

	"github.com/Vasant18/inquest/event"
)

// Names turns the numeric user IDs in an audit log into the names the auth
// log uses. It learns pairs from events that give both: a session opened for
// a user and her uid, an account created, a "by" user.
type Names struct {
	byHost map[string]map[string]string
	any    map[string]string
}

// NewNames learns from events.
func NewNames(events []event.Event) *Names {
	n := &Names{byHost: map[string]map[string]string{}, any: map[string]string{}}
	for i := range events {
		e := &events[i]
		switch e.Kind {
		case event.SessionOpen, event.SessionClose, event.AccountCreate:
			n.learn(e.Host, e.UID, e.User)
		}
		n.learn(e.Host, e.Attr("by_uid"), e.Attr("by"))
	}
	return n
}

func numeric(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (n *Names) learn(host, uid, name string) {
	if !numeric(uid) || name == "" || numeric(name) {
		return
	}
	m := n.byHost[host]
	if m == nil {
		m = map[string]string{}
		n.byHost[host] = m
	}
	if _, seen := m[uid]; !seen {
		m[uid] = name
	}
	if _, seen := n.any[uid]; !seen {
		n.any[uid] = name
	}
}

// Name resolves one user ID or name on a host. A name is returned as it is,
// 0 is root, and an ID nothing names comes back as "uid:N".
func (n *Names) Name(host, id string) string {
	switch {
	case id == "":
		return ""
	case !numeric(id):
		return id
	case id == "0":
		return "root"
	}
	if name, ok := n.byHost[host][id]; ok {
		return name
	}
	if name, ok := n.any[id]; ok {
		return name
	}
	return "uid:" + id
}

// Effective is the user an event ran as.
func (n *Names) Effective(e *event.Event) string {
	switch {
	case e.User != "":
		return e.User
	case e.Attr("euid") != "":
		return n.Name(e.Host, e.Attr("euid"))
	}
	return n.Name(e.Host, e.UID)
}

// Login is the user who logged in, whatever the process runs as now.
func (n *Names) Login(e *event.Event) string { return n.Name(e.Host, e.AUID) }

// Base is the last element of a path.
func Base(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 && i < len(p)-1 {
		return p[i+1:]
	}
	return p
}
