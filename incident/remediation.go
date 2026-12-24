package incident

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/Vasant18/inquest/detect"
	"github.com/Vasant18/inquest/event"
)

// Step is one thing to do. Steps are in the order to do them.
type Step struct {
	Order  int
	Phase  string
	Action string
	Target string
	Why    string
	Events []string
}

const maxListed = 20

// remediate writes the playbook: contain, deal with accounts, remove what the
// attacker left, rotate what was exposed, block, restore, repair the logging.
// Every step comes from a finding or a ring of the blast radius.
func (a *asm) remediate(inc *Incident, fs []detect.Finding) {
	var steps []Step
	add := func(phase, action, target, why string, events []string) {
		if len(events) > 5 {
			events = events[:5]
		}
		steps = append(steps, Step{Phase: phase, Action: clean(action), Target: clean(target), Why: clean(why), Events: events})
	}
	strong := strongOf(fs)
	firstOn := map[string]detect.Finding{}
	for _, f := range strong {
		if cur, ok := firstOn[f.Host]; !ok || f.First.Before(cur.First) {
			firstOn[f.Host] = f
		}
	}
	for _, h := range inc.Hosts {
		why := "the attack reached it"
		var ev []string
		if f, ok := firstOn[h]; ok {
			why, ev = f.Rule+": "+f.Summary, f.Events
		}
		add("contain", "Isolate "+h+" from the network and keep it running", h, why, ev)
	}
	for _, ip := range inc.Principals.Addresses {
		add("contain", "Block "+ip+" at the perimeter", ip, "an address the attack came from or talked to", nil)
	}

	// Accounts.
	for _, u := range inc.Principals.Users {
		name, host := splitUser(u)
		if name == "root" {
			continue
		}
		add("accounts", fmt.Sprintf("Disable the account %s on %s, end its sessions and reset its credentials", name, host), u, "the attacker acted as this user", nil)
	}
	for _, f := range fs {
		switch {
		case f.Rule == "persistence" && f.Technique == "T1136.001":
			for _, name := range strings.Split(f.Attrs["accounts"], ",") {
				add("accounts", fmt.Sprintf("Delete the account %s created on %s", name, f.Host), name, f.Summary, f.Events)
			}
		case f.Rule == "persistence" && f.Technique == "T1098":
			add("accounts", "Take the accounts added to admin groups on "+f.Host+" out of them", f.Host, f.Summary, f.Events)
		}
	}

	// What the attacker left behind.
	paths := map[string][]string{}
	for _, f := range fs {
		if f.Rule != "persistence" {
			continue
		}
		for _, id := range f.Events {
			if e := a.byID[id]; e != nil && e.Path != "" {
				paths[e.Host+"\x00"+e.Path+"\x00"+f.Attrs["place"]] = append(paths[e.Host+"\x00"+e.Path+"\x00"+f.Attrs["place"]], e.ID)
			}
		}
	}
	for _, k := range sortedKeys(paths) {
		parts := strings.Split(k, "\x00")
		add("persistence", fmt.Sprintf("Remove or restore %s on %s (%s)", parts[1], parts[0], parts[2]), parts[0]+":"+parts[1], "a place that runs programs again was changed", paths[k])
	}
	var dropped []string
	droppedEv := map[string][]string{}
	for _, it := range inc.Radius.Direct {
		if it.Kind != "file" || !strings.Contains(it.What, "created") {
			continue
		}
		_, p, _ := strings.Cut(strings.TrimPrefix(it.Node, "file:"), ":")
		if droppedFile(p) {
			dropped = append(dropped, it.Host+"\x00"+p)
			droppedEv[it.Host+"\x00"+p] = it.Events
		}
	}
	for _, f := range fs {
		if f.Rule == "download-and-run" && f.Attrs["file"] != "" {
			k := f.Host + "\x00" + f.Attrs["file"]
			if _, ok := droppedEv[k]; !ok {
				dropped = append(dropped, k)
				droppedEv[k] = f.Events
			}
		}
	}
	sort.Strings(dropped)
	for i, k := range dropped {
		parts := strings.Split(k, "\x00")
		if i >= maxListed {
			add("malware", fmt.Sprintf("And %d more files the attack created in writable places: see the blast radius", len(dropped)-maxListed), "", "", nil)
			break
		}
		add("malware", fmt.Sprintf("Keep a copy of %s on %s for analysis, then delete it", parts[1], parts[0]), parts[0]+":"+parts[1], "created by the attack in a place anyone can write", droppedEv[k])
	}

	// What was exposed.
	for _, it := range inc.Radius.Exposed {
		_, p, _ := strings.Cut(strings.TrimPrefix(it.Node, "file:"), ":")
		switch {
		case strings.Contains(it.What, "password hashes"):
			add("credentials", "Reset the password of every local account on "+it.Host+", and any password shared with another system", it.Host+":"+p, "the password hashes were read", it.Events)
		case strings.Contains(it.What, "private SSH keys"):
			add("credentials", fmt.Sprintf("Replace the SSH key %s on %s and remove its public half from every host that trusts it", p, it.Host), it.Host+":"+p, "the private key was read", it.Events)
		default:
			add("credentials", fmt.Sprintf("Revoke and reissue the credentials in %s on %s", p, it.Host), it.Host+":"+p, "the file was read", it.Events)
		}
	}

	// Indicators.
	for _, f := range fs {
		if f.Rule != "indicator-traffic" {
			continue
		}
		v := f.Attrs["indicator"]
		if _, err := netip.ParseAddr(v); err == nil {
			continue
		}
		if strings.HasPrefix(f.Summary, "lookup of") {
			add("contain", "Block the domain "+v+" at the resolver", v, f.Summary, f.Events)
		}
	}

	// Restore.
	for _, rp := range inc.Recovery {
		switch {
		case rp.Rebuild:
			add("restore", fmt.Sprintf("Rebuild %s from a known-good image: %s", rp.Host, rp.Reason), rp.Host, "no snapshot is safe to restore", nil)
		default:
			asset := rp.Asset
			if asset == "" {
				asset = "its data"
			}
			add("restore", fmt.Sprintf("Restore %s on %s from snapshot %s of %s", asset, rp.Host, rp.Snapshot, rp.Time.Format("2006-01-02 15:04")), rp.Host+":"+rp.Snapshot, rp.Reason, []string{rp.Event})
		}
	}

	// Logging.
	for _, f := range fs {
		if f.Rule != "defense-evasion" {
			continue
		}
		switch how := f.Attrs["how"]; {
		case strings.Contains(how, "removed") || strings.Contains(how, "history"):
			add("logging", fmt.Sprintf("Recover the logs and history removed on %s from the backups or a log server: %s", f.Host, how), f.Host, f.Summary, f.Events)
		case strings.Contains(how, "stopped") || strings.Contains(how, "turned off"):
			add("logging", fmt.Sprintf("Turn logging and auditing back on at %s and keep a copy of the logs off the host: %s", f.Host, how), f.Host, f.Summary, f.Events)
		}
	}
	add("verify", fmt.Sprintf("After the restore, check %s for the places listed above, and watch for logins from %s", strings.Join(inc.Hosts, ", "), orNone(inc.Principals.Addresses)), strings.Join(inc.Hosts, ","), "so a copy that survived does not run again", nil)

	order := map[string]int{"contain": 0, "accounts": 1, "malware": 2, "persistence": 3, "credentials": 4, "restore": 5, "logging": 6, "verify": 7}
	sort.SliceStable(steps, func(i, j int) bool { return order[steps[i].Phase] < order[steps[j].Phase] })
	for i := range steps {
		steps[i].Order = i + 1
	}
	inc.Remediation = steps
}

func clean(s string) string { return event.Cut(event.Printable(s), 300) }

func orNone(l []string) string {
	if len(l) == 0 {
		return "the addresses the attack used"
	}
	return strings.Join(l, ", ")
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func splitUser(id string) (name, host string) {
	rest := strings.TrimPrefix(id, "user:")
	i := strings.LastIndex(rest, "@")
	if i < 0 {
		return rest, ""
	}
	return unesc(rest[:i]), unesc(rest[i+1:])
}

var unescaper = strings.NewReplacer("%3A", ":", "%40", "@", "%25", "%")

func unesc(s string) string { return unescaper.Replace(s) }

// droppedFile says whether a file the attack created is in a place anyone can
// write, or hidden, which is where an attacker leaves programs.
func droppedFile(p string) bool {
	for _, d := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return (strings.HasPrefix(p, "/home/") || strings.HasPrefix(p, "/root/")) && strings.Contains(p, "/.")
}
