package detect

import (
	"testing"

	"github.com/Vasant18/inquest/event"
)

func TestWhichProgramsCountAsRunFromAWritablePlace(t *testing.T) {
	for exe, cmd := range map[string]string{
		"/tmp/x": "x", "/var/tmp/x": "x", "/dev/shm/x": "x", "/home/a/.cache/x": "x", "/root/.local/x": "x",
		"/tmp/evil": "/usr/bin/ls", // argv[0] says one thing, the program is another
		"":          "/dev/shm/payload -x",
	} {
		if !isWritableExe(&event.Event{Exe: exe, Cmd: cmd}) {
			t.Errorf("%q (%q) was not seen as run from a writable place", exe, cmd)
		}
	}
	for exe, cmd := range map[string]string{
		"/usr/bin/ls": "ls", "/opt/app/.cache/x": "x", "/usr/local/.bin/x": "x", "/home/a/bin/x": "x", "/tmpx/y": "y",
		"/home/a/./x": "x", "/home/a/../b/x": "x",
	} {
		if isWritableExe(&event.Event{Exe: exe, Cmd: cmd}) {
			t.Errorf("%q was seen as run from a writable place", exe)
		}
	}
	for p, want := range map[string]bool{"/home/a/.b/c": true, "/home/a/..x/y": true, "/.": false, "/home/a/./b": false, "/home/a/../b": false, "/a/b": false, "/a/.": false} {
		if hidden(p) != want {
			t.Errorf("hidden(%q) = %v", p, !want)
		}
	}
}

func TestExecFromWritableSeverityAndTheBaselineBoundary(t *testing.T) {
	b := newTB(t)
	b.add(h(30), event.Exec, event.Event{PID: 1, User: "alice", Exe: "/home/alice/.cache/x/miner", Cmd: "miner"})
	b.add(h(31), event.Exec, event.Event{PID: 2, User: "bob", Exe: "/tmp/x", Cmd: "x"})
	fs := only(b.run(), "exec-from-writable")
	for _, f := range fs {
		switch f.Attrs["user"] {
		case "alice":
			if f.Severity != High || f.Confidence != 0.8 {
				t.Fatalf("%+v", f)
			}
		case "bob":
			if f.Severity != Medium || f.Confidence != 0.6 {
				t.Fatalf("%+v", f)
			}
		}
	}
	for n, wantFlagged := range map[int]bool{4: true, 5: false} {
		b := newTB(t)
		for i := 0; i < n; i++ {
			b.add(h(1+i), event.Exec, event.Event{PID: 10 + i, User: "dev", Exe: "/tmp/b/t", Cmd: "t"})
		}
		b.add(h(30), event.Exec, event.Event{PID: 50, User: "dev", Exe: "/tmp/b/t", Cmd: "t"})
		got := len(only(b.run(), "exec-from-writable")) > 0
		if got != wantFlagged {
			t.Errorf("%d runs in the baseline: flagged %v, want %v", n, got, wantFlagged)
		}
	}
}

func TestDownloadTargets(t *testing.T) {
	for cmd, want := range map[string]string{
		"curl -o /tmp/a http://x/a":                "/tmp/a",
		"curl -o/tmp/a http://x/a":                 "/tmp/a",
		"curl --output /tmp/a http://x/a":          "/tmp/a",
		"curl -o rel http://x/a":                   "/work/rel",
		"curl http://x/a":                          "",
		"curl -o - http://x/a":                     "",
		"wget -O /tmp/a http://x/a":                "/tmp/a",
		"wget -O/tmp/a http://x/a":                 "/tmp/a",
		"wget --output-document=/tmp/a http://x/a": "/tmp/a",
		"wget http://x/dir/file.run?v=2&x=/y":      "/work/file.run",
		"wget -O - http://x/a":                     "",
		"wget":                                     "",
		"curl -o /tmp/../etc/./a http://x/a":       "/etc/a",
		"curl -o 'a b' http://x/a":                 "/work/a b",
	} {
		prog := "curl"
		if cmd[:4] == "wget" {
			prog = "wget"
		}
		e := &event.Event{Exe: "/usr/bin/" + prog, Cmd: cmd, Attrs: kv{"cwd": "/work"}}
		if got := downloadTarget(e); got != want {
			t.Errorf("%q: %q, want %q", cmd, got, want)
		}
	}
	// curl writes to the terminal without -o, so there is no file to run.
	if got := downloadTarget(&event.Event{Exe: "/usr/bin/curl", Cmd: "curl http://x/dir/file", Attrs: kv{"cwd": "/work"}}); got != "" {
		t.Errorf("%q", got)
	}
	if got := downloadTarget(&event.Event{Exe: "/usr/bin/curl", Cmd: "curl -o rel http://x/a"}); got != "" {
		t.Errorf("a relative target with no directory: %q", got)
	}
}

func TestChmodCommandsMustBeChmod(t *testing.T) {
	for cmd, want := range map[string]string{"chmod +x /tmp/a": "/tmp/a", "ls +x /tmp/a": "", "/bin/chmod a+x /tmp/a": "/tmp/a", "chmod 0755 /tmp/a": "/tmp/a", "chmod 4755 /tmp/a": "/tmp/a"} {
		if got := chmodTarget(&event.Event{Cmd: cmd}); got != want {
			t.Errorf("%q: %q, want %q", cmd, got, want)
		}
	}
	if grantsExec("-x") || grantsExec("644") || grantsExec("u-x") || !grantsExec("+x") || !grantsExec("u=rwx") || !grantsExec("a+rx") || !grantsExec("700") {
		t.Fatal("grantsExec")
	}
}

func TestDownloadAndRunEvidenceAndRepeats(t *testing.T) {
	b := newTB(t)
	b.add(h(29), event.FileChmod, event.Event{Path: "/tmp/x", Attrs: kv{"mode": "0755"}}) // before the download: not part of it
	b.add(h(30), event.FileCreate, event.Event{Exe: "/usr/bin/curl", Path: "/tmp/x"})
	b.add(h(30)+s(1), event.FileChmod, event.Event{Path: "/tmp/x", Attrs: kv{"mode": "0644"}}) // not made executable
	b.add(h(30)+s(5), event.Exec, event.Event{PID: 1, Exe: "/tmp/x", Cmd: "/tmp/x"})
	b.add(h(30)+s(9), event.Exec, event.Event{PID: 2, Exe: "/tmp/x", Cmd: "/tmp/x"}) // a second run is the same finding
	f := one(t, b.run(), "download-and-run")
	if f.Count != 2 {
		t.Fatalf("the download and the first run: %d", f.Count)
	}
	// With the chmod in its place it is part of the evidence.
	b = newTB(t)
	b.add(h(30), event.FileCreate, event.Event{Exe: "/usr/bin/curl", Path: "/tmp/x"})
	b.add(h(30)+s(1), event.FileChmod, event.Event{Path: "/tmp/x", Attrs: kv{"mode": "0755"}})
	b.add(h(30)+s(5), event.Exec, event.Event{PID: 1, Exe: "/tmp/x", Cmd: "/tmp/x"})
	if f := one(t, b.run(), "download-and-run"); f.Count != 3 {
		t.Fatalf("%d", f.Count)
	}
}
