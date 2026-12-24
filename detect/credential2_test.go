package detect

import (
	"testing"

	"github.com/Vasant18/inquest/event"
)

func TestCredentialFilesListsEverythingAnEventReads(t *testing.T) {
	got := CredentialFiles(&event.Event{Kind: event.Exec, Exe: "/bin/cat", Cmd: "cat /home/bob/.aws/credentials notes.txt /etc/shadow ../bob/.ssh/id_rsa /home/bob/.ssh/id_rsa.pub", Attrs: kv{"cwd": "/home/alice"}})
	want := []SecretFile{{"cloud and tool credentials", "/home/bob/.aws/credentials"}, {"password hashes", "/etc/shadow"}, {"private SSH keys", "/home/bob/.ssh/id_rsa"}}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %v, want %v", i, got[i], want[i])
		}
	}
	read := CredentialFiles(&event.Event{Kind: event.FileRead, Exe: "/bin/cp", Path: "/etc/shadow"})
	if len(read) != 1 || read[0] != (SecretFile{"password hashes", "/etc/shadow"}) {
		t.Fatalf("%v", read)
	}
	for _, e := range []event.Event{
		{Kind: event.Exec, Exe: "/bin/ls", Cmd: "ls /etc/shadow"},
		{Kind: event.FileWrite, Path: "/etc/shadow"},
		{Kind: event.FileRead, Path: "/etc/passwd"},
		{Kind: event.Exec, Exe: "/bin/cat", Cmd: "cat"},
	} {
		if got := CredentialFiles(&e); len(got) != 0 {
			t.Errorf("%+v: %v", e, got)
		}
	}
}
