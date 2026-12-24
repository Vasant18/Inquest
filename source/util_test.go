package source

import (
	"testing"
	"time"
)

func TestEpoch(t *testing.T) {
	cases := []struct {
		in   string
		want time.Time
		ok   bool
	}{
		{"1772330584", time.Unix(1772330584, 0), true},
		{"1772330584.5", time.Unix(1772330584, 500000000), true},
		{"1772330584.123456789", time.Unix(1772330584, 123456789), true},
		// More digits than nanoseconds are dropped, not an error.
		{"1772330584.12345678901234567890", time.Unix(1772330584, 123456789), true},
		{"0", time.Unix(0, 0), true},
		{"99999999999", time.Time{}, false},
		{"-1", time.Time{}, false},
		{"1.x", time.Time{}, false},
		{"abc", time.Time{}, false},
		{"", time.Time{}, false},
	}
	for _, c := range cases {
		got, ok := epoch(c.in)
		if ok != c.ok || (ok && !got.Equal(c.want)) {
			t.Errorf("epoch(%q) = %v, %v; want %v, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestUnhex(t *testing.T) {
	if b, ok := unhex("4142", 10); !ok || string(b) != "AB" {
		t.Fatal("plain hex")
	}
	for _, bad := range []string{"", "ABC", "ZZ", "4142"} {
		max := 10
		if bad == "4142" {
			max = 1
		}
		if _, ok := unhex(bad, max); ok {
			t.Errorf("unhex(%q, %d) was accepted", bad, max)
		}
	}
}

func TestCanonIPAndPorts(t *testing.T) {
	if canonIP("::ffff:192.0.2.1") != "192.0.2.1" || canonIP(" 2001:DB8::1 ") != "2001:db8::1" || canonIP("example.com") != "" {
		t.Fatal("canonIP")
	}
	if port("443") != 443 || port("70000") != 0 || port("-1") != 0 || port("x") != 0 {
		t.Fatal("port")
	}
	if atoi("12") != 12 || atoi("-3") != 0 || atoi("99999999999") != 0 {
		t.Fatal("atoi")
	}
}

func TestParseMicros(t *testing.T) {
	if got, err := parseMicros("1772330584123456"); err != nil || !got.Equal(time.Unix(1772330584, 123456000)) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"-1", "x", "99999999999999999999"} {
		if _, err := parseMicros(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
