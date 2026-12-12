package config

import "testing"

func TestParseGatewayDestSpec(t *testing.T) {
	ok := map[string]string{
		"13.192.127.108":                  "13.192.127.108",
		"UDP:13.192.127.108:51820":        "udp:13.192.127.108:51820",
		"tcp:[2406:da14::1]:443":          "tcp:[2406:da14::1]:443",
		"2406:da14::1":                    "2406:da14::1",
		"203.0.113.77/24":                 "203.0.113.0/24",
		"udp:198.51.100.0/24:51820-51830": "udp:198.51.100.0/24:51820-51830",
		"[2001:db8::/32]:8443":            "[2001:db8::/32]:8443",
		"8.8.8.8:443":                     "8.8.8.8:443",
	}
	for in, want := range ok {
		r, err := ParseGatewayDestSpec(in)
		if err != nil {
			t.Errorf("%q: unexpected error %v", in, err)
			continue
		}
		if got := r.Spec(); got != want {
			t.Errorf("%q: Spec()=%q want %q", in, got, want)
		}
		// Spec must round trip.
		r2, err := ParseGatewayDestSpec(r.Spec())
		if err != nil || r2 != r {
			t.Errorf("%q: round trip failed: %+v / %v", in, r2, err)
		}
	}

	bad := []string{
		"", "udp:", "host.example.com", "10.0.0.1", "192.168.1.5:80", "127.0.0.1:51820",
		"169.254.1.1", "100.64.0.1", "224.0.0.1", "0.0.0.0/0", "8.0.0.0/5", "fd00::1", "fe80::1",
		"::1", "::ffff:1.2.3.4", "1.2.3.4:0", "1.2.3.4:70000", "1.2.3.4:90-80", "1.2.3.4:",
		"1.2.3.4:53", "udp:1.2.3.4:50-60", "[2406:da14::1", "[2406:da14::1]x", "2406:da14::1:443/200",
		"1.2.3.4 5",
	}
	for _, in := range bad {
		if _, err := ParseGatewayDestSpec(in); err == nil {
			t.Errorf("%q: expected error", in)
		}
	}
}

func TestValidateGatewayDestRule(t *testing.T) {
	r, err := NewGatewayDestRule("udp:13.192.127.108:51820", "Direct")
	if err != nil || r.Target != "direct" {
		t.Fatalf("got %+v err=%v", r, err)
	}
	if _, err := NewGatewayDestRule("udp:13.192.127.108:51820", ""); err == nil {
		t.Fatal("empty target must error")
	}
	if _, err := NewGatewayDestRule("udp:13.192.127.108:51820", "a b"); err == nil {
		t.Fatal("target with whitespace must error")
	}
}
