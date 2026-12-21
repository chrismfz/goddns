package proxy

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/config"
)

func TestPublicIP(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "203.0.113.7": true, "2001:4860:4860::8888": true,
		"127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false,
		"100.64.1.1": false, "169.254.169.254": false, "0.0.0.0": false, "224.0.0.1": false,
		"198.18.0.1": false, "240.0.0.1": false, "255.255.255.255": false,
		"::1": false, "::": false, "fc00::1": false, "fd12::1": false, "fe80::1": false,
		"::ffff:10.0.0.1": false, "::ffff:127.0.0.1": false, "64:ff9b::a00:1": false, "2002:a00:1::1": false,
	} {
		if got := PublicIP(net.ParseIP(addr)); got != want {
			t.Errorf("PublicIP(%s) = %t, want %t", addr, got, want)
		}
	}
}

func TestGuardedDialRefuses(t *testing.T) {
	old := guardLookup
	t.Cleanup(func() { guardLookup = old })
	guardLookup = func(_ context.Context, host string) ([]net.IP, error) {
		switch host {
		case "rebind.example.test":
			return []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("10.0.0.5")}, nil
		case "ours.example.test":
			return []net.IP{net.ParseIP("8.8.8.8")}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host}
	}
	denied := func(ip net.IP) bool { return ip.Equal(net.ParseIP("8.8.8.8")) }
	dial := guardedDial(denied)
	for _, addr := range []string{"127.0.0.1:8245", "[::1]:22", "169.254.169.254:80", "rebind.example.test:80", "ours.example.test:443"} {
		c, err := dial(context.Background(), "tcp", addr)
		if err == nil {
			c.Close()
			t.Fatalf("%s: dialed", addr)
		}
		if !strings.Contains(err.Error(), "no public address") {
			t.Fatalf("%s: %v", addr, err)
		}
	}
}

// A guarded host never reaches a loopback upstream, by IP or by a name that
// points there; the same rule unguarded does (an admin's host).
func TestGuardedHostThroughTheProxy(t *testing.T) {
	up, _ := upstream(t)
	old := guardLookup
	t.Cleanup(func() { guardLookup = old })
	guardLookup = func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("127.0.0.1")}, nil }
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(up.URL, "http://"))
	p := newProxy(t, map[string]config.ProxyRule{
		"admin.example.com":  {Upstream: up.URL},
		"free.example.com":   {Upstream: up.URL, Guarded: true},
		"rebind.example.com": {Upstream: "http://cam.example.test:" + port, Guarded: true},
	})
	if code, body := request(p, "admin.example.com", "/", "203.0.113.1:5000"); code != 200 {
		t.Fatalf("unguarded: %d %q", code, body)
	}
	for _, h := range []string{"free.example.com", "rebind.example.com"} {
		if code, _ := request(p, h, "/", "203.0.113.1:5000"); code != 502 {
			t.Fatalf("%s reached a loopback upstream: %d", h, code)
		}
	}
}
