package admin

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/proxy"
	"github.com/chrismfz/goddns/internal/tlsmgr"
)

func TestTunnelPlan(t *testing.T) {
	tn, err := tunnelPlan("", "", "", "", "")
	if err != nil || tn.Forward != "ssh -N -L 13389:10.0.0.5:3389 you@bastion.example.net" || tn.Connect != "Remote Desktop → localhost:13389" || tn.Direct != "" {
		t.Fatalf("example: %+v %v", tn, err)
	}
	tn, err = tunnelPlan("db1.internal", "5432", "", "ops@jump.example.net", "15432")
	if err != nil || tn.Forward != "ssh -N -L 15432:db1.internal:5432 ops@jump.example.net" || tn.Connect != "psql -h localhost -p 15432" ||
		!strings.Contains(tn.Config, "User ops\n") || !strings.Contains(tn.Config, "LocalForward 15432 db1.internal:5432") {
		t.Fatalf("postgres: %+v %v", tn, err)
	}
	tn, _ = tunnelPlan("10.0.0.9", "22", "", "jump.example.net", "")
	if tn.Direct != "ssh -J jump.example.net you@10.0.0.9" || tn.Connect != "ssh -p 10022 you@localhost" || strings.Contains(tn.Config, "User ") {
		t.Fatalf("ssh: %+v", tn)
	}
	tn, _ = tunnelPlan("2001:db8::5", "443", "8443", "", "")
	if tn.Forward != "ssh -N -L 18443:[2001:db8::5]:8443 you@bastion.example.net" || tn.PuTTYDest != "[2001:db8::5]:8443" ||
		tn.Connect != "connect to localhost:18443 instead of 2001:db8::5" {
		t.Fatalf("ipv6 + other port: %+v", tn)
	}
	if tn, _ := tunnelPlan("x", "60000", "", "", ""); tn.Local != 50000 {
		t.Fatalf("high port: %d", tn.Local)
	}
	// anything that could smuggle shell or ssh options is refused, never echoed
	for _, c := range [][5]string{
		{"10.0.0.5; rm -rf /", "", "", "", ""},
		{"-oProxyCommand=x", "", "", "", ""},
		{"", "", "", "-oProxyCommand=sh@x", ""},
		{"", "", "", "a b@host", ""},
		{"", "0", "", "", ""},
		{"", "", "70000", "", ""},
		{"", "", "", "", "80"},
		{"$(id)", "", "", "", ""},
	} {
		tn, err := tunnelPlan(c[0], c[1], c[2], c[3], c[4])
		if err == nil {
			t.Errorf("%q accepted: %+v", c, tn)
		}
		if strings.ContainsAny(tn.Forward+tn.Config+tn.Connect, ";$ ") && !strings.HasPrefix(tn.Forward, "ssh -N -L ") {
			t.Errorf("%q leaked into %q", c, tn.Forward)
		}
		if strings.Contains(tn.Forward, "rm -rf") || strings.Contains(tn.Forward, "ProxyCommand") || strings.Contains(tn.Forward, "$(") {
			t.Errorf("%q leaked into %q", c, tn.Forward)
		}
	}
}

// The proxy page: the hosts with who can open them, the guide, the helper,
// the add form; edits land back on it.
func TestProxyPage(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, `
[proxy."open.example.net"]
upstream = "http://10.0.0.30:3000"

[proxy."idrac.example.net"]
upstream = "https://10.0.0.202"
bmc_compat = true
console_ports = [5900]
allow = ["198.51.100.0/24"]
`))
	confPath := filepath.Join(t.TempDir(), "goddns.conf")
	if err := os.WriteFile(confPath, []byte(""), 0o640); err != nil {
		t.Fatal(err)
	}
	h.EnableVhostEditing(confPath, nil)
	cookie := login(t, h)

	b := do(h, "GET", "/proxy", "127.0.0.1:1", nil, cookie).Body.String()
	for _, want := range []string{"<h1>Proxy hosts &amp; redirects</h1>", "idrac.example.net", "IP ranges · 1", "console :5900", "BMC",
		"open.example.net", "▲ anyone", "1 host is open to anyone", "in goddns.conf", "What do you want to reach?",
		"ssh -N -L 13389:10.0.0.5:3389 you@bastion.example.net", `id="proxy-add"`, "cfm.allow", `aria-current="page">Proxy hosts</a>`} {
		if !strings.Contains(b, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	b = do(h, "GET", "/proxy?target=db1.internal&port=5432&jump=ops@jump.example.net", "127.0.0.1:1", nil, cookie).Body.String()
	if !strings.Contains(b, "ssh -N -L 15432:db1.internal:5432 ops@jump.example.net") || strings.Contains(b, "Example values") {
		t.Error("helper ignores the form")
	}
	h.SetProxyStats(func() []proxy.HostStat {
		return []proxy.HostStat{{Host: "idrac.example.net", Requests: 40, Status5xx: 3, Status4xx: 1, BytesOut: 2048}}
	})
	if b := do(h, "GET", "/proxy", "127.0.0.1:1", nil, cookie).Body.String(); !strings.Contains(b, "40 req · 2.0 KB out · 4xx 1 · <span class=\"warn\">5xx 3</span>") {
		t.Error("live counters missing")
	}
	b = do(h, "GET", "/proxy?target=%24%28id%29", "127.0.0.1:1", nil, cookie).Body.String()
	if !strings.Contains(b, "couldn&#39;t use the inside address") || strings.Contains(b, "$(id)") {
		t.Error("a bad target must be refused and not echoed")
	}

	// the dashboard just links here now
	if d := do(h, "GET", "/", "127.0.0.1:1", nil, cookie).Body.String(); !strings.Contains(d, `href="/proxy"`) || strings.Contains(d, "proxy-add") {
		t.Error("dashboard proxy link")
	}
	csrf := h.csrfFor("admin")
	rr := do(h, "POST", "/proxy/set", "127.0.0.1:1", map[string]string{"csrf": csrf, "host": "nas.example.net", "upstream": "http://10.0.0.40", "allow": "10.0.0.0/8", "confirm": "1"}, cookie)
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/proxy" {
		t.Fatalf("set: %d %q", rr.Code, rr.Header().Get("Location"))
	}
	if b := do(h, "POST", "/proxy/del", "127.0.0.1:1", map[string]string{"csrf": csrf, "host": "nas.example.net"}, cookie).Body.String(); !strings.Contains(b, `href="/proxy" style="margin-left:1rem`) {
		t.Error("remove confirm should cancel back to /proxy")
	}
}

// Disable / Enable: the rule as it is with disabled flipped, previewed, then
// written; the page lists the host as disabled with an Enable button.
func TestProxyToggle(t *testing.T) {
	confPath := filepath.Join(t.TempDir(), "goddns.conf")
	if err := os.WriteFile(confPath, []byte("cert_file = \"/tmp/c.pem\"\nkey_file = \"/tmp/k.pem\"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	c := mkConfig(t, "")
	h, _ := newHandler(t, c)
	h.EnableVhostEditing(confPath, nil)
	cookie := login(t, h)
	csrf := h.csrfFor("admin")
	frag := filepath.Join(filepath.Dir(confPath), "proxy.d", "idrac.example.net.conf")
	if rr := do(h, "POST", "/proxy/set", "127.0.0.1:1", map[string]string{"csrf": csrf, "host": "idrac.example.net",
		"upstream": "https://10.0.0.202", "allow": "10.0.0.0/8", "bmc": "1", "console_ports": "5900", "confirm": "1"}, cookie); rr.Code != http.StatusSeeOther {
		t.Fatalf("add: %d %s", rr.Code, rr.Body.String())
	}

	if rr := do(h, "POST", "/proxy/toggle", "127.0.0.1:1", map[string]string{"host": "idrac.example.net"}, cookie); rr.Code != http.StatusBadRequest {
		t.Fatalf("toggle without csrf: %d", rr.Code)
	}
	pre := do(h, "POST", "/proxy/toggle", "127.0.0.1:1", map[string]string{"csrf": csrf, "host": "idrac.example.net"}, cookie).Body.String()
	if !strings.Contains(pre, "Disable <span class=\"mono\">idrac.example.net</span>") || !strings.Contains(pre, "disabled        = true") ||
		!strings.Contains(pre, `name="disabled" value="1"`) || !strings.Contains(pre, `name="bmc" value="1"`) || !strings.Contains(pre, `name="console_ports" value="5900"`) {
		t.Fatalf("preview:\n%s", pre)
	}
	if b, _ := os.ReadFile(frag); strings.Contains(string(b), "disabled") {
		t.Fatal("the preview wrote the fragment")
	}
	// confirm: what the preview's form posts
	if rr := do(h, "POST", "/proxy/set", "127.0.0.1:1", map[string]string{"csrf": csrf, "host": "idrac.example.net",
		"upstream": "https://10.0.0.202", "allow": "10.0.0.0/8", "bmc": "1", "console_ports": "5900", "disabled": "1", "confirm": "1"}, cookie); rr.Code != http.StatusSeeOther {
		t.Fatalf("confirm: %d", rr.Code)
	}
	if _, err := os.Stat(frag); !os.IsNotExist(err) {
		t.Fatal("disabled: the .conf goes (an older goddns then skips the host)")
	}
	b, _ := os.ReadFile(frag + ".disabled")
	if !strings.Contains(string(b), "disabled        = true") || !strings.Contains(string(b), "console_ports   = [5900]") || !strings.Contains(string(b), "bmc_compat      = true") {
		t.Fatalf("fragment:\n%s", b)
	}

	// the page: the running config is what a reload would load
	c2, err := config.Load(confPath)
	if err != nil {
		t.Fatal(err)
	}
	c.Proxy, c.ProxyDisabled = c2.Proxy, c2.ProxyDisabled
	page := do(h, "GET", "/proxy", "127.0.0.1:1", nil, cookie).Body.String()
	if !strings.Contains(page, `<span class="badge warn">disabled</span>`) || !strings.Contains(page, ">Enable</button>") ||
		!strings.Contains(page, "nobody: not served") || strings.Contains(page, "open to anyone") {
		t.Fatalf("page:\n%s", page)
	}
	// and back
	pre = do(h, "POST", "/proxy/toggle", "127.0.0.1:1", map[string]string{"csrf": csrf, "host": "idrac.example.net"}, cookie).Body.String()
	if !strings.Contains(pre, "Enable <span class=\"mono\">idrac.example.net</span>") || strings.Contains(pre, "disabled        = true") || strings.Contains(pre, `name="disabled"`) {
		t.Fatalf("enable preview:\n%s", pre)
	}
}

// fakeLookup stands in for DNS in the admin tests: public_host (and any
// *.here.example name) is 192.0.2.1, *.away.example is 198.51.100.9, the
// rest doesn't resolve.
func fakeLookup(_ context.Context, name string) ([]string, error) {
	switch {
	case name == "sdns.example" || strings.HasSuffix(name, ".here.example") || name == "here.example":
		return []string{"192.0.2.1"}, nil
	case strings.HasSuffix(name, ".away.example") || name == "away.example":
		return []string{"198.51.100.9"}, nil
	}
	return nil, fmt.Errorf("lookup %s: no such host", name)
}

// A redirect host with "also www": the preview shows both files, whether each
// name points here and how its certificate comes; confirm writes both, and
// the page lists them as redirects with their certificate.
func TestProxyRedirectWithWWW(t *testing.T) {
	c := mkConfig(t, "")
	c.PublicHost = "sdns.example"
	h, _ := newHandler(t, c)
	dir := t.TempDir()
	confPath := filepath.Join(dir, "goddns.conf")
	if err := os.WriteFile(confPath, []byte("cert_file = \"/tmp/c.pem\"\nkey_file = \"/tmp/k.pem\"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	h.EnableVhostEditing(confPath, nil)
	h.SetCertStatus(func(n string) tlsmgr.CertStatus {
		return tlsmgr.CertStatus{Challenge: "TLS-ALPN-01", Listed: true, ACME: true}
	})
	cookie := login(t, h)
	csrf := h.csrfFor("admin")
	form := map[string]string{"csrf": csrf, "kind": "redirect", "host": "parked.here.example",
		"redirect": "https://www.shop.away.example", "code": "301", "keep_path": "1", "also_www": "1",
		"upstream": "http://stale", "bmc": "1"} // a hidden proxy field's leftovers are ignored
	b := do(h, "POST", "/proxy/set", "127.0.0.1:1", form, cookie).Body.String()
	for _, want := range []string{`[proxy.&#34;parked.here.example&#34;]`, `[proxy.&#34;www.parked.here.example&#34;]`,
		`redirect        = &#34;https://www.shop.away.example&#34;`, "redirect_code   = 301", "keep_path       = true",
		"points here (192.0.2.1)", "TLS-ALPN-01", `name="also_www" value="1"`, `name="kind" value="redirect"`} {
		if !strings.Contains(b, want) {
			t.Errorf("preview lacks %s", want)
		}
	}
	if strings.Contains(b, "upstream        =") || strings.Contains(b, "bmc_compat") {
		t.Error("a redirect's file carries proxy settings")
	}
	if _, err := os.Stat(filepath.Join(dir, "proxy.d", "parked.here.example.conf")); err == nil {
		t.Fatal("the preview wrote a file")
	}
	form["confirm"] = "1"
	if rr := do(h, "POST", "/proxy/set", "127.0.0.1:1", form, cookie); rr.Code != http.StatusSeeOther {
		t.Fatalf("confirm: %d %s", rr.Code, rr.Body.String())
	}
	for _, host := range []string{"parked.here.example", "www.parked.here.example"} {
		cfg, err := config.Load(confPath)
		if err != nil {
			t.Fatal(err)
		}
		r, ok := cfg.Proxy[host]
		if !ok || r.Redirect != "https://www.shop.away.example" || r.Code() != 301 || !r.KeepPath || r.Upstream != "" || r.BMCCompat {
			t.Errorf("%s: %+v %v", host, r, ok)
		}
	}

	// a name that points elsewhere: said, not refused
	b = do(h, "POST", "/proxy/set", "127.0.0.1:1", map[string]string{"csrf": csrf, "kind": "redirect",
		"host": "old.away.example", "redirect": "https://new.here.example", "code": "302"}, cookie).Body.String()
	if !strings.Contains(b, "points elsewhere (198.51.100.9)") || !strings.Contains(b, "not to this server (192.0.2.1)") {
		t.Errorf("elsewhere: %s", b)
	}
	// apex → www of the same domain: "also www" is dropped (www is the target)
	b = do(h, "POST", "/proxy/set", "127.0.0.1:1", map[string]string{"csrf": csrf, "kind": "redirect",
		"host": "shop.here.example", "redirect": "https://www.shop.here.example", "also_www": "1"}, cookie).Body.String()
	if !strings.Contains(b, `[proxy.&#34;shop.here.example&#34;]`) || strings.Contains(b, `[proxy.&#34;www.shop.here.example&#34;]`) ||
		strings.Contains(b, "points back at") || strings.Contains(b, `name="also_www"`) {
		t.Errorf("apex→www with also_www: %s", b)
	}
	// a redirect back to itself
	b = do(h, "POST", "/proxy/set", "127.0.0.1:1", map[string]string{"csrf": csrf, "kind": "redirect",
		"host": "loop.here.example", "redirect": "https://loop.here.example/x"}, cookie).Body.String()
	if !strings.Contains(b, "points back at") {
		t.Errorf("loop accepted: %s", b)
	}
}

// The page shows a redirect row and the certificate column.
func TestProxyPageRedirectRow(t *testing.T) {
	h, _ := newHandler(t, mkConfig(t, `
[proxy."parked.example.net"]
redirect = "https://www.example.net"
redirect_code = 302
keep_path = true

[proxy."app.example.net"]
upstream = "http://10.0.0.30:3000"
allow = ["10.0.0.0/8"]
`))
	h.SetCertStatus(func(n string) tlsmgr.CertStatus {
		if n == "app.example.net" {
			return tlsmgr.CertStatus{Source: "file", Listed: true}
		}
		return tlsmgr.CertStatus{Challenge: "TLS-ALPN-01", Listed: true, ACME: true}
	})
	confPath := filepath.Join(t.TempDir(), "goddns.conf")
	if err := os.WriteFile(confPath, []byte(""), 0o640); err != nil {
		t.Fatal(err)
	}
	h.EnableVhostEditing(confPath, nil)
	cookie := login(t, h)
	b := do(h, "GET", "/proxy", "127.0.0.1:1", nil, cookie).Body.String()
	for _, want := range []string{"<th scope=\"col\">Certificate</th>", `<span class="badge">302</span> https://www.example.net`,
		`<span class="badge">redirect</span>`, ">our certificate<", ">waiting<", `name="kind" value="redirect"`, "/static/proxykind.js",
		"anyone (redirect)"} {
		if !strings.Contains(b, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	if strings.Contains(b, "open to anyone") || strings.Contains(b, "▲ anyone") {
		t.Error("an open redirect raised the open-host warning")
	}
}

func TestCertCell(t *testing.T) {
	soon := time.Now().Add(3 * 24 * time.Hour)
	later := time.Now().Add(60 * 24 * time.Hour)
	for _, c := range []struct {
		st   tlsmgr.CertStatus
		want string
		warn bool
	}{
		{tlsmgr.CertStatus{Source: "file", NotAfter: later}, "our certificate", false},
		{tlsmgr.CertStatus{Source: "acme", Challenge: "TLS-ALPN-01", NotAfter: later, ACME: true}, "Let's Encrypt · TLS-ALPN-01", false},
		{tlsmgr.CertStatus{Source: "acme", Challenge: "TLS-ALPN-01", NotAfter: soon, ACME: true}, "Let's Encrypt · TLS-ALPN-01", true},
		{tlsmgr.CertStatus{Listed: true}, "none", true}, // ACME off
		{tlsmgr.CertStatus{Listed: true, ACME: true, Challenge: "TLS-ALPN-01"}, "waiting", true},
		{tlsmgr.CertStatus{ACME: true}, "none", true}, // not listed
		{tlsmgr.CertStatus{Listed: true, ACME: true, Challenge: "TLS-ALPN-01", RetryAt: time.Date(2026, 12, 12, 9, 5, 0, 0, time.Local)}, "waiting · retry 09:05", true},
	} {
		got, warn, _ := certCell(c.st)
		if got != c.want || warn != c.warn {
			t.Errorf("%+v: %q %t", c.st, got, warn)
		}
	}
}
