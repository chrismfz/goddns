package admin

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/proxy"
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
	for _, want := range []string{"<h1>Proxy hosts</h1>", "idrac.example.net", "IP ranges · 1", "console :5900", "BMC",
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
