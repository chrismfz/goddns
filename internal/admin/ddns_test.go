package admin

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/chrismfz/goddns/internal/store"
)

// The DynDNS page: the list with its filters, and one name's set-up help with
// a placeholder token (the real one exists only right after add/rotate).
func TestDDNSPage(t *testing.T) {
	h, st := newHandler(t, mkConfig(t, ""))
	st.Add("home.ddns.myip.gr", "ddns.myip.gr", 60)
	st.Add("cam.other.example", "other.example", 60)
	cookie := login(t, h)

	page := do(h, "GET", "/ddns", "127.0.0.1:1", nil, cookie)
	b := page.Body.String()
	for _, want := range []string{"<h1>DynDNS</h1>", "home.ddns.myip.gr.", "cam.other.example.", "All · 2", "Quiet · 0",
		`href="/ddns?zone=other.example"`, `id="ddns-add"`, `href="/ddns?name=home.ddns.myip.gr.#setup"`, `aria-current="page">DynDNS</a>`} {
		if !strings.Contains(b, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	if strings.Contains(b, `id="setup"`) {
		t.Error("set-up panel without ?name=")
	}

	zone := do(h, "GET", "/ddns?zone=ddns.myip.gr", "127.0.0.1:1", nil, cookie).Body.String()
	if !strings.Contains(zone, "home.ddns.myip.gr.") || strings.Contains(zone, "cam.other.example.") {
		t.Error("zone filter")
	}
	if none := do(h, "GET", "/ddns?show=quiet", "127.0.0.1:1", nil, cookie).Body.String(); !strings.Contains(none, "No DynDNS name matches") {
		t.Error("empty filter result")
	}

	setup := do(h, "GET", "/ddns?name=home.ddns.myip.gr", "127.0.0.1:1", nil, cookie)
	b = setup.Body.String()
	for _, want := range []string{`id="setup"`, "Set up <span class=\"mono\">home.ddns.myip.gr</span>", "MikroTik", "schtasks /create",
		"/update/&lt;token&gt;", "nic/update?hostname=home.ddns.myip.gr", "Router quiet?", "last call never"} {
		if !strings.Contains(b, want) {
			t.Errorf("set-up lacks %s", want)
		}
	}
	if strings.Contains(b, "Save it now") {
		t.Error("placeholder page claims a fresh token")
	}
	if rr := do(h, "GET", "/ddns?name=nope.ddns.myip.gr", "127.0.0.1:1", nil, cookie); rr.Code != http.StatusNotFound {
		t.Errorf("unknown name: %d", rr.Code)
	}

	// add: the fresh token is on the page, in every snippet
	csrf := h.csrfFor("admin")
	rr := do(h, "POST", "/ddns/add", "127.0.0.1:1", map[string]string{"fqdn": "nas", "zone": "ddns.myip.gr", "ttl": "60", "csrf": csrf, "note": "the NAS"}, cookie)
	b = rr.Body.String()
	if rr.Code != 200 || !strings.Contains(b, "Save it now") || strings.Contains(b, "&lt;token&gt;") || !strings.Contains(b, "New token for") {
		t.Fatalf("add: %d\n%s", rr.Code, b)
	}
	// delete lands back on the DynDNS page
	if rr := do(h, "POST", "/ddns/del", "127.0.0.1:1", map[string]string{"fqdn": "nas.ddns.myip.gr", "csrf": csrf, "confirm": "1"}, cookie); rr.Header().Get("Location") != "/ddns" {
		t.Errorf("del redirect: %q", rr.Header().Get("Location"))
	}
}

func TestFilterDDNS(t *testing.T) {
	all := recordViews([]store.Record{
		{FQDN: "home.example.com.", Zone: "example.com.", LastSeen: time.Now()},
		{FQDN: "cam.example.org.", Zone: "example.org.", LastSeen: time.Now().Add(-9 * 24 * time.Hour)},
	})
	names := func(vs []recordView) (out []string) {
		for _, v := range vs {
			out = append(out, v.FQDN)
		}
		return out
	}
	for _, c := range []struct{ show, zone, want string }{
		{"", "", "home.example.com. cam.example.org."},
		{"quiet", "", "cam.example.org."},
		{"", "example.com", "home.example.com."},
		{"quiet", "example.com", ""},
	} {
		if got := strings.Join(names(filterDDNS(all, c.show, c.zone)), " "); got != c.want {
			t.Errorf("%q %q: %q, want %q", c.show, c.zone, got, c.want)
		}
	}
}
