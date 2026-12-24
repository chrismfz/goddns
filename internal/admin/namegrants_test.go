package admin

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/service"
)

// Assign a DynDNS name and a proxy host from the users page; the user sees
// them ("assigned to you", no Delete), turns the host off and on, and the
// admin revokes the name with the token replaced.
func TestNameGrantsUI(t *testing.T) {
	c := mkConfig(t, "")
	h, st := newHandler(t, c)
	h.svc.ConfPath = filepath.Join(filepath.Dir(c.DBPath), "goddns.conf")
	h.svc.Reload = func() {}
	admin := login(t, h)
	csrf := h.csrfFor("admin")
	adminActor := service.Actor{User: "admin", Role: service.RoleAdmin}

	if err := h.svc.UserAdd(adminActor, "liakos", "liakospass1", "user"); err != nil {
		t.Fatal(err)
	}
	st.Add("liakos.ddns.example", "ddns.example", 60)
	st.Add("office.ddns.example", "ddns.example", 60)
	if _, err := h.svc.VhostSet(adminActor, "nas.example", config.ProxyRule{Upstream: "http://10.0.0.5:80"}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.VhostSet(adminActor, "parked.example", config.ProxyRule{Redirect: "https://www.example.org"}, true); err != nil {
		t.Fatal(err)
	}
	if rr := do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "assign", "name": "liakos", "kind": "proxy", "item": "parked.example"}, admin); rr.Code != http.StatusSeeOther {
		t.Fatalf("assign redirect: %d", rr.Code)
	}

	for kind, item := range map[string]string{"ddns": "liakos.ddns.example", "proxy": "nas.example"} {
		rr := do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "assign", "name": "liakos", "kind": kind, "item": item}, admin)
		if rr.Code != http.StatusSeeOther {
			t.Fatalf("assign %s: %d %s", kind, rr.Code, rr.Body.String())
		}
	}
	page := do(h, "GET", "/users", "127.0.0.1:1", nil, admin).Body.String()
	if !strings.Contains(page, "liakos.ddns.example") || !strings.Contains(page, "⇄ nas.example") {
		t.Fatal("users page doesn't show the assigned names")
	}
	if d := do(h, "GET", "/ddns", "127.0.0.1:1", nil, admin).Body.String(); !strings.Contains(d, "<td style=\"max-width:240px;overflow-wrap:anywhere\"><a href=\"/users\">liakos</a>") {
		t.Fatal("admin DynDNS page doesn't say who it's assigned to")
	}

	user := loginAs(t, h, "liakos", "liakospass1")
	d := do(h, "GET", "/ddns", "127.0.0.1:1", nil, user).Body.String()
	if !strings.Contains(d, "liakos.ddns.example") || strings.Contains(d, "office.ddns.example") || !strings.Contains(d, "assigned to you") {
		t.Fatalf("user DynDNS page:\n%s", d)
	}
	if strings.Contains(d, `aria-label="Delete liakos.ddns.example.`) {
		t.Fatal("an assigned name must have no Delete")
	}
	ucsrf := h.csrfFor("liakos")
	if rr := do(h, "POST", "/ddns/del", "127.0.0.1:1", map[string]string{"csrf": ucsrf, "fqdn": "liakos.ddns.example", "confirm": "1"}, user); rr.Code != http.StatusForbidden {
		t.Fatalf("user delete of an assigned name: %d", rr.Code)
	}

	p := do(h, "GET", "/proxy", "127.0.0.1:1", nil, user).Body.String()
	if !strings.Contains(p, "nas.example") || !strings.Contains(p, "Turn off") ||
		!strings.Contains(p, "301 → https://www.example.org") || !strings.Contains(p, "anyone (redirect)") {
		t.Fatalf("user proxy page:\n%s", p)
	}
	if rr := do(h, "POST", "/proxy/toggle", "127.0.0.1:1", map[string]string{"csrf": ucsrf, "host": "nas.example", "state": "off"}, user); rr.Code != http.StatusSeeOther {
		t.Fatalf("turn off: %d %s", rr.Code, rr.Body.String())
	}
	if e, _ := h.svc.VhostGet(adminActor, "nas.example"); !e.Rule.Disabled {
		t.Fatal("host not off")
	}
	if p := do(h, "GET", "/proxy", "127.0.0.1:1", nil, user).Body.String(); !strings.Contains(p, "Turn on") {
		t.Fatal("page should offer Turn on")
	}
	// admin-only proxy pages stay closed to the user
	for _, path := range []string{"/proxy/edit?host=nas.example"} {
		if rr := do(h, "GET", path, "127.0.0.1:1", nil, user); rr.Code != http.StatusForbidden {
			t.Fatalf("GET %s as user: %d", path, rr.Code)
		}
	}
	for _, path := range []string{"/proxy/set", "/proxy/del"} {
		if rr := do(h, "POST", path, "127.0.0.1:1", map[string]string{"csrf": ucsrf, "host": "nas.example", "upstream": "http://10.6.6.6", "confirm": "1"}, user); rr.Code != http.StatusForbidden {
			t.Fatalf("POST %s as user: %d", path, rr.Code)
		}
	}
	// the switch needs CSRF, and only works on a host the user holds
	if rr := do(h, "POST", "/proxy/toggle", "127.0.0.1:1", map[string]string{"host": "nas.example", "state": "on"}, user); rr.Code != http.StatusBadRequest {
		t.Fatalf("toggle without csrf: %d", rr.Code)
	}
	if _, err := h.svc.VhostSet(adminActor, "other.example", config.ProxyRule{Upstream: "http://10.0.0.7:80"}, true); err != nil {
		t.Fatal(err)
	}
	if rr := do(h, "POST", "/proxy/toggle", "127.0.0.1:1", map[string]string{"csrf": ucsrf, "host": "other.example", "state": "off"}, user); rr.Code != http.StatusForbidden {
		t.Fatalf("toggle of a host not held: %d", rr.Code)
	}
	if e, _ := h.svc.VhostGet(adminActor, "other.example"); e.Rule.Disabled {
		t.Fatal("a host the user doesn't hold was switched off")
	}

	// revoke the DynDNS name: confirm page with the token box ticked, then a new token
	rr := do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "unassign", "name": "liakos", "kind": "ddns", "item": "liakos.ddns.example"}, admin)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `name="rotate" value="1" checked`) {
		t.Fatalf("revoke confirm: %d", rr.Code)
	}
	rr = do(h, "POST", "/users", "127.0.0.1:1", map[string]string{"csrf": csrf, "op": "unassign", "name": "liakos", "kind": "ddns", "item": "liakos.ddns.example", "confirm": "1", "rotate": "1"}, admin)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "shown <b>once</b>") {
		t.Fatalf("revoke result: %d %s", rr.Code, rr.Body.String())
	}
	if d := do(h, "GET", "/ddns", "127.0.0.1:1", nil, user).Body.String(); strings.Contains(d, "liakos.ddns.example") {
		t.Fatal("revoked name still shown to the user")
	}
}
