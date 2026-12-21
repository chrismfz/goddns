package admin

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/store"
)

// A customer with a plan adds its own proxy host on a shared domain from its
// proxy page, gets a refusal back in the form (never the password), changes
// and removes the host; the admin shares the domain from the proxy page.
func TestCustomerHostsUI(t *testing.T) {
	c := mkConfig(t, "")
	c.PublicHost = "gw.example"
	h, _ := newHandler(t, c)
	h.svc.ConfPath = filepath.Join(filepath.Dir(c.DBPath), "goddns.conf")
	h.svc.Reload = func() {}
	h.svc.LookupHost = func(context.Context, string) ([]string, error) { return []string{"198.51.100.10"}, nil }
	h.svc.CertCovers = func(name string) bool { return strings.HasSuffix(name, ".free.example") }
	admin := login(t, h)
	adminActor := service.Actor{User: "admin", Role: service.RoleAdmin}

	if rr := do(h, "POST", "/proxy/shared", "127.0.0.1:1", map[string]string{"csrf": h.csrfFor("admin"), "op": "add", "domain": "free.example"}, admin); rr.Code != http.StatusSeeOther {
		t.Fatalf("share: %d %s", rr.Code, rr.Body.String())
	}
	if p := do(h, "GET", "/proxy", "127.0.0.1:1", nil, admin).Body.String(); !strings.Contains(p, `aria-label="Stop sharing free.example"`) {
		t.Fatal("the admin's proxy page doesn't list the shared domain")
	}
	if err := h.svc.UserAdd(adminActor, "kim", "kimpass1234", "user"); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.LimitsSet(adminActor, "kim", &store.Limits{ProxyHosts: 1}); err != nil {
		t.Fatal(err)
	}
	kim := loginAs(t, h, "kim", "kimpass1234")
	csrf := h.csrfFor("kim")
	if p := do(h, "GET", "/proxy", "127.0.0.1:1", nil, kim).Body.String(); !strings.Contains(p, "mine-form") || !strings.Contains(p, "&lt;name&gt;.free.example") {
		t.Fatalf("no form for a plan with proxy hosts:\n%s", p)
	}
	// a refusal comes back in the page, the form kept, the password not
	rr := do(h, "POST", "/proxy/mine/set", "127.0.0.1:1", map[string]string{"csrf": csrf, "host": "cam.free.example", "upstream": "http://10.0.0.5", "login": "me", "password": "secret-password-1"}, kim)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "public address") || !strings.Contains(rr.Body.String(), `value="http://10.0.0.5"`) || strings.Contains(rr.Body.String(), "secret-password-1") {
		t.Fatalf("refusal: %d", rr.Code)
	}
	if rr := do(h, "POST", "/proxy/mine/set", "127.0.0.1:1", map[string]string{"csrf": csrf, "host": "cam.free.example", "upstream": "http://203.0.113.7:8080", "allow": "203.0.113.0/24"}, kim); rr.Code != http.StatusSeeOther {
		t.Fatalf("add: %d %s", rr.Code, rr.Body.String())
	}
	p := do(h, "GET", "/proxy?host=cam.free.example", "127.0.0.1:1", nil, kim).Body.String()
	if !strings.Contains(p, `aria-label="Remove cam.free.example"`) || !strings.Contains(p, `value="http://203.0.113.7:8080"`) {
		t.Fatalf("own host / Change prefill:\n%s", p)
	}
	// remove: a confirm page first, then gone
	if rr := do(h, "POST", "/proxy/mine/del", "127.0.0.1:1", map[string]string{"csrf": csrf, "host": "cam.free.example"}, kim); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "yes, remove") {
		t.Fatalf("confirm: %d", rr.Code)
	}
	if rr := do(h, "POST", "/proxy/mine/del", "127.0.0.1:1", map[string]string{"csrf": csrf, "host": "cam.free.example", "confirm": "1"}, kim); rr.Code != http.StatusSeeOther {
		t.Fatalf("remove: %d %s", rr.Code, rr.Body.String())
	}
	if p := do(h, "GET", "/proxy", "127.0.0.1:1", nil, kim).Body.String(); strings.Contains(p, "cam.free.example</td>") {
		t.Fatal("still listed")
	}
}
