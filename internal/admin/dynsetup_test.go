package admin

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/filezone"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/zonemgr"
)

func TestDynSetupUI(t *testing.T) {
	c := mkConfig(t, "")
	h, _ := newHandler(t, c)
	dir := t.TempDir()
	nc, inc := filepath.Join(dir, "named.conf"), filepath.Join(dir, "goddns-zones.conf")
	os.WriteFile(nc, []byte("include \""+inc+"\";\n"), 0o644)
	c.ManagedInclude, c.ManagedZoneDir, c.ZoneNS, c.TSIGName = inc, filepath.Join(dir, "zones"), []string{"ns1.example.com"}, "ddns-update."
	os.MkdirAll(filepath.Join(dir, "zones", "dynamic"), 0o770)
	inv := func() (*named.Inventory, error) {
		out := &named.Inventory{}
		src, _ := os.ReadFile(inc)
		st, _ := zonemgr.ParseInclude(string(src))
		for _, z := range st {
			dyn := strings.Contains(string(src[z.Start:z.End]), "update-policy")
			out.Zones = append(out.Zones, named.Zone{Name: z.Name, Type: "master", Path: z.File, Dynamic: dyn})
		}
		return out, nil
	}
	h.svc.Inv = func(*config.Config) (*named.Inventory, error) { return inv() }
	h.svc.ZoneMgr = func(cfg *config.Config) *zonemgr.Manager {
		return &zonemgr.Manager{NamedConf: nc, Include: inc, ZoneDir: filepath.Join(dir, "zones"), LockDir: filepath.Join(dir, "l"),
			DynamicKey: "ddns-update.", Inv: inv, CheckZone: func(string, []byte) error { return nil },
			CheckConf: func() error { return nil }, Reconfig: func() error { return nil }, Verify: func(string) error { return nil }}
	}
	h.svc.FileEd = func(cfg *config.Config) *filezone.Editor {
		return &filezone.Editor{Editable: zonemgr.EditableZones(nil, inc, ""), LockDir: filepath.Join(dir, "fl"), BackupDir: filepath.Join(dir, "b"),
			HostPanel: func() string { return "" }, Inv: inv, CheckZone: func(string, []byte) error { return nil },
			Reload: func(string) error { return nil }, Verify: func(string, uint32) error { return nil }}
	}
	h.svc.ZoneRecords = func(_ *config.Config, zone string) ([]dns.RR, error) {
		i, _ := inv()
		z := i.ZoneByName(zone)
		if z == nil {
			return nil, os.ErrNotExist
		}
		b, _ := os.ReadFile(z.Path)
		var out []dns.RR
		p := dns.NewZoneParser(strings.NewReader(string(b)), dns.Fqdn(zone), "")
		for rr, ok := p.Next(); ok; rr, ok = p.Next() {
			out = append(out, rr)
		}
		return out, p.Err()
	}
	h.svc.PublicNS = func(string) ([]string, error) { return []string{"desi.ns.cloudflare.com"}, nil }
	if _, err := h.svc.ZoneCreate(service.Actor{User: "admin", Role: service.RoleAdmin}, "shop.example.org", nil, "", true); err != nil {
		t.Fatal(err)
	}
	admin := login(t, h)
	csrf := h.csrfFor("admin")

	page := do(h, "GET", "/zone/dyndns?name=shop.example.org", "127.0.0.1:1", nil, admin).Body.String()
	if !strings.Contains(page, `name="label"`) {
		t.Fatal("no wizard form")
	}
	rr := do(h, "POST", "/zone/dyndns", "127.0.0.1:1", map[string]string{"csrf": csrf, "name": "shop.example.org", "op": "setup", "label": "dyn"}, admin)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "subdomain dyn.shop.example.org.") || !strings.Contains(rr.Body.String(), "desi.ns.cloudflare.com") {
		t.Fatalf("preview: %d %s", rr.Code, rr.Body.String())
	}
	rr = do(h, "POST", "/zone/dyndns", "127.0.0.1:1", map[string]string{"csrf": csrf, "name": "shop.example.org", "op": "setup", "label": "dyn", "confirm": "1"}, admin)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("create: %d %s", rr.Code, rr.Body.String())
	}
	if page := do(h, "GET", "/zone/dyndns?name=shop.example.org", "127.0.0.1:1", nil, admin).Body.String(); !strings.Contains(page, "is this domain") {
		t.Fatal("zone not shown as made")
	}
	if rr := do(h, "POST", "/zone/dyndns", "127.0.0.1:1", map[string]string{"csrf": csrf, "name": "shop.example.org", "op": "setup", "label": "bad label"}, admin); rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad label: %d", rr.Code)
	}
	rr = do(h, "POST", "/zone/dyndns", "127.0.0.1:1", map[string]string{"csrf": csrf, "name": "shop.example.org", "op": "remove", "confirm": "1"}, admin)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("remove: %d %s", rr.Code, rr.Body.String())
	}
	if rr := do(h, "POST", "/zone/dyndns", "127.0.0.1:1", map[string]string{"csrf": "x", "name": "shop.example.org", "op": "setup", "label": "dyn"}, admin); rr.Code != http.StatusBadRequest {
		t.Fatalf("csrf: %d", rr.Code)
	}
}
