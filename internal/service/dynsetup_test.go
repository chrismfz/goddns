package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/filezone"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/zonemgr"
)

// dynRig: a managed static parent shop.example.org held by kim; zones the
// manager creates show up in the inventory (dynamic when their stanza says
// so); the static editor edits the parent's file; BIND "serves" the files.
func dynRig(t *testing.T) (*Service, string, *[]string) {
	t.Helper()
	s, inv, lines := zoneRig(t)
	cfg := s.cfg()
	cfg.TSIGName = "ddns-update."
	base := append([]named.Zone(nil), inv.Zones...)
	mk := s.ZoneMgr
	s.ZoneMgr = func(c *config.Config) *zonemgr.Manager {
		m := mk(c)
		m.DynamicKey = c.TSIGName
		m.Inv = func() (*named.Inventory, error) { return s.Inv(c) }
		return m
	}
	s.Inv = func(c *config.Config) (*named.Inventory, error) {
		out := &named.Inventory{Zones: append([]named.Zone(nil), base...)}
		src, _ := os.ReadFile(c.ManagedInclude)
		st, _ := zonemgr.ParseInclude(string(src))
		for _, z := range st {
			stanza := string(src[z.Start:z.End])
			dyn := strings.Contains(stanza, "update-policy")
			nz := named.Zone{Name: z.Name, Type: "master", Path: z.File, Dynamic: dyn}
			if dyn {
				nz.UpdateKeys = []string{"ddns-update"}
			}
			out.Zones = append(out.Zones, nz)
		}
		return out, nil
	}
	os.MkdirAll(filepath.Join(cfg.ManagedZoneDir, "dynamic"), 0o770)
	dir := t.TempDir()
	s.FileEd = func(c *config.Config) *filezone.Editor {
		return &filezone.Editor{Editable: zonemgr.EditableZones(nil, c.ManagedInclude, ""), LockDir: filepath.Join(dir, "l"), BackupDir: filepath.Join(dir, "b"),
			HostPanel: func() string { return "" }, Inv: func() (*named.Inventory, error) { return s.Inv(c) },
			CheckZone: func(string, []byte) error { return nil }, Reload: func(string) error { return nil },
			Verify: func(string, uint32) error { return nil }}
	}
	s.ZoneRecords = func(c *config.Config, zone string) ([]dns.RR, error) {
		inv, _ := s.Inv(c)
		z := inv.ZoneByName(zone)
		if z == nil {
			return nil, os.ErrNotExist
		}
		b, err := os.ReadFile(z.Path)
		if err != nil {
			return nil, err
		}
		var out []dns.RR
		p := dns.NewZoneParser(strings.NewReader(string(b)), dns.Fqdn(zone), "")
		for rr, ok := p.Next(); ok; rr, ok = p.Next() {
			out = append(out, rr)
		}
		return out, p.Err()
	}
	s.PublicNS = func(string) ([]string, error) {
		return []string{"desi.ns.cloudflare.com", "rob.ns.cloudflare.com"}, nil
	}
	if err := s.UserAdd(who, "kim", provPass, RoleUser); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ZoneCreate(who, "shop.example.org", nil, "kim", true); err != nil {
		t.Fatal(err)
	}
	pz, _ := s.Inv(cfg)
	return s, pz.ZoneByName("shop.example.org").Path, lines
}

func TestDynSetupAndRemove(t *testing.T) {
	s, parentFile, lines := dynRig(t)
	kim := Actor{User: "kim", Role: RoleUser}
	// preview: nothing written
	res, err := s.DynSetup(kim, "shop.example.org", "Dyn", false)
	if err != nil || res.Child != "dyn.shop.example.org" || len(res.Delegation) != 2 || res.PublicHere ||
		!strings.Contains(res.Stanza, "grant ddns-update. subdomain dyn.shop.example.org. A AAAA") {
		t.Fatalf("preview: %+v %v", res, err)
	}
	if c, _ := s.DynChild(kim, "shop.example.org"); c != "" {
		t.Fatal("the preview made the zone")
	}
	*lines = nil
	res, err = s.DynSetup(kim, "shop.example.org", "dyn", true)
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := s.DynChild(kim, "shop.example.org"); c != "dyn.shop.example.org" {
		t.Fatalf("child: %q", c)
	}
	var nsAt []string
	pr, _ := s.zoneRecords("shop.example.org")
	for _, rr := range pr {
		if ns, ok := rr.(*dns.NS); ok && ns.Hdr.Name == "dyn.shop.example.org." {
			nsAt = append(nsAt, ns.Ns)
		}
	}
	if strings.Join(nsAt, ",") != "ns1.example.com.,ns2.example.com." {
		t.Fatalf("delegation: %v", nsAt)
	}
	if g, _ := s.store.GrantsFor("kim"); !containsStr(g, "dyn.shop.example.org") {
		t.Fatalf("grant: %v", g)
	}
	if a := strings.Join(*lines, "\n"); !strings.Contains(a, "dyndns-setup parent=shop.example.org zone=dyn.shop.example.org") {
		t.Fatalf("audit: %v", a)
	}
	// a DynDNS name in it works for kim
	if _, _, err := s.DDNSAdd(kim, "home.dyn.shop.example.org", "dyn.shop.example.org", 60); err != nil {
		t.Fatalf("ddns add: %v", err)
	}
	// once only
	if _, err := s.DynSetup(kim, "shop.example.org", "home", false); !IsInvalid(err) {
		t.Fatalf("second: %v", err)
	}
	// remove: names, delegation and zone go
	rm, err := s.DynRemove(kim, "dyn.shop.example.org", false)
	if err != nil || len(rm.Names) != 1 || len(rm.Delegation) != 2 {
		t.Fatalf("remove preview: %+v %v", rm, err)
	}
	// the DynDNS form offers the dynamic zone, not the static parent
	if zs, _ := s.DDNSZones(kim); strings.Join(zs, ",") != "dyn.shop.example.org" {
		t.Fatalf("DDNSZones: %v", zs)
	}
	if _, err := s.DynRemove(kim, "dyn.shop.example.org", true); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.DynChild(kim, "shop.example.org"); c != "" {
		t.Fatal("child still there")
	}
	if b, _ := os.ReadFile(parentFile); strings.Contains(string(b), "dyn") {
		t.Fatalf("delegation left:\n%s", b)
	}
	if rs, _ := s.store.List(); len(rs) != 0 {
		t.Fatalf("names left: %+v", rs)
	}
}

func TestDynSetupRefusals(t *testing.T) {
	s, _, _ := dynRig(t)
	kim := Actor{User: "kim", Role: RoleUser}
	if _, err := s.DynSetup(Actor{User: "lee", Role: RoleUser}, "shop.example.org", "dyn", false); !IsForbidden(err) {
		t.Fatalf("not hers: %v", err)
	}
	for _, l := range []string{"", "a.b", "-x", "Ω", strings.Repeat("a", 64)} {
		if _, err := s.DynSetup(kim, "shop.example.org", l, false); !IsInvalid(err) {
			t.Errorf("label %q: %v", l, err)
		}
	}
	// a name that already has records in the parent
	if _, err := s.EditRecord(who, "shop.example.org", "add", "www.shop.example.org. 60 IN A 192.0.2.1", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DynSetup(kim, "shop.example.org", "www", false); err == nil || !strings.Contains(err.Error(), "already has records") {
		t.Fatalf("taken: %v", err)
	}
	// a zone not edited here (the rig's example.com) and a dynamic zone
	if _, err := s.DynSetup(who, "example.com", "dyn", false); !IsInvalid(err) {
		t.Fatalf("not editable: %v", err)
	}
	// public NS ours: nothing for the customer to add
	s.PublicNS = func(string) ([]string, error) { return []string{"ns1.example.com", "ns2.example.com"}, nil }
	if res, err := s.DynSetup(kim, "shop.example.org", "dyn", false); err != nil || !res.PublicHere {
		t.Fatalf("ours: %+v %v", res, err)
	}
	// a zone served deeper below the chosen name
	s.ZoneCreate(who, "x.deep.shop.example.org", nil, "", true)
	if _, err := s.DynSetup(kim, "shop.example.org", "deep", false); err == nil || !strings.Contains(err.Error(), "below") {
		t.Fatalf("deeper zone: %v", err)
	}
	// revoking the parent revokes its DynDNS zone
	s.PublicNS = func(string) ([]string, error) { return nil, nil }
	if _, err := s.DynSetup(kim, "shop.example.org", "dyn2", true); err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke(who, "kim", "shop.example.org"); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.store.GrantsFor("kim"); len(g) != 0 {
		t.Fatalf("grants left: %v", g)
	}
	// not a DynDNS zone: refused
	if _, err := s.DynRemove(who, "shop.example.org", false); !IsInvalid(err) {
		t.Fatalf("remove static: %v", err)
	}
}
