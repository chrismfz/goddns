package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/store"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/zonemgr"
)

func zoneRig(t *testing.T) (*Service, *named.Inventory, *[]string) {
	t.Helper()
	s, _, lines, _ := newSvc(t, `zone_ns = ["ns1.example.com", "ns2.example.com"]`)
	dir := t.TempDir()
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example.com", Type: "master", Path: "/x"}}}
	s.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	nc, inc := filepath.Join(dir, "named.conf"), filepath.Join(dir, "goddns-zones.conf")
	os.WriteFile(nc, []byte("include \""+inc+"\";\n"), 0o644)
	s.cfg().ManagedInclude, s.cfg().ManagedZoneDir = inc, filepath.Join(dir, "zones")
	s.ZoneMgr = func(*config.Config) *zonemgr.Manager {
		return &zonemgr.Manager{NamedConf: nc, Include: inc, ZoneDir: filepath.Join(dir, "zones"), LockDir: filepath.Join(dir, "l"),
			Inv: func() (*named.Inventory, error) { return inv, nil }, CheckZone: func(string, []byte) error { return nil },
			CheckConf: func() error { return nil }, Reconfig: func() error { return nil }, Verify: func(string) error { return nil }}
	}
	return s, inv, lines
}

func TestZoneCreateAssignDelete(t *testing.T) {
	s, inv, lines := zoneRig(t)
	s.UserAdd(who, "kim", "kimpass123", RoleUser)
	*lines = nil

	p, err := s.ZoneCreate(who, "Kim.Example.ORG.", nil, "kim", false)
	if err != nil || p.Zone != "kim.example.org" || !strings.Contains(p.Content, "ns2.example.com.") || len(*lines) != 0 {
		t.Fatalf("preview: %+v %v audit=%v", p, err, *lines)
	}
	if _, err := os.Stat(p.File); !os.IsNotExist(err) {
		t.Fatal("preview created the file")
	}
	if g, _ := s.store.GrantsFor("kim"); len(g) != 0 {
		t.Fatal("preview granted the zone")
	}
	p, err = s.ZoneCreate(who, "kim.example.org", nil, "kim", true)
	if err != nil || p.AssignedTo != "kim" {
		t.Fatalf("create: %+v %v", p, err)
	}
	if g, _ := s.store.GrantsFor("kim"); len(g) != 1 || g[0] != "kim.example.org" {
		t.Fatalf("grant: %v", g)
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "zone-create zone=kim.example.org") {
		t.Fatalf("audit: %v", *lines)
	}
	// the zone list marks it as managed; the static editor allows it
	inv.Zones = append(inv.Zones, named.Zone{Name: "kim.example.org", Type: "master", Path: p.File})
	zl, _ := s.Zones(who)
	if !zl.Managed["kim.example.org"] || zl.Managed["example.com"] {
		t.Fatalf("managed: %v", zl.Managed)
	}
	// delete: the grant goes with it
	if _, err := s.ZoneDelete(who, "kim.example.org", true); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.store.GrantsFor("kim"); len(g) != 0 {
		t.Fatalf("grant survived the zone: %v", g)
	}
}

func TestZoneCreateRefusals(t *testing.T) {
	s, _, _ := zoneRig(t)
	user := Actor{User: "x", Role: RoleUser}
	if _, err := s.ZoneCreate(user, "a.example.org", nil, "", false); !IsForbidden(err) {
		t.Fatalf("user creating a zone: %v", err)
	}
	if _, err := s.ZoneDelete(user, "a.example.org", false); !IsForbidden(err) {
		t.Fatalf("user deleting a zone: %v", err)
	}
	if _, err := s.ZoneCreate(who, "example.com", nil, "", false); !IsInvalid(err) {
		t.Fatalf("existing zone must be a 400-class refusal: %v", err)
	}
	if _, err := s.ZoneDelete(who, "example.com", false); !IsInvalid(err) || !strings.Contains(err.Error(), "defined elsewhere") {
		t.Fatalf("deleting an operator zone: %v", err)
	}
	if _, err := s.ZoneCreate(who, "b.example.org", nil, "ghost", false); !IsInvalid(err) {
		t.Fatalf("assign to a missing user: %v", err)
	}
	// a child zone: parent reported
	p, err := s.ZoneCreate(who, "sub.example.com", nil, "", false)
	if err != nil || p.Parent != "example.com" {
		t.Fatalf("child zone: %+v %v", p, err)
	}
}

func TestDDNSRefusesStaticZone(t *testing.T) {
	s, _, _ := zoneRig(t)
	if _, _, err := s.DDNSAdd(who, "home", "example.com", 0); !IsInvalid(err) || !strings.Contains(err.Error(), "static zone") {
		t.Fatalf("DDNS in a static zone: %v", err)
	}
}

func TestZoneSetEditable(t *testing.T) {
	s, inv, lines := zoneRig(t)
	dir := t.TempDir()
	zf := filepath.Join(dir, "static.example.hosts")
	os.WriteFile(zf, []byte("$TTL 3600\n@ IN SOA ns1.example.com. h.example.com. 1 3600 600 2419200 300\n@ IN NS ns1.example.com.\n"), 0o640)
	inv.Zones = append(inv.Zones, named.Zone{Name: "static.example", Type: "master", Path: zf})
	list := s.cfg().EditableZonesFile
	base := s.ZoneMgr
	s.ZoneMgr = func(c *config.Config) *zonemgr.Manager {
		m := base(c)
		m.EditableFile, m.ConfigEditable = c.EditableZonesFile, c.EditableZones
		m.HostPanel = func() string { return "" } // hermetic
		return m
	}
	*lines = nil

	user := Actor{User: "kim", Role: RoleUser}
	if _, err := s.ZoneSetEditable(user, "static.example", true, true); !IsForbidden(err) {
		t.Fatalf("a user must not enable editing: %v", err)
	}
	p, err := s.ZoneSetEditable(who, "static.example", true, false)
	if err != nil || !p.Changed || p.File != zf || len(*lines) != 0 {
		t.Fatalf("preview: %+v %v audit=%v", p, err, *lines)
	}
	if _, err := s.ZoneSetEditable(who, "static.example", true, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "zone-enable zone=static.example") {
		t.Fatalf("audit: %v", *lines)
	}
	if z, _ := zonemgr.ReadEditableFile(list); len(z) != 1 {
		t.Fatalf("list: %v", z)
	}
	// The file editor (what the UI and records route through) now allows it.
	if !FileEditor(s.cfg()).CanEdit(&inv.Zones[len(inv.Zones)-1]) {
		t.Fatal("FileEditor does not see the enabled zone")
	}
	if _, err := s.ZoneSetEditable(who, "example.org", true, true); !IsInvalid(err) {
		t.Fatalf("a zone not in named.conf must be an InvalidError: %v", err)
	}
	if _, err := s.ZoneSetEditable(who, "static.example", false, true); err != nil {
		t.Fatal(err)
	}
	if FileEditor(s.cfg()).CanEdit(&inv.Zones[len(inv.Zones)-1]) {
		t.Fatal("still editable after disable")
	}
}

// Deleting a zone drops the DynDNS name grants of ITS records only: a name
// in a child zone that is still served keeps its grant.
func TestZoneDeleteDropsOnlyItsNameGrants(t *testing.T) {
	s, _, lines := zoneRig(t)
	s.UserAdd(who, "kim", "kimpass123", RoleUser)
	if _, err := s.ZoneCreate(who, "kim.example.org", nil, "", true); err != nil {
		t.Fatal(err)
	}
	st := s.store.(*store.Store)
	st.Add("cam.kim.example.org", "kim.example.org", 60)
	st.Add("x.ddns.kim.example.org", "ddns.kim.example.org", 60) // a child zone's
	if err := s.NameGrant(who, "kim", NameKindDDNS, "cam.kim.example.org"); err != nil {
		t.Fatal(err)
	}
	if err := s.NameGrant(who, "kim", NameKindDDNS, "x.ddns.kim.example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ZoneDelete(who, "kim.example.org", true); err != nil {
		t.Fatal(err)
	}
	g, _ := st.NameGrantsFor("kim")
	if len(g) != 1 || g[0].Name != "x.ddns.kim.example.org" {
		t.Fatalf("grants after zone delete: %+v", g)
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "name-grant-drop kind=ddns zone=kim.example.org reason=zone-deleted count=1") {
		t.Fatalf("audit: %v", *lines)
	}
}
