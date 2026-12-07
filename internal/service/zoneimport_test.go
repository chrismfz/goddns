package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/filezone"
	"github.com/chrismfz/goddns/internal/named"
)

func snapCount(t *testing.T, s *Service, zone string) int {
	t.Helper()
	l, err := s.store.SnapshotList(zone, 100)
	if err != nil {
		t.Fatal(err)
	}
	return len(l)
}

func TestZoneImportAdd(t *testing.T) {
	s, zp, _, _, lines := undoZone(t)
	file := []byte("$TTL 300\nexample. IN SOA other. x. 9 1 1 1 1\nexample. IN NS other.\nwww IN A 1.1.1.1\nshop IN A 2.2.2.2\nblog IN A 3.3.3.3\n")
	*lines = nil
	res, err := s.ZoneImport(who, "example", file, nil, ImportAdd, false)
	if err != nil || res.CheckErr != "" || !res.Static || len(res.Removed) != 0 || len(res.Added) != 2 {
		t.Fatalf("preview: %+v %v", res, err)
	}
	if b, _ := os.ReadFile(zp); strings.Contains(string(b), "2.2.2.2") || len(*lines) != 0 {
		t.Fatal("the preview wrote")
	}
	// untick blog (its ID: the 6th record)
	var blog int
	for _, r := range res.File.Records {
		if r.Name == "blog" {
			blog = r.ID
		}
	}
	keep := res.File.Defaults()
	delete(keep, blog)
	before := snapCount(t, s, "example")
	res, err = s.ZoneImport(who, "example", file, keep, ImportAdd, true)
	if err != nil || len(res.Added) != 1 || res.PreSnapshot == 0 {
		t.Fatalf("apply: %+v %v", res, err)
	}
	b, _ := os.ReadFile(zp)
	if !strings.Contains(string(b), "2.2.2.2") || strings.Contains(string(b), "3.3.3.3") || !strings.Contains(string(b), "7.7.7.7") ||
		strings.Contains(string(b), "other.") {
		t.Fatalf("file:\n%s", b)
	}
	if snapCount(t, s, "example") != before+1 {
		t.Fatal("no snapshot before the import")
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "zone-import zone=example mode=add added=1 removed=0") {
		t.Fatalf("audit: %v", *lines)
	}
	// again: nothing left to add
	if _, err := s.ZoneImport(who, "example", file, keep, ImportAdd, true); !IsNoChange(err) {
		t.Fatalf("twice: %v", err)
	}
}

func TestZoneImportReplace(t *testing.T) {
	s, zp, _, _, _ := undoZone(t)
	file := []byte("www.example. 300 IN A 3.3.3.3\n")
	res, err := s.ZoneImport(who, "example", file, nil, ImportReplace, false)
	if err != nil || len(res.Added) != 1 || len(res.Removed) != 2 {
		t.Fatalf("preview: %+v %v", res, err)
	}
	if _, err := s.ZoneImport(who, "example", file, nil, ImportReplace, true); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(zp)
	if !strings.Contains(string(b), "3.3.3.3") || strings.Contains(string(b), "1.1.1.1") || strings.Contains(string(b), "7.7.7.7") ||
		!strings.Contains(string(b), "NS") {
		t.Fatalf("file:\n%s", b)
	}
	// nothing ticked: refused, it would empty the zone
	if _, err := s.ZoneImport(who, "example", file, map[int]bool{}, ImportReplace, false); !IsInvalid(err) {
		t.Fatalf("empty replace: %v", err)
	}
}

func TestZoneImportRoles(t *testing.T) {
	s, _, _, _, _ := undoZone(t)
	s.UserAdd(who, "kim", "kimpass123", RoleUser)
	kim := Actor{User: "kim", Role: RoleUser}
	file := []byte("shop.example. IN A 2.2.2.2\n")
	if _, err := s.ZoneImport(kim, "example", file, nil, ImportAdd, false); !IsForbidden(err) {
		t.Fatalf("ungranted: %v", err)
	}
	s.store.GrantAdd("kim", "example")
	if _, err := s.ZoneImport(kim, "example", file, nil, ImportAdd, false); err != nil {
		t.Fatalf("granted add: %v", err)
	}
	if _, err := s.ZoneImport(kim, "example", file, nil, ImportReplace, false); !IsForbidden(err) {
		t.Fatalf("user replace: %v", err)
	}
	if _, err := s.ZoneImportNew(kim, "new.example", nil, "", file, nil, false); !IsForbidden(err) {
		t.Fatalf("user new zone: %v", err)
	}
	if _, err := s.ZoneImport(who, "example", file, nil, "merge", false); !IsInvalid(err) {
		t.Fatalf("bad mode: %v", err)
	}
}

func TestZoneImportProblems(t *testing.T) {
	s, zp, _, _, _ := undoZone(t)
	file := []byte("www.example. IN CNAME other.example.org.\nwww.example. IN A 4.4.4.4\n")
	res, err := s.ZoneImport(who, "example", file, nil, ImportAdd, false)
	if err != nil || !strings.Contains(res.CheckErr, "CNAME") {
		t.Fatalf("preview: %+v %v", res, err)
	}
	if _, err := s.ZoneImport(who, "example", file, nil, ImportAdd, true); !IsInvalid(err) {
		t.Fatalf("apply: %v", err)
	}
	// a checkzone refusal is the preview's CheckErr too
	s2, _, _, _, _ := undoZone(t)
	_ = zp
	fe := s2.FileEd
	s2.FileEd = func(c *config.Config) *filezone.Editor {
		e := fe(c)
		e.CheckZone = func(string, []byte) error { return os.ErrInvalid }
		return e
	}
	res, err = s2.ZoneImport(who, "example", []byte("shop.example. IN A 2.2.2.2\n"), nil, ImportAdd, false)
	if err != nil || res.CheckErr == "" {
		t.Fatalf("checkzone preview: %+v %v", res, err)
	}
	if _, err := s.ZoneImport(who, "example", []byte("www.example.org. IN A 1.1.1.1\n"), nil, ImportAdd, false); !IsInvalid(err) {
		t.Fatalf("foreign name: %v", err)
	}
}

func TestZoneImportNew(t *testing.T) {
	s, inv, lines := zoneRig(t)
	dir := t.TempDir()
	zonePath := func() string { return filepath.Join(s.cfg().ManagedZoneDir, "shop.example.org.hosts") }
	s.Inv = func(*config.Config) (*named.Inventory, error) {
		out := *inv
		if _, err := os.Stat(zonePath()); err == nil {
			out.Zones = append(append([]named.Zone(nil), inv.Zones...), named.Zone{Name: "shop.example.org", Type: "master", Path: zonePath()})
		}
		return &out, nil
	}
	s.FileEd = func(c *config.Config) *filezone.Editor {
		return &filezone.Editor{Editable: []string{"shop.example.org"}, LockDir: filepath.Join(dir, "l"), BackupDir: filepath.Join(dir, "b"),
			HostPanel: func() string { return "" },
			Inv:       func() (*named.Inventory, error) { return s.Inv(c) },
			CheckZone: func(string, []byte) error { return nil }, Reload: func(string) error { return nil },
			Verify: func(string, uint32) error { return nil }}
	}
	s.ZoneRecords = func(_ *config.Config, zone string) ([]dns.RR, error) {
		b, err := os.ReadFile(zonePath())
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
	file := []byte("$TTL 14400\nshop.example.org. IN SOA ns1.old. x.old. 1 1 1 1 1\nshop.example.org. IN NS ns1.old.\n" +
		"shop.example.org. IN A 192.0.2.202\ncpanel IN A 192.0.2.202\nwww IN CNAME shop.example.org.\n_dmarc IN TXT \"v=DMARC1; p=none\"\n")
	res, err := s.ZoneImportNew(who, "shop.example.org", nil, "", file, nil, false)
	if err != nil || res.Create == nil || len(res.Added) != 3 {
		t.Fatalf("preview: %+v %v", res, err)
	}
	if _, err := os.Stat(zonePath()); !os.IsNotExist(err) {
		t.Fatal("the preview created the zone")
	}
	*lines = nil
	res, err = s.ZoneImportNew(who, "shop.example.org", nil, "", file, nil, true)
	if err != nil || res.Warning != "" || len(res.Added) != 3 {
		t.Fatalf("apply: %+v %v", res, err)
	}
	b, _ := os.ReadFile(zonePath())
	if !strings.Contains(string(b), "192.0.2.202") || strings.Contains(string(b), "cpanel") || strings.Contains(string(b), "ns1.old") ||
		!strings.Contains(string(b), "ns1.example.com") || !strings.Contains(string(b), "DMARC1") {
		t.Fatalf("zone:\n%s", b)
	}
	a := strings.Join(*lines, "\n")
	if !strings.Contains(a, "zone-create zone=shop.example.org") || !strings.Contains(a, "zone-import zone=shop.example.org mode=add added=3") {
		t.Fatalf("audit: %v", a)
	}
}

// The new-zone check shows a clash before anything is created; the zone is
// created but its records refused: the zone stays, empty, with a warning.
func TestZoneImportNewProblems(t *testing.T) {
	s, _, lines := zoneRig(t)
	clash := []byte("www.shop.example.org. IN CNAME shop.example.org.\nwww.shop.example.org. IN A 192.0.2.1\n")
	res, err := s.ZoneImportNew(who, "shop.example.org", nil, "", clash, nil, false)
	if err != nil || !strings.Contains(res.CheckErr, "CNAME") {
		t.Fatalf("preview: %+v %v", res, err)
	}
	if _, err := s.ZoneImportNew(who, "shop.example.org", nil, "", clash, nil, true); !IsInvalid(err) {
		t.Fatalf("apply: %v", err)
	}
	// unticked (record 2): no problem left
	if res, err := s.ZoneImportNew(who, "shop.example.org", nil, "", clash, map[int]bool{1: true}, false); err != nil || res.CheckErr != "" {
		t.Fatalf("unticked: %+v %v", res, err)
	}
	// a prefix: parsed as its reverse zone
	res, err = s.ZoneImportNew(who, "192.0.2.0/24", nil, "", []byte("5 IN PTR host.example.org.\n"), nil, false)
	if err != nil || res.Zone != "2.0.192.in-addr.arpa" || len(res.Added) != 1 || !strings.Contains(res.Added[0], "5.2.0.192.in-addr.arpa.") {
		t.Fatalf("prefix: %+v %v", res, err)
	}
	// created, but the zone never becomes editable here: warning, audited
	*lines = nil
	res, err = s.ZoneImportNew(who, "shop.example.org", nil, "", []byte("www.shop.example.org. IN A 192.0.2.1\n"), nil, true)
	if err != nil || !strings.Contains(res.Warning, "the zone was created") || res.Create == nil {
		t.Fatalf("refused write: %+v %v", res, err)
	}
	a := strings.Join(*lines, "\n")
	if !strings.Contains(a, "zone-create zone=shop.example.org") || !strings.Contains(a, "zone-import-") {
		t.Fatalf("audit: %v", a)
	}
}

func TestZoneImportLiveClash(t *testing.T) {
	s, _, _, _, _ := undoZone(t)
	// www has an A: a CNAME there can't be added
	res, err := s.ZoneImport(who, "example", []byte("www.example. IN CNAME other.example.org.\n"), nil, ImportAdd, false)
	if err != nil || !strings.Contains(res.CheckErr, "already has records") {
		t.Fatalf("preview: %+v %v", res, err)
	}
	if _, err := s.ZoneImport(who, "example", []byte("www.example. IN CNAME other.example.org.\n"), nil, ImportAdd, true); !IsInvalid(err) {
		t.Fatalf("apply: %v", err)
	}
	// replace: www's A goes, so the CNAME is fine
	if res, err := s.ZoneImport(who, "example", []byte("www.example. IN CNAME other.example.org.\n"), nil, ImportReplace, false); err != nil || res.CheckErr != "" {
		t.Fatalf("replace: %+v %v", res, err)
	}
}

func TestZoneImportNewChildZone(t *testing.T) {
	s, inv, _ := zoneRig(t)
	inv.Zones = append(inv.Zones, named.Zone{Name: "dyn.shop.example.org", Type: "master", Path: "/y"})
	res, err := s.ZoneImportNew(who, "shop.example.org", nil, "", []byte("www.shop.example.org. IN A 192.0.2.1\nh.dyn.shop.example.org. IN A 192.0.2.2\n"), nil, false)
	if err != nil || len(res.Added) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestZoneImportOtherZone(t *testing.T) {
	s, zp, _, _, _ := undoZone(t)
	inv, _ := s.Inv(nil)
	inv.Zones = append(inv.Zones, named.Zone{Name: "dyn.example", Type: "master", Path: "/x"})
	res, err := s.ZoneImport(who, "example", []byte("shop.example. IN A 2.2.2.2\nh.dyn.example. IN A 3.3.3.3\n"), nil, ImportAdd, false)
	if err != nil || len(res.Added) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	for _, r := range res.File.Records {
		if r.Name == "h.dyn" && (r.Keep || r.Importable()) {
			t.Fatalf("child zone record importable: %+v", r)
		}
	}
	_ = zp
}

func TestZoneExport(t *testing.T) {
	s, _, first, _, _ := undoZone(t)
	os.WriteFile(func() string { z, _ := s.Inv(nil); return z.Zones[0].Path }(), []byte("$ORIGIN example.\n$TTL 60\n@ IN SOA ns.example. host.example. 2 3 4 5 6\n@ IN NS ns.example.\nwww IN A 1.1.1.1\nt IN TXT \"=cmd()\"\nwww IN RRSIG A 13 2 60 20270101000000 20261201000000 1 example. AAAA\n"), 0o640)
	e, err := s.ZoneExport(who, "example", 0)
	if err != nil || e.Serial != 2 {
		t.Fatalf("%+v %v", e, err)
	}
	name, ct, body, err := e.Render("zone", false)
	if err != nil || name != "example.zone" || !strings.HasPrefix(ct, "text/plain") || !strings.Contains(string(body), "$ORIGIN example.") ||
		!strings.Contains(string(body), "SOA") || strings.Contains(string(body), "RRSIG") {
		t.Fatalf("zone: %s %v", body, err)
	}
	if strings.Index(string(body), "SOA") > strings.Index(string(body), "www") {
		t.Fatalf("SOA not first:\n%s", body)
	}
	_, _, body, _ = e.Render("zone", true)
	if strings.Contains(string(body), "IN\tSOA") || strings.Contains(string(body), "IN\tNS") {
		t.Fatalf("noSOANS:\n%s", body)
	}
	_, _, body, _ = e.Render("csv", true)
	if !strings.Contains(string(body), "'\"=cmd()\"") && !strings.Contains(string(body), "\"=cmd()\"") {
		t.Fatalf("csv:\n%s", body)
	}
	_, _, body, _ = e.Render("json", false)
	var j struct {
		Zone    string
		Records []struct{ Name, Type, Data string }
	}
	if err := json.Unmarshal(body, &j); err != nil || j.Zone != "example" || len(j.Records) != 4 {
		t.Fatalf("json %s %v", body, err)
	}
	if _, _, _, err := e.Render("xml", false); !IsInvalid(err) {
		t.Fatal("xml")
	}
	// a snapshot
	e, err = s.ZoneExport(who, "example", first)
	if err != nil || e.Serial != 1 || !strings.Contains(e.From, "snapshot") {
		t.Fatalf("snapshot: %+v %v", e, err)
	}
	other, _ := s.store.SnapshotPut("other", 1, "other. 60 IN SOA a. b. 1 1 1 1 1\n", 50)
	if _, err := s.ZoneExport(who, "example", other); !IsInvalid(err) {
		t.Fatalf("foreign snapshot: %v", err)
	}
	if _, err := s.ZoneExport(Actor{User: "kim", Role: RoleUser}, "example", 0); !IsForbidden(err) {
		t.Fatalf("ungranted: %v", err)
	}
}
