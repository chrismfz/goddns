package service

import (
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/ddns"
	"github.com/chrismfz/goddns/internal/recordmut"
	"github.com/chrismfz/goddns/internal/store"
)

// dropRec records every UPDATE a shared-zone delete sends.
type dropRec struct{ calls []string }

func (d *dropRec) Preview(zone string, ops []ddns.Op) (*recordmut.Result, error) {
	return &recordmut.Result{Zone: zone}, nil
}

func (d *dropRec) Apply(zone string, ops []ddns.Op) (*recordmut.Result, error) {
	var parts []string
	for _, op := range ops {
		parts = append(parts, fmt.Sprintf("%d %s %s", op.Action, op.RR.Header().Name, dns.TypeToString[op.RR.Header().Rrtype]))
	}
	d.calls = append(d.calls, zone+": "+strings.Join(parts, "; "))
	return &recordmut.Result{Zone: zone}, nil
}

// sharedRig: dynRig (kim holds shop.example.org) plus an operator's dynamic
// zone dyn.free.example that no login holds, with one name of the
// operator's own in it (taken.dyn.free.example).
func sharedRig(t *testing.T) (*Service, *dropRec, *[]string) {
	t.Helper()
	s, _, lines := dynRig(t)
	if _, err := s.ZoneCreate(who, "free.example", nil, "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DynSetup(who, "free.example", "dyn", true); err != nil {
		t.Fatal(err)
	}
	orig := s.ZoneRecords
	s.ZoneRecords = func(c *config.Config, zone string) ([]dns.RR, error) {
		rrs, err := orig(c, zone)
		if err == nil && zone == "dyn.free.example" {
			rr, _ := dns.NewRR("taken.dyn.free.example. 60 IN A 192.0.2.9")
			rrs = append(rrs, rr)
		}
		return rrs, err
	}
	ed := &dropRec{}
	s.DynEd = func(*config.Config) DynamicEditor { return ed }
	return s, ed, lines
}

func TestSharedDeclare(t *testing.T) {
	s, _, lines := sharedRig(t)
	kim := Actor{User: "kim", Role: RoleUser}
	if err := s.SharedAdd(kim, SharedDDNS, "dyn.free.example"); !IsForbidden(err) {
		t.Fatalf("a user shared a zone: %v", err)
	}
	if err := s.SharedAdd(who, SharedDDNS, "free.example"); !IsInvalid(err) || !strings.Contains(err.Error(), "static zone") {
		t.Fatalf("a static zone: %v", err)
	}
	if err := s.SharedAdd(who, SharedDDNS, "nowhere.example"); !IsInvalid(err) {
		t.Fatalf("a zone not served here: %v", err)
	}
	if err := s.SharedAdd(who, SharedProxy, "dyn.free.example"); !IsInvalid(err) {
		t.Fatalf("proxy before phase 2b: %v", err)
	}
	*lines = nil
	if err := s.SharedAdd(who, SharedDDNS, "Dyn.Free.Example."); err != nil {
		t.Fatal(err)
	}
	if err := s.SharedAdd(who, SharedDDNS, "dyn.free.example"); !IsNoChange(err) {
		t.Fatalf("twice: %v", err)
	}
	if a := strings.Join(*lines, "\n"); !strings.Contains(a, "shared-add kind=ddns name=dyn.free.example") {
		t.Fatalf("audit: %v", a)
	}
	if l, err := s.SharedList(who, ""); err != nil || len(l) != 1 || l[0].Name != "dyn.free.example" || l[0].Kind != SharedDDNS {
		t.Fatalf("list: %+v %v", l, err)
	}
	if err := s.SharedDel(who, SharedDDNS, "dyn.free.example"); err != nil {
		t.Fatal(err)
	}
	if err := s.SharedDel(who, SharedDDNS, "dyn.free.example"); !IsNoChange(err) {
		t.Fatalf("del twice: %v", err)
	}
}

func TestSharedDDNSNames(t *testing.T) {
	s, ed, _ := sharedRig(t)
	kim := Actor{User: "kim", Role: RoleUser}
	if err := s.SharedAdd(who, SharedDDNS, "dyn.free.example"); err != nil {
		t.Fatal(err)
	}

	// no plan: the shared zone is neither offered nor reachable
	if zs, _ := s.DDNSZones(kim); containsStr(zs, "dyn.free.example") {
		t.Fatalf("offered without a plan: %v", zs)
	}
	if _, _, err := s.DDNSAdd(kim, "home", "dyn.free.example", 60); !IsForbidden(err) {
		t.Fatalf("no plan: %v", err)
	}
	// a plan with no DynDNS names: still nothing there
	if err := s.LimitsSet(who, "kim", &store.Limits{DDNSNames: 0}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.DDNSAdd(kim, "home", "dyn.free.example", 60); !IsForbidden(err) {
		t.Fatalf("plan without names: %v", err)
	}

	// a plan with one name
	if err := s.LimitsSet(who, "kim", &store.Limits{DDNSNames: 1}); err != nil {
		t.Fatal(err)
	}
	if zs, _ := s.DDNSZones(kim); !containsStr(zs, "dyn.free.example") {
		t.Fatalf("not offered: %v", zs)
	}
	for _, bad := range []struct{ name, why string }{
		{"ab", "3-32"},
		{"-ab", "3-32"},
		{"www", "reserved"},
		{"a.b", "is ambiguous"},
		{"x.home.dyn.free.example.", "one label"},
		{"taken", "taken"},
	} {
		if _, _, err := s.DDNSAdd(kim, bad.name, "dyn.free.example", 60); !IsInvalid(err) || !strings.Contains(err.Error(), bad.why) {
			t.Fatalf("%q: %v", bad.name, err)
		}
	}
	rec, tok, err := s.DDNSAdd(kim, "home", "dyn.free.example", 60)
	if err != nil || tok == "" || rec.Owner != "kim" {
		t.Fatalf("add: %+v %v", rec, err)
	}
	if ok, err := s.DDNSTokenAllowed(rec); err != nil || !ok {
		t.Fatalf("its token: %v %v", ok, err)
	}
	if l, _ := s.DDNSList(kim); len(l) != 1 || l[0].FQDN != "home.dyn.free.example." {
		t.Fatalf("list: %+v", l)
	}
	if _, _, err := s.DDNSRotate(kim, "home.dyn.free.example"); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, _, err := s.DDNSAdd(kim, "home2", "dyn.free.example", 60); !IsInvalid(err) || !strings.Contains(err.Error(), "allows 1") {
		t.Fatalf("over the limit: %v", err)
	}

	// another customer: the name is taken; an admin isn't held to the rules
	if err := s.UserAdd(who, "lee", provPass, RoleUser); err != nil {
		t.Fatal(err)
	}
	lee := Actor{User: "lee", Role: RoleUser}
	if err := s.LimitsSet(who, "lee", &store.Limits{DDNSNames: 2}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.DDNSAdd(lee, "home", "dyn.free.example", 60); !IsInvalid(err) || !strings.Contains(err.Error(), "taken") {
		t.Fatalf("someone else's name: %v", err)
	}
	if _, err := s.DDNSGet(lee, "home.dyn.free.example"); !IsForbidden(err) {
		t.Fatalf("lee sees kim's name: %v", err)
	}
	if err := s.DDNSDel(lee, "home.dyn.free.example"); !IsForbidden(err) {
		t.Fatalf("lee deletes kim's name: %v", err)
	}
	if _, _, err := s.DDNSAdd(who, "www", "dyn.free.example", 60); err != nil {
		t.Fatalf("admin name: %v", err)
	}

	// not un-shared while customers' names are in it
	if err := s.SharedDel(who, SharedDDNS, "dyn.free.example"); !IsInvalid(err) || !strings.Contains(err.Error(), "home.dyn.free.example") {
		t.Fatalf("unshare with names: %v", err)
	}

	// a customer's delete takes the name out of the zone first
	if err := s.DDNSDel(kim, "home.dyn.free.example"); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("dyn.free.example: %d home.dyn.free.example. A; %d home.dyn.free.example. AAAA", ddns.DelRRset, ddns.DelRRset)
	if strings.Join(ed.calls, "\n") != want {
		t.Fatalf("zone writes: %q, want %q", ed.calls, want)
	}
	// an admin's own name there: deleted from the store only, as anywhere
	ed.calls = nil
	if err := s.DDNSDel(who, "www.dyn.free.example"); err != nil || len(ed.calls) != 0 {
		t.Fatalf("admin delete: %v %v", ed.calls, err)
	}
	if err := s.SharedDel(who, SharedDDNS, "dyn.free.example"); err != nil {
		t.Fatalf("unshare once empty: %v", err)
	}
	// once un-shared, a name left there would no longer answer (none is)
	if ok, _ := s.DDNSTokenAllowed(store.Record{Owner: "kim", FQDN: "x.dyn.free.example.", Zone: "dyn.free.example."}); ok {
		t.Fatal("a token on an un-shared zone still works")
	}
}

func TestProvisionPurge(t *testing.T) {
	s, ed, lines := sharedRig(t)
	kim := Actor{User: "kim", Role: RoleUser}
	if err := s.SharedAdd(who, SharedDDNS, "dyn.free.example"); err != nil {
		t.Fatal(err)
	}
	if err := s.store.ProvisionOwnerPut("kim", "whmcs:1"); err != nil {
		t.Fatal(err)
	}
	if err := s.LimitsSet(who, "kim", &store.Limits{DDNSNames: 5, DynZones: 1}); err != nil {
		t.Fatal(err)
	}
	// a name on the shared zone, and one on its own domain
	if _, _, err := s.DDNSAdd(kim, "home", "dyn.free.example", 60); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DynSetup(kim, "shop.example.org", "dyn", true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.DDNSAdd(kim, "cam.dyn.shop.example.org", "dyn.shop.example.org", 60); err != nil {
		t.Fatal(err)
	}

	if _, err := s.ProvisionPurge(kim, "kim", "whmcs:1", []string{SharedDDNS}); !IsForbidden(err) {
		t.Fatalf("a user: %v", err)
	}
	if _, err := s.ProvisionPurge(who, "kim", "whmcs:2", []string{SharedDDNS}); !IsConflict(err) {
		t.Fatalf("another client: %v", err)
	}
	if _, err := s.ProvisionPurge(who, "kim", "whmcs:1", nil); !IsInvalid(err) {
		t.Fatalf("no kinds: %v", err)
	}
	if _, err := s.ProvisionPurge(who, "kim", "whmcs:1", []string{"zones"}); !IsInvalid(err) {
		t.Fatalf("an unknown kind: %v", err)
	}
	ed.calls = nil
	*lines = nil
	res, err := s.ProvisionPurge(who, "kim", "whmcs:1", []string{SharedDDNS})
	if err != nil || strings.Join(res.DDNS, ",") != "home.dyn.free.example" {
		t.Fatalf("purge: %+v %v", res, err)
	}
	if len(ed.calls) != 1 || !strings.HasPrefix(ed.calls[0], "dyn.free.example: ") {
		t.Fatalf("zone writes: %q", ed.calls)
	}
	if _, err := s.store.Get("home.dyn.free.example"); err == nil {
		t.Fatal("the shared name is still there")
	}
	if _, err := s.store.Get("cam.dyn.shop.example.org"); err != nil {
		t.Fatalf("its own domain's name went too: %v", err)
	}
	if a := strings.Join(*lines, "\n"); !strings.Contains(a, "provision-purge login=kim client=whmcs:1 ddns=home.dyn.free.example") {
		t.Fatalf("audit: %v", a)
	}
	// again: nothing left
	if res, err = s.ProvisionPurge(who, "kim", "whmcs:1", []string{SharedDDNS}); err != nil || len(res.DDNS) != 0 {
		t.Fatalf("again: %+v %v", res, err)
	}
}

// Review of #127: only the operator's zones are shared, no IDN look-alikes,
// and a deleted login's names leave the shared zone.
func TestSharedReviewFixes(t *testing.T) {
	s, ed, _ := sharedRig(t)
	kim := Actor{User: "kim", Role: RoleUser}
	// kim's own wizard zone can't be shared
	if _, err := s.DynSetup(who, "shop.example.org", "dyn", true); err != nil {
		t.Fatal(err)
	}
	if err := s.SharedAdd(who, SharedDDNS, "dyn.shop.example.org"); !IsInvalid(err) || !strings.Contains(err.Error(), "held by the login kim") {
		t.Fatalf("a customer's zone shared: %v", err)
	}
	if err := s.SharedAdd(who, SharedDDNS, "dyn.free.example"); err != nil {
		t.Fatal(err)
	}
	if err := s.LimitsSet(who, "kim", &store.Limits{DDNSNames: 3}); err != nil {
		t.Fatal(err)
	}
	for _, idn := range []string{"xn--pypal-4ve", "ab--cd"} {
		if _, _, err := s.DDNSAdd(kim, idn, "dyn.free.example", 60); !IsInvalid(err) || !strings.Contains(err.Error(), "IDN") {
			t.Fatalf("%q: %v", idn, err)
		}
	}
	if _, _, err := s.DDNSAdd(kim, "home", "dyn.free.example", 60); err != nil {
		t.Fatal(err)
	}
	// kim deleted: home leaves the zone, and the label is free for lee
	ed.calls = nil
	if err := s.UserDel(who, "kim"); err != nil {
		t.Fatal(err)
	}
	if len(ed.calls) != 1 || !strings.Contains(ed.calls[0], "home.dyn.free.example. A") {
		t.Fatalf("zone writes: %q", ed.calls)
	}
	if err := s.UserAdd(who, "lee", provPass, RoleUser); err != nil {
		t.Fatal(err)
	}
	if err := s.LimitsSet(who, "lee", &store.Limits{DDNSNames: 1}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.DDNSAdd(Actor{User: "lee", Role: RoleUser}, "home", "dyn.free.example", 60); err != nil {
		t.Fatalf("the freed label: %v", err)
	}
}
