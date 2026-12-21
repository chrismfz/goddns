package service

import (
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/store"
)

func lim(ddns, proxy, tunnels, dyn, traffic int) store.Limits {
	return store.Limits{DDNSNames: ddns, ProxyHosts: proxy, Tunnels: tunnels, DynZones: dyn, TrafficGB: traffic}
}

func TestLimitsInput(t *testing.T) {
	one, neg, bad := 1, -1, -2
	if _, err := (LimitsInput{DDNSNames: &one}).Limits(); !IsInvalid(err) || !strings.Contains(err.Error(), "proxy_hosts, tunnels, dyn_zones, traffic_gb required") {
		t.Fatalf("missing keys: %v", err)
	}
	if _, err := (LimitsInput{&one, &one, &one, &one, &bad}).Limits(); !IsInvalid(err) || !strings.Contains(err.Error(), "traffic_gb = -2") {
		t.Fatalf("below -1: %v", err)
	}
	l, err := (LimitsInput{&one, &neg, &one, &neg, &one}).Limits()
	if err != nil || l != lim(1, -1, 1, -1, 1) {
		t.Fatalf("good: %+v %v", l, err)
	}
}

func TestLimitsEnforced(t *testing.T) {
	s, _, lines := dynRig(t)
	kim := Actor{User: "kim", Role: RoleUser}
	lee := Actor{User: "lee", Role: RoleUser}

	// no row: no limits, as before
	info, err := s.LimitsOf(kim, "kim")
	if err != nil || info.Set || info.Limits != store.NoLimits {
		t.Fatalf("no row: %+v %v", info, err)
	}
	if _, err := s.LimitsOf(lee, "kim"); !IsForbidden(err) {
		t.Fatalf("another login's limits: %v", err)
	}
	if err := s.LimitsSet(kim, "kim", &store.NoLimits); !IsForbidden(err) {
		t.Fatalf("a user set limits: %v", err)
	}
	if err := s.UserAdd(who, "boss", provPass, RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err := s.LimitsSet(who, "boss", &store.NoLimits); !IsInvalid(err) {
		t.Fatalf("limits on an admin: %v", err)
	}
	if err := s.LimitsSet(who, "kim", &store.Limits{DDNSNames: -2}); !IsInvalid(err) {
		t.Fatalf("below -1: %v", err)
	}

	// a plan with one DynDNS name and no DynDNS zone of its own
	*lines = nil
	if err := s.LimitsSet(who, "kim", &store.Limits{DDNSNames: 1, ProxyHosts: -1, Tunnels: -1, DynZones: 0, TrafficGB: -1}); err != nil {
		t.Fatal(err)
	}
	if a := strings.Join(*lines, "\n"); !strings.Contains(a, "limits-set login=kim ddns_names=1 proxy_hosts=unlimited tunnels=unlimited dyn_zones=0 traffic_gb=unlimited") {
		t.Fatalf("audit: %v", a)
	}
	if _, err := s.DynSetup(kim, "shop.example.org", "dyn", false); !IsInvalid(err) || !strings.Contains(err.Error(), "no DynDNS zones") {
		t.Fatalf("wizard with dyn_zones=0: %v", err)
	}
	// an admin isn't held to the login's plan
	if _, err := s.DynSetup(who, "shop.example.org", "dyn", true); err != nil {
		t.Fatalf("admin wizard: %v", err)
	}
	if _, _, err := s.DDNSAdd(kim, "a.dyn.shop.example.org", "dyn.shop.example.org", 60); err != nil {
		t.Fatalf("first name: %v", err)
	}
	if _, _, err := s.DDNSAdd(kim, "b.dyn.shop.example.org", "dyn.shop.example.org", 60); !IsInvalid(err) || !strings.Contains(err.Error(), "allows 1 DynDNS names and you have 1") {
		t.Fatalf("over the limit: %v", err)
	}
	// an admin's name in kim's zone is no one's: not counted, not refused
	if _, _, err := s.DDNSAdd(who, "gw.dyn.shop.example.org", "dyn.shop.example.org", 60); err != nil {
		t.Fatalf("admin name: %v", err)
	}
	info, err = s.LimitsOf(kim, "kim")
	if err != nil || !info.Set || info.Used.DDNSNames != 1 || info.Used.DynZones != 1 || info.UpdatedBy != who.User {
		t.Fatalf("use: %+v %v", info, err)
	}

	// an upgrade lets one more in
	if err := s.LimitsSet(who, "kim", &store.Limits{DDNSNames: 2, DynZones: 1}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.DDNSAdd(kim, "b.dyn.shop.example.org", "dyn.shop.example.org", 60); err != nil {
		t.Fatalf("after the upgrade: %v", err)
	}
	// a downgrade deletes nothing: new ones are refused
	if err := s.LimitsSet(who, "kim", &store.Limits{}); err != nil {
		t.Fatal(err)
	}
	if rs, _ := s.store.List(); len(rs) != 3 {
		t.Fatalf("a downgrade deleted names: %+v", rs)
	}
	if _, _, err := s.DDNSAdd(kim, "c.dyn.shop.example.org", "dyn.shop.example.org", 60); !IsInvalid(err) || !strings.Contains(err.Error(), "no DynDNS names") {
		t.Fatalf("after the downgrade: %v", err)
	}

	// cleared: back to no limits
	if err := s.LimitsSet(who, "kim", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.LimitsSet(who, "kim", nil); !IsNoChange(err) {
		t.Fatalf("clear twice: %v", err)
	}
	if _, _, err := s.DDNSAdd(kim, "c.dyn.shop.example.org", "dyn.shop.example.org", 60); err != nil {
		t.Fatalf("no limits: %v", err)
	}

	// a deleted login takes its limits with it
	if err := s.LimitsSet(who, "kim", &store.NoLimits); err != nil {
		t.Fatal(err)
	}
	if err := s.UserDel(who, "kim"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.store.LimitsGet("kim"); ok {
		t.Fatal("limits left behind by a deleted login")
	}
}

func TestProvisionWithLimits(t *testing.T) {
	s, lines := provRig(t)
	free := lim(1, 1, 0, 0, 10)

	// a plan with no zone: dry writes nothing
	res, err := s.ProvisionWithLimits(who, "kim", provPass, "whmcs:842", "", &free, true)
	if err != nil || !res.LoginCreated || res.ZoneCreated || res.Zone != "" || res.LimitsSet {
		t.Fatalf("dry: %+v %v", res, err)
	}
	if _, ok, _ := s.store.LimitsGet("kim"); ok {
		t.Fatal("dry wrote limits")
	}
	if _, err := s.ProvisionWithLimits(who, "kim", provPass, "whmcs:842", "", &store.Limits{DDNSNames: -5}, false); !IsInvalid(err) {
		t.Fatalf("bad limits: %v", err)
	}
	if _, err := s.account("kim"); err == nil {
		t.Fatal("refused limits made the login")
	}
	*lines = nil
	res, err = s.ProvisionWithLimits(who, "kim", provPass, "whmcs:842", "", &free, false)
	if err != nil || !res.LoginCreated || res.ZoneCreated || !res.LimitsSet {
		t.Fatalf("order: %+v %v", res, err)
	}
	if row, ok, _ := s.store.LimitsGet("kim"); !ok || row.Limits != free {
		t.Fatalf("limits: %+v %v", row, ok)
	}
	if g, _ := s.store.GrantsFor("kim"); len(g) != 0 {
		t.Fatalf("a zone-less plan granted zones: %v", g)
	}
	if a := strings.Join(*lines, "\n"); !strings.Contains(a, "provision-limits login=kim client=whmcs:842 ddns_names=1 proxy_hosts=1 tunnels=0 dyn_zones=0 traffic_gb=10") {
		t.Fatalf("audit: %v", a)
	}
	// a retry: nothing new
	if res, err = s.ProvisionWithLimits(who, "kim", provPass, "whmcs:842", "", &free, false); err != nil || res.LoginCreated || res.LimitsSet {
		t.Fatalf("retry: %+v %v", res, err)
	}
	// a second product with a domain: the zone, and the new total
	paid := lim(5, 1, 1, 1, -1)
	if res, err = s.ProvisionWithLimits(who, "kim", "", "whmcs:842", "kim-shop.gr", &paid, false); err != nil || !res.ZoneCreated || !res.LimitsSet {
		t.Fatalf("second product: %+v %v", res, err)
	}
	// another customer naming kim: refused, limits untouched
	if _, err := s.ProvisionWithLimits(who, "kim", provPass, "whmcs:900", "", &free, false); !IsConflict(err) {
		t.Fatalf("other client: %v", err)
	}
	if row, _, _ := s.store.LimitsGet("kim"); row.Limits != paid {
		t.Fatalf("another client changed the limits: %+v", row.Limits)
	}
}

func TestProvisionLimits(t *testing.T) {
	s, _ := provRig(t)
	if _, err := s.Provision(who, "kim", provPass, "whmcs:842", "kim-shop.gr", false); err != nil {
		t.Fatal(err)
	}
	l := lim(3, 0, 0, 1, -1)
	if _, err := s.ProvisionLimits(Actor{User: "kim", Role: RoleUser}, "kim", "whmcs:842", l); !IsForbidden(err) {
		t.Fatalf("a user: %v", err)
	}
	if ch, err := s.ProvisionLimits(who, "kim", "whmcs:842", l); err != nil || !ch {
		t.Fatalf("set: %v %v", ch, err)
	}
	if ch, err := s.ProvisionLimits(who, "kim", "whmcs:842", l); err != nil || ch {
		t.Fatalf("again: %v %v", ch, err)
	}
	if _, err := s.ProvisionLimits(who, "kim", "whmcs:900", lim(0, 0, 0, 0, 0)); !IsConflict(err) {
		t.Fatalf("other client: %v", err)
	}
	if _, err := s.ProvisionLimits(who, "kim", "bad client", l); !IsInvalid(err) {
		t.Fatalf("bad client: %v", err)
	}
	if _, err := s.ProvisionLimits(who, "kim", "whmcs:842", lim(-3, 0, 0, 0, 0)); !IsInvalid(err) {
		t.Fatalf("bad value: %v", err)
	}
	if _, err := s.ProvisionLimits(who, "nobody", "whmcs:842", l); err == nil {
		t.Fatal("no such login")
	}
	// an admin login is never a customer's, even if linked by hand
	if err := s.UserAdd(who, "boss", provPass, RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err := s.store.ProvisionOwnerPut("boss", "whmcs:842"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ProvisionLimits(who, "boss", "whmcs:842", l); !IsConflict(err) {
		t.Fatalf("admin login: %v", err)
	}
}

// Review of #126: a name left in a zone the login no longer holds is
// neither shown nor deletable by it, so it must not count toward its limit.
func TestLimitsCountOnlyHeldNames(t *testing.T) {
	s, _, _ := dynRig(t)
	kim := Actor{User: "kim", Role: RoleUser}
	if _, err := s.DynSetup(who, "shop.example.org", "dyn", true); err != nil {
		t.Fatal(err)
	}
	if err := s.LimitsSet(who, "kim", &store.Limits{DDNSNames: 1}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.DDNSAdd(kim, "a.dyn.shop.example.org", "dyn.shop.example.org", 60); err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke(who, "kim", "dyn.shop.example.org"); err != nil {
		t.Fatal(err)
	}
	if info, err := s.LimitsOf(who, "kim"); err != nil || info.Used.DDNSNames != 0 {
		t.Fatalf("a name in a zone taken away still counts: %+v %v", info, err)
	}
	if err := s.underLimit(kim, s.kindDDNSNames()); err != nil {
		t.Fatalf("stuck at the limit: %v", err)
	}
	// given back: it counts again
	if err := s.Grant(who, "kim", "dyn.shop.example.org"); err != nil {
		t.Fatal(err)
	}
	if info, _ := s.LimitsOf(who, "kim"); info.Used.DDNSNames != 1 {
		t.Fatalf("held again: %+v", info.Used)
	}
}
