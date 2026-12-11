package service

import (
	"strings"
	"testing"
	"time"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/zonemgr"
)

// provRig: zoneRig whose inventory also lists the zones created since.
func provRig(t *testing.T) (*Service, *[]string) {
	t.Helper()
	s, inv, lines := zoneRig(t)
	// as on a real BIND: the root hints are a zone too
	base := append([]named.Zone{{Name: ".", Type: "hint", Path: "named.ca"}}, inv.Zones...)
	s.Inv = func(c *config.Config) (*named.Inventory, error) {
		out := &named.Inventory{Zones: append([]named.Zone(nil), base...)}
		if mz, err := zonemgr.ManagedZones(c.ManagedInclude); err == nil {
			for _, z := range mz {
				out.Zones = append(out.Zones, named.Zone{Name: z, Type: "master", Path: "/m/" + z})
			}
		}
		return out, nil
	}
	return s, lines
}

const provPass = "Wh1mcs-Pass-2026!"

func TestProvision(t *testing.T) {
	s, lines := provRig(t)
	// dry: checks, writes nothing
	res, err := s.Provision(who, "kim", provPass, "whmcs:842", "Kim-Shop.GR", true)
	if err != nil || !res.LoginCreated || !res.ZoneCreated || res.Zone != "kim-shop.gr" {
		t.Fatalf("dry: %+v %v", res, err)
	}
	if _, err := s.account("kim"); err == nil {
		t.Fatal("dry made the login")
	}
	// the order
	*lines = nil
	res, err = s.Provision(who, "kim", provPass, "whmcs:842", "kim-shop.gr", false)
	if err != nil || !res.LoginCreated || !res.ZoneCreated {
		t.Fatalf("create: %+v %v", res, err)
	}
	if g, _ := s.store.GrantsFor("kim"); len(g) != 1 || g[0] != "kim-shop.gr" {
		t.Fatalf("grant: %v", g)
	}
	if u, err := s.account("kim"); err != nil || u.Role != RoleUser {
		t.Fatalf("login: %+v %v", u, err)
	}
	if a := strings.Join(*lines, "\n"); !strings.Contains(a, "provision login=kim client=whmcs:842 zone=kim-shop.gr login-created=true zone-created=true") {
		t.Fatalf("audit: %v", a)
	}
	// a retry of the same order: nothing new, no error
	res, err = s.Provision(who, "kim", provPass, "whmcs:842", "kim-shop.gr", false)
	if err != nil || res.LoginCreated || res.ZoneCreated {
		t.Fatalf("retry: %+v %v", res, err)
	}
	// the same customer's second order: same login, a new zone
	res, err = s.Provision(who, "kim", "", "whmcs:842", "kim-two.gr", false)
	if err != nil || res.LoginCreated || !res.ZoneCreated {
		t.Fatalf("second: %+v %v", res, err)
	}
	// another customer naming kim: refused
	if _, err := s.Provision(who, "kim", provPass, "whmcs:900", "other.gr", false); !IsConflict(err) {
		t.Fatalf("other client: %v", err)
	}
	// someone else's zone: refused
	if _, err := s.Provision(who, "lee", provPass, "whmcs:900", "kim-shop.gr", false); !IsConflict(err) {
		t.Fatalf("other zone: %v", err)
	}
	if _, err := s.account("lee"); err == nil {
		t.Fatal("a refused order made the login")
	}
	// inside or above a zone served here: refused, nothing made
	for _, d := range []string{"www.example.com", "x.kim-shop.gr", "com"} {
		if _, err := s.Provision(who, "zed", provPass, "whmcs:7", d, false); err == nil || (d != "com" && !IsConflict(err)) {
			t.Errorf("%s: %v", d, err)
		}
	}
	if _, err := s.account("zed"); err == nil {
		t.Fatal("a refused overlap made the login")
	}
	// an existing zone not made for anyone (example.com, operator's)
	if _, err := s.Provision(who, "lee", provPass, "whmcs:900", "example.com", false); !IsConflict(err) {
		t.Fatalf("operator zone: %v", err)
	}
}

func TestProvisionRefusals(t *testing.T) {
	s, lines := provRig(t)
	// a login made by hand is never adopted
	if err := s.UserAdd(who, "ann", provPass, RoleUser); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Provision(who, "ann", provPass, "whmcs:1", "ann.gr", false); !IsConflict(err) {
		t.Fatalf("manual login: %v", err)
	}
	s.UserAdd(who, "boss", provPass, RoleAdmin)
	if _, err := s.Provision(who, "boss", provPass, "whmcs:1", "x.gr", false); !IsConflict(err) {
		t.Fatalf("admin login: %v", err)
	}
	for name, c := range map[string][4]string{
		"no client":  {"bob", provPass, "", "bob.gr"},
		"bad client": {"bob", provPass, "842", "bob.gr"},
		"bad login":  {"Bob Smith", provPass, "whmcs:1", "bob.gr"},
		"prefix":     {"bob", provPass, "whmcs:1", "192.0.2.0/24"},
		"one label":  {"bob", provPass, "whmcs:1", "gr"},
		"weak pass":  {"bob", "123", "whmcs:1", "bob.gr"},
	} {
		if _, err := s.Provision(who, c[0], c[1], c[2], c[3], false); !IsInvalid(err) || IsConflict(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.account("bob"); err == nil {
		t.Fatal("a refused order made the login")
	}
	if _, err := s.Provision(Actor{User: "kim", Role: RoleUser}, "bob", provPass, "whmcs:1", "bob.gr", false); !IsForbidden(err) {
		t.Fatalf("user role: %v", err)
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "provision-refused login=ann") {
		t.Fatalf("refusals not audited: %v", *lines)
	}
	// a deleted login's tag goes with it: the name is free for another client
	if _, err := s.Provision(who, "dee", provPass, "whmcs:5", "dee.gr", false); err != nil {
		t.Fatal(err)
	}
	if err := s.UserDel(who, "dee"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.store.ProvisionOwner("dee"); ok {
		t.Fatal("tag survived the login")
	}
	// a leftover tag (crash between tag and login) doesn't block the order
	s.store.ProvisionOwnerPut("eve", "whmcs:8")
	if res, err := s.Provision(who, "eve", provPass, "whmcs:9", "eve.gr", false); err != nil || !res.LoginCreated {
		t.Fatalf("stale tag: %+v %v", res, err)
	}
	if c, _, _ := s.store.ProvisionOwner("eve"); c != "whmcs:9" {
		t.Fatalf("tag: %q", c)
	}
}

// A zone its own checks refuse leaves no login behind.
func TestProvisionZoneRefusedNoLogin(t *testing.T) {
	s, _ := provRig(t)
	mk := s.ZoneMgr
	s.ZoneMgr = func(c *config.Config) *zonemgr.Manager {
		m := mk(c)
		m.CheckZone = func(string, []byte) error { return errBadZone }
		return m
	}
	if _, err := s.Provision(who, "ola", provPass, "whmcs:3", "ola.gr", false); err == nil {
		t.Fatal("a refused zone was provisioned")
	}
	if _, err := s.account("ola"); err == nil {
		t.Fatal("login left behind")
	}
}

var errBadZone = errorString("checkzone: bad")

type errorString string

func (e errorString) Error() string { return string(e) }

// Staff link an existing login to a customer: the customer's next order
// adds its zone there; unlinking stops that; admins can't be linked.
func TestProvisionLink(t *testing.T) {
	s, lines := provRig(t)
	if err := s.UserAdd(who, "syscode", provPass, RoleUser); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Provision(who, "syscode", "", "whmcs:12", "second.gr", false); !IsConflict(err) {
		t.Fatalf("before the link: %v", err)
	}
	*lines = nil
	if err := s.ProvisionLink(who, "syscode", "whmcs:12"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "provision-link login=syscode client=whmcs:12 was=") {
		t.Fatalf("audit: %v", *lines)
	}
	if err := s.ProvisionLink(who, "syscode", "whmcs:12"); !IsNoChange(err) {
		t.Fatalf("again: %v", err)
	}
	res, err := s.Provision(who, "syscode", "", "whmcs:12", "second.gr", false)
	if err != nil || res.LoginCreated || !res.ZoneCreated {
		t.Fatalf("after the link: %+v %v", res, err)
	}
	if _, err := s.Provision(who, "syscode", "", "whmcs:13", "third.gr", false); !IsConflict(err) {
		t.Fatalf("another customer: %v", err)
	}
	us, _ := s.Users(who)
	found := false
	for _, u := range us {
		found = found || (u.Name == "syscode" && u.Client == "whmcs:12")
	}
	if !found {
		t.Fatalf("Users: %+v", us)
	}
	if err := s.ProvisionUnlink(who, "syscode"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Provision(who, "syscode", "", "whmcs:12", "fourth.gr", false); !IsConflict(err) {
		t.Fatalf("after unlink: %v", err)
	}
	if err := s.ProvisionUnlink(who, "syscode"); !IsNoChange(err) {
		t.Fatalf("unlink twice: %v", err)
	}
	// refusals
	s.UserAdd(who, "boss2", provPass, RoleAdmin)
	if err := s.ProvisionLink(who, "boss2", "whmcs:1"); !IsInvalid(err) {
		t.Fatalf("admin: %v", err)
	}
	if err := s.ProvisionLink(who, "nobody", "whmcs:1"); !IsInvalid(err) {
		t.Fatalf("no login: %v", err)
	}
	if err := s.ProvisionLink(who, "syscode", "842"); !IsInvalid(err) {
		t.Fatalf("bad client: %v", err)
	}
	if err := s.ProvisionLink(Actor{User: "syscode", Role: RoleUser}, "syscode", "whmcs:1"); !IsForbidden(err) {
		t.Fatalf("user: %v", err)
	}
}

func TestSSO(t *testing.T) {
	s, lines := provRig(t)
	if _, err := s.Provision(who, "kim", provPass, "whmcs:842", "kim-shop.gr", false); err != nil {
		t.Fatal(err)
	}
	*lines = nil
	tok, err := s.SSOIssue(who, "kim", "whmcs:842")
	if err != nil || len(tok) < 40 {
		t.Fatalf("issue: %q %v", tok, err)
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "sso-issue login=kim client=whmcs:842") {
		t.Fatalf("audit: %v", *lines)
	}
	if l, err := s.SSOTake(tok); err != nil || l != "kim" {
		t.Fatalf("take: %q %v", l, err)
	}
	if _, err := s.SSOTake(tok); !IsInvalid(err) {
		t.Fatalf("second use: %v", err)
	}
	// another customer, an admin, an unlinked login, a user-role caller: no token
	if _, err := s.SSOIssue(who, "kim", "whmcs:9"); !IsConflict(err) {
		t.Fatalf("other client: %v", err)
	}
	s.UserAdd(who, "boss", provPass, RoleAdmin)
	s.store.ProvisionOwnerPut("boss", "whmcs:842")
	if _, err := s.SSOIssue(who, "boss", "whmcs:842"); err == nil {
		t.Fatal("an admin got a sign-on token")
	}
	s.UserAdd(who, "ann", provPass, RoleUser)
	if _, err := s.SSOIssue(who, "ann", "whmcs:842"); !IsConflict(err) {
		t.Fatalf("unlinked: %v", err)
	}
	if _, err := s.SSOIssue(Actor{User: "kim", Role: RoleUser}, "kim", "whmcs:842"); !IsForbidden(err) {
		t.Fatalf("user caller: %v", err)
	}
	// a token whose login was disabled meanwhile: refused (and spent)
	tok, _ = s.SSOIssue(who, "kim", "whmcs:842")
	s.UserSetDisabled(who, "kim", true)
	if _, err := s.SSOTake(tok); !IsInvalid(err) {
		t.Fatalf("disabled: %v", err)
	}
	// expired
	s.UserSetDisabled(who, "kim", false)
	s.store.SSOPut(ssoHash("old"), "kim", time.Now().Add(-time.Second))
	if _, err := s.SSOTake("old"); !IsInvalid(err) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := s.SSOTake(""); !IsInvalid(err) {
		t.Fatal("empty token")
	}
	// a login with two-factor on: no link (it would skip the code)
	s.Accounts = mfaAccounts{s.Accounts, "kim"}
	if _, err := s.SSOIssue(who, "kim", "whmcs:842"); err == nil || !strings.Contains(err.Error(), "two-factor") {
		t.Fatalf("mfa: %v", err)
	}
}

func TestProvisionSuspend(t *testing.T) {
	s, lines := provRig(t)
	if _, err := s.Provision(who, "kim", provPass, "whmcs:842", "kim-shop.gr", false); err != nil {
		t.Fatal(err)
	}
	*lines = nil
	if ch, err := s.ProvisionSuspend(who, "kim", "whmcs:842", true); err != nil || !ch {
		t.Fatalf("suspend: %t %v", ch, err)
	}
	if u, _ := s.account("kim"); u.Active {
		t.Fatal("still active")
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "provision-suspend login=kim client=whmcs:842") {
		t.Fatalf("audit: %v", *lines)
	}
	// the zone and its grant stay
	if g, _ := s.store.GrantsFor("kim"); len(g) != 1 || g[0] != "kim-shop.gr" {
		t.Fatalf("grant: %v", g)
	}
	// already so: no change, no error
	if ch, err := s.ProvisionSuspend(who, "kim", "whmcs:842", true); err != nil || ch {
		t.Fatalf("again: %t %v", ch, err)
	}
	if _, err := s.SSOIssue(who, "kim", "whmcs:842"); !IsInvalid(err) {
		t.Fatalf("sso while suspended: %v", err)
	}
	// another customer, an unlinked login, an admin, an unknown one, a user caller: refused
	if _, err := s.ProvisionSuspend(who, "kim", "whmcs:9", false); !IsConflict(err) {
		t.Fatalf("other client: %v", err)
	}
	s.UserAdd(who, "ann", provPass, RoleUser)
	if _, err := s.ProvisionSuspend(who, "ann", "whmcs:842", true); !IsConflict(err) {
		t.Fatalf("unlinked: %v", err)
	}
	s.UserAdd(who, "boss", provPass, RoleAdmin)
	s.store.ProvisionOwnerPut("boss", "whmcs:842")
	if _, err := s.ProvisionSuspend(who, "boss", "whmcs:842", true); !IsConflict(err) {
		t.Fatalf("admin: %v", err)
	}
	if u, _ := s.account("boss"); !u.Active {
		t.Fatal("an admin was switched off")
	}
	if _, err := s.ProvisionSuspend(who, "nobody", "whmcs:842", true); !IsInvalid(err) {
		t.Fatalf("unknown: %v", err)
	}
	if _, err := s.ProvisionSuspend(who, "kim", "842", false); !IsInvalid(err) {
		t.Fatalf("bad client: %v", err)
	}
	if _, err := s.ProvisionSuspend(Actor{User: "kim", Role: RoleUser}, "kim", "whmcs:842", false); !IsForbidden(err) {
		t.Fatalf("user caller: %v", err)
	}
	// back on
	if ch, err := s.ProvisionSuspend(who, "kim", "whmcs:842", false); err != nil || !ch {
		t.Fatalf("unsuspend: %t %v", ch, err)
	}
	if u, _ := s.account("kim"); !u.Active {
		t.Fatal("not active again")
	}
}

// mfaAccounts reports one login as having two-factor on.
type mfaAccounts struct {
	Accounts
	login string
}

func (m mfaAccounts) Get(name string) (accounts.Account, error) {
	a, err := m.Accounts.Get(name)
	if err == nil && name == m.login {
		a.MFA = true
	}
	return a, err
}
