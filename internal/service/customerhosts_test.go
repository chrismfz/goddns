package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/store"
)

// hostRig: vhost editing on; kim holds kim.example and owns the DynDNS name
// home.kim.example; *.free.example points here and the certificate covers
// it; nocert.example points here without a certificate.
func hostRig(t *testing.T) (*Service, *store.Store, *[]string, string) {
	t.Helper()
	s, st, lines, conf := newSvc(t, "")
	s.ConfPath = conf
	s.Reload = func() {}
	s.cfg().PublicHost = "gw.example"
	s.Inv = func(*config.Config) (*named.Inventory, error) {
		return &named.Inventory{Zones: []named.Zone{{Name: "kim.example", Type: "master", Dynamic: true}}}, nil
	}
	s.LookupHost = func(_ context.Context, name string) ([]string, error) {
		switch {
		case name == "gw.example", strings.HasSuffix(name, ".free.example"), strings.HasSuffix(name, ".nocert.example"):
			return []string{"198.51.100.10"}, nil
		}
		return nil, errors.New("no such host")
	}
	s.CertCovers = func(name string) bool { return strings.HasSuffix(name, ".free.example") }
	if err := s.Accounts.Create("kim", "correct-horse-battery-9", RoleUser); err != nil {
		t.Fatal(err)
	}
	if err := s.Grant(who, "kim", "kim.example"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.AddFor("kim", "home.kim.example", "kim.example", 60); err != nil {
		t.Fatal(err)
	}
	return s, st, lines, conf
}

func fragment(t *testing.T, conf, host string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(conf), "proxy.d", host+".conf"))
	if err != nil {
		return ""
	}
	return string(b)
}

func TestSharedProxyDomain(t *testing.T) {
	s, _, _, _ := hostRig(t)
	if err := s.SharedAdd(who, SharedProxy, "elsewhere.example"); !IsInvalid(err) || !strings.Contains(err.Error(), "doesn't point at this server") {
		t.Fatalf("wildcard elsewhere: %v", err)
	}
	if err := s.SharedAdd(who, SharedProxy, "nocert.example"); !IsInvalid(err) || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("no wildcard certificate: %v", err)
	}
	if err := s.SharedAdd(who, SharedProxy, "kim.example"); !IsInvalid(err) {
		t.Fatalf("kim's zone: %v", err)
	}
	if err := s.SharedAdd(who, SharedProxy, "free.example"); err != nil {
		t.Fatal(err)
	}
}

func TestCustomerHosts(t *testing.T) {
	s, _, lines, conf := hostRig(t)
	kim := Actor{User: "kim", Role: RoleUser}
	if err := s.SharedAdd(who, SharedProxy, "free.example"); err != nil {
		t.Fatal(err)
	}
	good := CustomerRule{Upstream: "http://home.kim.example:8080", Allow: []string{"203.0.113.0/24"}, BasicUser: "me", BasicPass: "long-password-1"}

	if _, err := s.CustomerHostSet(who, "cam.free.example", good, true); !IsForbidden(err) {
		t.Fatalf("an admin uses VhostSet: %v", err)
	}
	if _, err := s.CustomerHostSet(kim, "cam.free.example", good, true); !IsInvalid(err) || !strings.Contains(err.Error(), "no proxy hosts") {
		t.Fatalf("no plan: %v", err)
	}
	if err := s.LimitsSet(who, "kim", &store.Limits{DDNSNames: -1, ProxyHosts: 1}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		host string
		rule CustomerRule
		why  string
	}{
		{"www.free.example", good, "reserved"},
		{"xn--pypal-4ve.free.example", good, "IDN"},
		{"cam.other.example", good, "neither on a shared domain"},
		{"cam.free.example", CustomerRule{Upstream: "http://10.0.0.5"}, "public"},
		{"cam.free.example", CustomerRule{Upstream: "http://127.0.0.1:8245"}, "public"},
		{"cam.free.example", CustomerRule{Upstream: "http://[::1]:22"}, "public"},
		{"cam.free.example", CustomerRule{Upstream: "http://other.example"}, "DynDNS names"},
		{"cam.free.example", CustomerRule{Upstream: "ftp://home.kim.example"}, "http://"},
		{"cam.free.example", CustomerRule{Upstream: "http://u:p@home.kim.example"}, "http://"},
		{"cam.free.example", CustomerRule{Upstream: "http://home.kim.example", Allow: []string{"nope"}}, "IP range"},
		{"cam.free.example", CustomerRule{Upstream: "http://home.kim.example", BasicUser: "me", BasicPass: "short"}, "password"},
	} {
		if _, err := s.CustomerHostSet(kim, bad.host, bad.rule, true); !IsInvalid(err) || !strings.Contains(err.Error(), bad.why) {
			t.Fatalf("%s %+v: %v", bad.host, bad.rule, err)
		}
	}

	*lines = nil
	res, err := s.CustomerHostSet(kim, "Cam.Free.Example.", good, true)
	if err != nil || res.Action != "add" {
		t.Fatalf("add: %+v %v", res, err)
	}
	frag := fragment(t, conf, "cam.free.example")
	for _, want := range []string{`upstream        = "http://home.kim.example:8080"`, "guarded         = true", `allow           = ["203.0.113.0/24"]`, `basic_auth      = ["me:$2`} {
		if !strings.Contains(frag, want) {
			t.Fatalf("fragment lacks %q:\n%s", want, frag)
		}
	}
	if strings.Contains(frag, "long-password-1") {
		t.Fatal("the password itself is in the fragment")
	}
	if !s.hasName(kim, NameKindProxy, "cam.free.example") {
		t.Fatal("no name grant")
	}
	if a := strings.Join(*lines, "\n"); !strings.Contains(a, "customer-host-add host=cam.free.example upstream=http://home.kim.example:8080 allow=1 login=true") {
		t.Fatalf("audit: %v", a)
	}
	if info, _ := s.LimitsOf(kim, "kim"); info.Used.ProxyHosts != 1 {
		t.Fatalf("used: %+v", info.Used)
	}
	if _, err := s.CustomerHostSet(kim, "nas.kim.example", good, true); !IsInvalid(err) || !strings.Contains(err.Error(), "allows 1 proxy hosts") {
		t.Fatalf("over the limit: %v", err)
	}

	// an edit: a public IP, the login kept; the limit doesn't count it twice
	if _, err := s.CustomerHostSet(kim, "cam.free.example", CustomerRule{Upstream: "https://203.0.113.50:8443", KeepAuth: true}, true); err != nil {
		t.Fatalf("edit: %v", err)
	}
	if frag := fragment(t, conf, "cam.free.example"); !strings.Contains(frag, "203.0.113.50") || !strings.Contains(frag, "me:$2") || strings.Contains(frag, "allow") {
		t.Fatalf("after the edit:\n%s", frag)
	}

	// an admin's edit keeps it guarded
	if _, err := s.VhostSet(who, "cam.free.example", config.ProxyRule{Upstream: "http://203.0.113.51"}, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fragment(t, conf, "cam.free.example"), "guarded         = true") {
		t.Fatal("an admin edit dropped the guard")
	}

	// another customer: taken, not editable, not removable; an admin's host is not kim's
	if err := s.Accounts.Create("lee", "correct-horse-battery-9", RoleUser); err != nil {
		t.Fatal(err)
	}
	lee := Actor{User: "lee", Role: RoleUser}
	if err := s.LimitsSet(who, "lee", &store.Limits{DDNSNames: 1, ProxyHosts: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CustomerHostSet(lee, "cam.free.example", CustomerRule{Upstream: "http://203.0.113.9"}, true); !IsInvalid(err) || !strings.Contains(err.Error(), "taken") {
		t.Fatalf("lee takes kim's host: %v", err)
	}
	if _, err := s.CustomerHostRemove(lee, "cam.free.example", true); !IsForbidden(err) {
		t.Fatalf("lee removes kim's host: %v", err)
	}
	if _, err := s.VhostSet(who, "nas.example", config.ProxyRule{Upstream: "http://10.0.0.5"}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.NameGrant(who, "kim", NameKindProxy, "nas.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CustomerHostSet(kim, "nas.example", CustomerRule{Upstream: "http://203.0.113.9"}, true); !IsInvalid(err) || !strings.Contains(err.Error(), "taken") {
		t.Fatalf("an admin's host assigned to kim edited as a customer's: %v", err)
	}
	if _, err := s.CustomerHostRemove(kim, "nas.example", true); !IsForbidden(err) {
		t.Fatalf("kim removes an admin's host: %v", err)
	}

	// a host on its own zone
	if err := s.LimitsSet(who, "kim", &store.Limits{DDNSNames: -1, ProxyHosts: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CustomerHostSet(kim, "nas.kim.example", CustomerRule{Upstream: "http://home.kim.example"}, true); err != nil {
		t.Fatalf("own zone: %v", err)
	}

	// not un-shared while kim's host is on it
	if err := s.SharedDel(who, SharedProxy, "free.example"); !IsInvalid(err) || !strings.Contains(err.Error(), "cam.free.example") {
		t.Fatalf("unshare with hosts: %v", err)
	}

	// the plan ends: its host on the shared domain goes, the one on its own zone stays
	if err := s.store.ProvisionOwnerPut("kim", "whmcs:1"); err != nil {
		t.Fatal(err)
	}
	pr, err := s.ProvisionPurge(who, "kim", "whmcs:1", []string{SharedProxy})
	if err != nil || strings.Join(pr.Proxy, ",") != "cam.free.example" || len(pr.DDNS) != 0 {
		t.Fatalf("purge: %+v %v", pr, err)
	}
	if fragment(t, conf, "cam.free.example") != "" || s.hasName(kim, NameKindProxy, "cam.free.example") {
		t.Fatal("the shared host is still there")
	}
	if fragment(t, conf, "nas.kim.example") == "" {
		t.Fatal("its own zone's host went too")
	}
	if _, err := s.CustomerHostRemove(kim, "nas.kim.example", true); err != nil {
		t.Fatalf("remove its own: %v", err)
	}
	if fragment(t, conf, "nas.kim.example") != "" {
		t.Fatal("not removed")
	}
	if err := s.SharedDel(who, SharedProxy, "free.example"); err != nil {
		t.Fatalf("unshare once empty: %v", err)
	}
}

// A deleted login's hosts on shared proxy domains go with it.
func TestUserDelRemovesSharedHosts(t *testing.T) {
	s, _, _, conf := hostRig(t)
	if err := s.SharedAdd(who, SharedProxy, "free.example"); err != nil {
		t.Fatal(err)
	}
	if err := s.LimitsSet(who, "kim", &store.Limits{ProxyHosts: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CustomerHostSet(Actor{User: "kim", Role: RoleUser}, "cam.free.example", CustomerRule{Upstream: "http://203.0.113.7"}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.UserDel(who, "kim"); err != nil {
		t.Fatal(err)
	}
	if fragment(t, conf, "cam.free.example") != "" {
		t.Fatal("a deleted login's shared host is still served")
	}
}
