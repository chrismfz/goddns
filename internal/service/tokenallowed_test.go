package service

import (
	"errors"
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/store"
)

// A login-owned DDNS token is decided against goauth (where logins live)
// and the zone grants, at each use; an admin/CLI record's token always works.
func TestDDNSTokenAllowed(t *testing.T) {
	s, st, lines, _ := newSvc(t, "")
	allowed := func(owner string) bool {
		t.Helper()
		ok, err := s.DDNSTokenAllowed(store.Record{FQDN: "cam.example.com.", Zone: "example.com.", Owner: owner})
		if err != nil {
			t.Fatalf("owner %q: %v", owner, err)
		}
		return ok
	}
	if !allowed("") {
		t.Fatal("a record with no owner must always be allowed")
	}
	if err := s.Accounts.Create("alice", "correct-horse-battery-9", RoleUser); err != nil {
		t.Fatal(err)
	}
	if allowed("alice") {
		t.Fatal("no grant: refused")
	}
	st.GrantAdd("alice", "example.com")
	if !allowed("alice") {
		t.Fatal("a goauth login holding the zone must be allowed (the old Lookup refused it: no users row)")
	}
	s.Accounts.SetActive("alice", false)
	if allowed("alice") {
		t.Fatal("disabled in goauth: refused")
	}
	s.Accounts.SetActive("alice", true)
	if !allowed("alice") {
		t.Fatal("re-enabled: allowed again")
	}
	st.GrantDel("alice", "example.com")
	if allowed("alice") {
		t.Fatal("grant revoked: refused")
	}
	s.Accounts.SetRole("alice", RoleAdmin)
	if !allowed("alice") {
		t.Fatal("an admin owner reaches every zone")
	}
	s.Accounts.Delete("alice")
	if allowed("alice") {
		t.Fatal("deleted login: refused")
	}

	// Only in the old goddns.db users table (never migrated, or deleted
	// from goauth since): refused — that table no longer decides anything.
	st.UserAdd("bob", "h", RoleUser)
	st.GrantAdd("bob", "example.com")
	if allowed("bob") {
		t.Fatal("a login missing from goauth must be refused")
	}

	// No account store (it failed to open): owned tokens fail closed with
	// an error (a 911, so routers keep retrying), the log says why once,
	// and unowned tokens still work.
	s.Accounts = nil
	for _, o := range []string{"alice", "bob"} {
		if ok, err := s.DDNSTokenAllowed(store.Record{Zone: "example.com.", Owner: o}); ok || err == nil {
			t.Fatalf("no account store, owner %s: ok=%v err=%v", o, ok, err)
		}
	}
	if !allowed("") {
		t.Fatal("no account store: unowned must still work")
	}
	n := 0
	for _, l := range *lines {
		if strings.Contains(l, "account store (goauth) is not open") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want one warning line, got %d: %q", n, *lines)
	}
}

// When the account store can't answer, the caller gets an error (a server
// error at the endpoint), not a refusal that a router would read as badauth.
func TestDDNSTokenAllowedStoreError(t *testing.T) {
	s, _, _, _ := newSvc(t, "")
	s.Accounts = failingAccounts{s.Accounts}
	ok, err := s.DDNSTokenAllowed(store.Record{Zone: "example.com.", Owner: "alice"})
	if ok || err == nil {
		t.Fatalf("want an error, got ok=%v err=%v", ok, err)
	}
}

type failingAccounts struct{ Accounts }

func (failingAccounts) Get(string) (accounts.Account, error) {
	return accounts.Account{}, errors.New("auth.db: disk I/O error")
}
