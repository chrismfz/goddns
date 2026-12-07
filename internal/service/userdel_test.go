package service

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/chrismfz/goddns/internal/accounts"
)

// failPurge is a Store whose PurgeUser fails.
type failPurge struct{ Store }

func (failPurge) PurgeUser(string) error { return errors.New("disk I/O error") }

// A failed purge must not leave a deleted login's grants, DDNS records and
// API tokens behind: the login stays (visible, retryable) and the data with
// it, and a second UserDel finishes the job.
func TestUserDelPurgesBeforeDeletingTheLogin(t *testing.T) {
	s, st, lines, _ := newSvc(t, "")
	if err := s.UserAdd(who, "dee", "deepass123", RoleUser); err != nil {
		t.Fatal(err)
	}
	st.GrantAdd("dee", "example.com")
	_, _, _ = st.AddFor("dee", "cam.example.com", "example.com", 60)

	s.store = failPurge{st}
	err := s.UserDel(who, "dee")
	if err == nil || !strings.Contains(err.Error(), "not deleted") {
		t.Fatalf("UserDel with a failing purge: %v", err)
	}
	if u, err := s.Accounts.Get("dee"); err != nil {
		t.Fatalf("login gone although its data wasn't purged: %v", err)
	} else if u.Active {
		t.Fatal("login left active: it could add rows the purge never sees")
	}
	if _, _, ok := s.Lookup("dee"); ok {
		t.Fatal("a half-deleted login still resolves")
	}
	if z, _ := st.GrantsFor("dee"); len(z) != 1 {
		t.Fatalf("grants: %v", z)
	}
	if strings.Contains(strings.Join(*lines, "\n"), "user-del name=dee") {
		t.Fatal("a failed delete was audited as done")
	}

	s.store = st // the retry
	if err := s.UserDel(who, "dee"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Accounts.Get("dee"); !errors.Is(err, accounts.ErrNotFound) {
		t.Fatalf("login after retry: %v", err)
	}
	if z, _ := st.GrantsFor("dee"); len(z) != 0 {
		t.Fatalf("grants survived: %v", z)
	}
	if recs, _ := st.List(); len(recs) != 0 {
		t.Fatalf("records survived: %+v", recs)
	}
}

// goauth matches names case-insensitively: rows goddns.db keeps under
// another spelling of the login are that login's, shown with it and purged
// with it, so a later login of that name in any case inherits nothing.
func TestUserDelPurgesEverySpelling(t *testing.T) {
	s, st, _, _ := newSvc(t, "")
	// a mixed-case login (from the pre-goauth users table; UserAdd only
	// makes lowercase ones)
	if err := s.Accounts.Create("Bob", "bobpass1234", RoleUser); err != nil {
		t.Fatal(err)
	}
	st.GrantAdd("Bob", "example.com")
	st.GrantAdd("bob", "b.example")
	_, _, _ = st.AddFor("Bob", "cam.example.com", "example.com", 60)
	if _, _, err := st.APITokenAdd("bob", "t1", []string{"zones:read"}, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}

	us, err := s.Users(who)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, u := range us {
		if u.Name == "Bob" {
			found = true
			if len(u.Zones) != 2 {
				t.Fatalf("users page zones for Bob: %v", u.Zones)
			}
		}
	}
	if !found {
		t.Fatalf("Bob not on the users page: %+v", us)
	}
	// the login sees its records whatever the spelling of its session name
	bob := Actor{User: "bob", Role: RoleUser}
	if recs, err := s.DDNSList(bob); err != nil || len(recs) != 1 {
		t.Fatalf("DDNSList as bob: %v %v", recs, err)
	}
	if _, err := s.DDNSGet(bob, "cam.example.com"); err != nil {
		t.Fatalf("DDNSGet as bob: %v", err)
	}

	if err := s.UserDel(who, "bob"); err != nil {
		t.Fatal(err)
	}
	if z, _ := st.GrantsFor("BOB"); len(z) != 0 {
		t.Fatalf("grants survived: %v", z)
	}
	if recs, _ := st.List(); len(recs) != 0 {
		t.Fatalf("records survived: %+v", recs)
	}
	if ts, _ := st.APITokenList("Bob"); len(ts) != 0 {
		t.Fatalf("api tokens survived: %d", len(ts))
	}

	// a new "bob" granted the same zone starts clean
	if err := s.UserAdd(who, "bob", "bobpass5678", RoleUser); err != nil {
		t.Fatal(err)
	}
	st.GrantAdd("bob", "example.com")
	if recs, _ := s.DDNSList(bob); len(recs) != 0 {
		t.Fatalf("the new bob inherited records: %+v", recs)
	}
}

// purgeTwice is a Store whose second PurgeUser first runs before (a
// request that wrote meanwhile) and then fails if fail is set.
type purgeTwice struct {
	Store
	calls  int
	before func()
	fail   bool
}

func (p *purgeTwice) PurgeUser(name string) error {
	p.calls++
	if p.calls == 2 {
		p.before()
		if p.fail {
			return errors.New("disk I/O error")
		}
	}
	return p.Store.PurgeUser(name)
}

// A record a request wrote after the first purge is caught by the second
// one; if that fails, deleting the (now gone) name again clears it.
func TestUserDelRepurgesAfterTheLogin(t *testing.T) {
	s, st, lines, _ := newSvc(t, "")
	if err := s.UserAdd(who, "dee", "deepass123", RoleUser); err != nil {
		t.Fatal(err)
	}
	// the second purge sees the late record (it works this time)
	late := func() { st.AddFor("dee", "late.example.com", "example.com", 60) }
	s.store = &purgeTwice{Store: st, before: late}
	if err := s.UserDel(who, "dee"); err != nil {
		t.Fatal(err)
	}
	if recs, _ := st.List(); len(recs) != 0 {
		t.Fatalf("a late record survived: %+v", recs)
	}

	// the second purge fails: the delete reports it, a retry clears it
	if err := s.UserAdd(who, "eve", "evepass123", RoleUser); err != nil {
		t.Fatal(err)
	}
	s.store = &purgeTwice{Store: st, fail: true, before: func() { st.AddFor("eve", "late.example.com", "example.com", 60) }}
	if err := s.UserDel(who, "eve"); err == nil || !strings.Contains(err.Error(), "again") {
		t.Fatalf("failed re-purge: %v", err)
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "user-del-incomplete name=eve step=repurge") {
		t.Fatalf("not audited: %v", *lines)
	}
	s.store = st
	if err := s.UserDel(who, "eve"); !IsInvalid(err) {
		t.Fatalf("delete of a gone login: %v", err)
	}
	if recs, _ := st.List(); len(recs) != 0 {
		t.Fatalf("leftover survived the retry: %+v", recs)
	}
}

// A grant is stored only while its login exists, under the login's own
// spelling: one for a login deleted meanwhile is refused, not left behind.
func TestGrantNeedsTheLogin(t *testing.T) {
	s, st, _, _ := newSvc(t, "")
	if err := s.Accounts.Create("Bob", "bobpass1234", RoleUser); err != nil {
		t.Fatal(err)
	}
	if name, err := s.grantToLogin("bob", "example.com"); err != nil || name != "Bob" {
		t.Fatalf("grant: %q %v", name, err)
	}
	if err := s.UserDel(who, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.grantToLogin("bob", "example.com"); !IsInvalid(err) {
		t.Fatalf("grant to a deleted login: %v", err)
	}
	if all, _ := st.GrantsAll(); len(all) != 0 {
		t.Fatalf("grants: %v", all)
	}
}
