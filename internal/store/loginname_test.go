package store

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// goauth matches login names case-insensitively (COLLATE NOCASE), so
// goddns.db must too: a row kept under "Bob" belongs to the login "bob".
func TestLoginNamesMatchInAnyCase(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	st.GrantAdd("Bob", "example.com")
	st.GrantAdd("bob", "example.com") // the same grant: no second row
	st.GrantAdd("BOB", "b.example")
	if z, _ := st.GrantsFor("bob"); !reflect.DeepEqual(z, []string{"b.example", "example.com"}) {
		t.Fatalf("grants for bob: %v", z)
	}
	if all, _ := st.GrantsAll(); !reflect.DeepEqual(all, map[string][]string{"bob": {"b.example", "example.com"}}) {
		t.Fatalf("all: %v", all)
	}
	if err := st.GrantDel("bOb", "b.example"); err != nil {
		t.Fatalf("revoke in another case: %v", err)
	}

	st.ProvisionOwnerPut("Bob", "whmcs:1")
	if c, ok, _ := st.ProvisionOwner("bob"); !ok || c != "whmcs:1" {
		t.Fatalf("provision tag: %q %v", c, ok)
	}
	st.ProvisionOwnerPut("bob", "whmcs:2") // replaces, not a second row
	if c, _, _ := st.ProvisionOwner("BOB"); c != "whmcs:2" {
		t.Fatalf("provision tag after put: %q", c)
	}

	_, _, _ = st.AddFor("Bob", "cam.example.com", "example.com", 60)
	_, _, _ = st.Add("gw.example.com", "example.com", 60) // an admin record: not bob's
	if _, _, err := st.APITokenAdd("Bob", "t1", []string{"zones:read"}, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if ts, _ := st.APITokenList("bob"); len(ts) != 1 {
		t.Fatalf("api tokens for bob: %d", len(ts))
	}

	// a purge under the login's current spelling takes every spelling's rows
	if err := st.PurgeUser("bob"); err != nil {
		t.Fatal(err)
	}
	if z, _ := st.GrantsFor("Bob"); len(z) != 0 {
		t.Fatalf("grants survived: %v", z)
	}
	if ts, _ := st.APITokenList("Bob"); len(ts) != 0 {
		t.Fatalf("api tokens survived: %d", len(ts))
	}
	if _, ok, _ := st.ProvisionOwner("Bob"); ok {
		t.Fatal("provision tag survived")
	}
	recs, _ := st.List()
	if len(recs) != 1 || recs[0].Owner != "" {
		t.Fatalf("records after purge: %+v", recs)
	}
	// an empty name never matches the admin records (owner '')
	if err := st.PurgeUser(""); err == nil {
		t.Fatal("empty name purged")
	}
	if recs, _ := st.List(); len(recs) != 1 {
		t.Fatalf("admin record gone: %+v", recs)
	}
}
