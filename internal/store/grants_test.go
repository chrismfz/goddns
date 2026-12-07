package store

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestGrants(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.UserAdd("alice", "h", "user")
	st.GrantAdd("alice", "Example.COM.")
	st.GrantAdd("alice", "example.com") // same grant, no-op
	st.GrantAdd("alice", "b.example")
	st.GrantAdd("bob", "c.example")
	if z, _ := st.GrantsFor("alice"); !reflect.DeepEqual(z, []string{"b.example", "example.com"}) {
		t.Fatalf("alice: %v", z)
	}
	if err := st.GrantDel("alice", "b.example."); err != nil {
		t.Fatal(err)
	}
	if err := st.GrantDel("alice", "b.example"); err != ErrNoGrant {
		t.Fatalf("revoke twice: %v", err)
	}
	// deleting the user drops their grants, so a later "alice" starts clean
	if err := st.UserDel("alice"); err != nil {
		t.Fatal(err)
	}
	if z, _ := st.GrantsFor("alice"); len(z) != 0 {
		t.Fatalf("grants survived user delete: %v", z)
	}
	if all, _ := st.GrantsAll(); !reflect.DeepEqual(all, map[string][]string{"bob": {"c.example"}}) {
		t.Fatalf("all: %v", all)
	}
}

// Lookup matches the token alone: whether a login-owned record's token may
// still be used is decided by the service against goauth (logins no longer
// live in this database), so grants and the old users table don't matter
// here. Deleting the login still deletes its records.
func TestLookupIgnoresOwner(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "o.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, tok, _ := st.AddFor("alice", "cam.example.com", "example.com", 60) // no users row, no grant
	if r, err := st.Lookup(tok); err != nil || r.Owner != "alice" {
		t.Fatalf("owned token: %+v %v", r, err)
	}
	if err := st.PurgeUser("alice"); err != nil {
		t.Fatal(err)
	}
	if r, err := st.Get("cam.example.com"); err == nil {
		t.Fatalf("deleting the user must delete their records: %+v", r)
	}
}
