package service

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/chrismfz/goddns/internal/store"
)

func TestAuditIsKeptAndReadsBackFromLog(t *testing.T) {
	s, _, lines, _ := newSvc(t, "")
	api := Actor{User: "chris", Peer: "192.0.2.1", Role: RoleAdmin, Via: "api:my ci"}
	s.Audit(who, "zone-create zone=%s", "example.com")
	s.Audit(api, "record-add zone=x rr=%q", "a 60 IN A 192.0.2.9")
	s.Audit(Actor{User: "cli:root", Role: RoleAdmin}, "backup")
	s.Audit(Actor{User: "?", Peer: "203.0.113.9"}, "login-failed") // anyone can cause it: the log only
	es, err := s.Activity(who, store.AuditFilter{})
	if err != nil || len(es) != 3 {
		t.Fatalf("kept: %+v %v", es, err)
	}
	if len(*lines) != 4 {
		t.Fatalf("log lines: %q", *lines)
	}
	// every line an old log holds parses back to what the database kept
	for i, l := range (*lines)[:3] {
		got, ok := ParseAuditLine("2026/12/17 02:07:16 "+l+"\r\n", time.UTC)
		want := es[len(es)-1-i]
		if !ok || got.User != want.User || got.Via != want.Via || got.Peer != want.Peer || got.Action != want.Action || got.Detail != want.Detail {
			t.Errorf("line %q\n got %+v\nwant %+v", l, got, want)
		}
		if !got.At.Equal(time.Date(2026, 12, 17, 2, 7, 16, 0, time.UTC)) {
			t.Errorf("stamp: %v", got.At)
		}
	}
	if e, ok := ParseAuditLine("2026/11/16 16:13:06 admin-audit user=chris via=api:ci peer=::1 record-add zone=x", time.UTC); !ok || e.Via != "api:ci" || e.Peer != "::1" {
		t.Errorf("the older via= form: %+v %v", e, ok)
	}
	for _, l := range []string{(*lines)[3], "updated a.b. -> 192.0.2.1", "x admin-audit user=eve peer=1 user-add name=eve", ""} {
		if e, ok := ParseAuditLine("2026/12/17 02:07:16 "+l, time.UTC); ok {
			t.Errorf("%q parsed: %+v", l, e)
		}
	}
	for _, a := range []Actor{{User: "kim", Role: RoleUser}, {}} {
		if _, err := s.Activity(a, store.AuditFilter{}); !IsForbidden(err) {
			t.Errorf("activity as %+v: %v", a, err)
		}
		if _, _, err := s.ActivityImport(a, nil); !IsForbidden(err) {
			t.Errorf("import as %+v: %v", a, err)
		}
	}
}

func TestDDNSCreateForAndNote(t *testing.T) {
	s, st, _, _ := newSvc(t, "")
	if err := s.Accounts.Create("liakos", "correct-horse-battery-9", RoleUser); err != nil {
		t.Fatal(err)
	}
	liakos := Actor{User: "liakos", Peer: "192.0.2.2", Role: RoleUser}

	rec, tok, err := s.DDNSCreate(who, NewDDNS{FQDN: "lake", Zone: "ddns.example", For: "Liakos", Note: "  office\n router  "})
	if err != nil || tok == "" || rec.Note != "office router" || rec.CreatedBy != "chris" || rec.Owner != "" {
		t.Fatalf("create: %+v %v", rec, err)
	}
	if ok, _ := st.HasNameGrant("liakos", NameKindDDNS, "lake.ddns.example"); !ok {
		t.Fatal("the login it is for doesn't hold it")
	}
	// the login sees its name, not staff's note or who made it
	recs, err := s.DDNSList(liakos)
	if err != nil || len(recs) != 1 || recs[0].Note != "" || recs[0].CreatedBy != "" {
		t.Fatalf("as the login: %+v %v", recs, err)
	}
	if r, err := s.DDNSGet(liakos, "lake.ddns.example"); err != nil || r.Note != "" || r.CreatedBy != "" {
		t.Fatalf("get as the login: %+v %v", r, err)
	}
	if r, _, err := s.DDNSRotate(liakos, "lake.ddns.example"); err != nil || r.Note != "" || r.CreatedBy != "" {
		t.Fatalf("rotate as the login: %+v %v", r, err)
	}

	// an unknown login: refused before anything is made
	if _, _, err := s.DDNSCreate(who, NewDDNS{FQDN: "x", Zone: "ddns.example", For: "nobody"}); !IsInvalid(err) {
		t.Fatalf("for an unknown login: %v", err)
	}
	if _, err := st.Get("x.ddns.example"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a name was left behind: %v", err)
	}
	if _, _, err := s.DDNSCreate(who, NewDDNS{FQDN: "x", Zone: "ddns.example", Note: strings.Repeat("ω", maxNoteLen+1)}); !IsInvalid(err) {
		t.Fatalf("long note: %v", err)
	}
	// a user can't assign, nor write staff's note
	if err := st.GrantAdd("liakos", "ddns.example"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []NewDDNS{{FQDN: "y", Zone: "ddns.example", For: "liakos"}, {FQDN: "y", Zone: "ddns.example", Note: "n"}} {
		if _, _, err := s.DDNSCreate(liakos, n); !IsForbidden(err) {
			t.Errorf("%+v as a user: %v", n, err)
		}
	}
	if err := s.DDNSSetNote(liakos, "lake.ddns.example", "mine"); !IsForbidden(err) {
		t.Errorf("note as a user: %v", err)
	}
	if err := s.DDNSSetNote(who, "lake.ddns.example", "new note"); err != nil {
		t.Fatal(err)
	}
	if r, _ := st.Get("lake.ddns.example"); r.Note != "new note" {
		t.Fatalf("note: %+v", r)
	}
	if err := s.DDNSSetNote(who, "none.ddns.example", "n"); !IsInvalid(err) {
		t.Errorf("note on no name: %v", err)
	}
}

// A name one login made for itself and staff lent to another: the other login
// doesn't learn whose it is; its owner still sees it as its own.
func TestLentNameHidesItsOwner(t *testing.T) {
	s, st, _, _ := newSvc(t, "")
	for _, n := range []string{"alice", "bob"} {
		if err := s.Accounts.Create(n, "correct-horse-battery-9", RoleUser); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.GrantAdd("alice", "ddns.example"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.AddNew(store.NewRecord{FQDN: "cam.ddns.example", Zone: "ddns.example", Owner: "alice", CreatedBy: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := s.NameGrant(who, "bob", NameKindDDNS, "cam.ddns.example"); err != nil {
		t.Fatal(err)
	}
	for user, want := range map[string]string{"alice": "alice", "bob": ""} {
		a := Actor{User: user, Peer: "192.0.2.2", Role: RoleUser}
		recs, err := s.DDNSList(a)
		if err != nil || len(recs) != 1 || recs[0].Owner != want || recs[0].CreatedBy != want {
			t.Errorf("list as %s: %+v %v", user, recs, err)
		}
		if r, err := s.DDNSGet(a, "cam.ddns.example"); err != nil || r.Owner != want {
			t.Errorf("get as %s: %+v %v", user, r, err)
		}
		if r, _, err := s.DDNSRotate(a, "cam.ddns.example"); err != nil || r.Owner != want {
			t.Errorf("rotate as %s: %+v %v", user, r, err)
		}
	}
	if err := s.DDNSDel(Actor{User: "bob", Role: RoleUser}, "cam.ddns.example"); !IsForbidden(err) {
		t.Errorf("a lent name deleted: %v", err)
	}
}

// grantFails: the assignment fails after the name was made.
type grantFails struct{ Store }

func (grantFails) NameGrantAdd(string, string, string, string) error { return errors.New("disk full") }

func TestDDNSCreateUndoneWhenAssigningFails(t *testing.T) {
	s, st, _, _ := newSvc(t, "")
	if err := s.Accounts.Create("liakos", "correct-horse-battery-9", RoleUser); err != nil {
		t.Fatal(err)
	}
	s.store = grantFails{s.store}
	if _, tok, err := s.DDNSCreate(who, NewDDNS{FQDN: "lake", Zone: "ddns.example", For: "liakos"}); err == nil || tok != "" {
		t.Fatalf("create: %q %v", tok, err)
	}
	if _, err := st.Get("lake.ddns.example"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("half-made name left: %v", err)
	}
}
