package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// A database from before these columns opens with its names and tokens
// intact, and their creator reads as not recorded.
func TestRecordsMigrateKeepsTokens(t *testing.T) {
	p := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE records (id INTEGER PRIMARY KEY AUTOINCREMENT, fqdn TEXT NOT NULL UNIQUE,
		zone TEXT NOT NULL, ttl INTEGER NOT NULL DEFAULT 60, token_hash TEXT NOT NULL UNIQUE, last_ip TEXT NOT NULL DEFAULT '',
		last_update INTEGER NOT NULL DEFAULT 0, last_seen INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0,
		owner TEXT NOT NULL DEFAULT '');
		INSERT INTO records (fqdn, zone, token_hash, last_ip) VALUES ('home.ddns.example.', 'ddns.example.', '` + hashToken("tok") + `', '192.0.2.7')`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	for range 2 { // opening twice is fine
		st, err := Open(p)
		if err != nil {
			t.Fatal(err)
		}
		r, err := st.Lookup("tok")
		if err != nil || r.LastIP != "192.0.2.7" || r.CreatedBy != "" || r.CreatedAt.Unix() != 0 || r.Note != "" {
			t.Fatalf("migrated record: %+v %v", r, err)
		}
		st.Close()
	}
}

func TestAuditListFilterAndPrune(t *testing.T) {
	st := openTemp(t)
	now := time.Now()
	for i, e := range []AuditEntry{
		{User: "haris", Action: "ddns-add", Detail: "fqdn=a_b.ddns.example."},
		{User: "chris", Action: "zone-create", Detail: "zone=axb.example"},
		{User: "chris", Via: "api:ci", Action: "ddns-del", Detail: "fqdn=old.ddns.example."},
	} {
		e.At = now.Add(time.Duration(i-10) * time.Hour)
		if err := st.AuditAdd(e); err != nil {
			t.Fatal(err)
		}
	}
	list := func(f AuditFilter) []AuditEntry {
		t.Helper()
		if f.Limit == 0 {
			f.Limit = 10
		}
		es, err := st.AuditList(f)
		if err != nil {
			t.Fatal(err)
		}
		return es
	}
	if es := list(AuditFilter{}); len(es) != 3 || es[0].Action != "ddns-del" {
		t.Fatalf("newest first: %+v", es)
	}
	if es := list(AuditFilter{Text: "a_b"}); len(es) != 1 || es[0].User != "haris" { // _ is not a wildcard
		t.Fatalf("literal text: %+v", es)
	}
	if es := list(AuditFilter{Text: "%"}); len(es) != 0 {
		t.Fatalf("%% matched: %+v", es)
	}
	if es := list(AuditFilter{User: "CHRIS", Text: "api:ci"}); len(es) != 1 {
		t.Fatalf("user + text: %+v", es)
	}
	if es := list(AuditFilter{Limit: 1, Offset: 2}); len(es) != 1 || es[0].User != "haris" {
		t.Fatalf("paging: %+v", es)
	}
	if err := st.AuditPrune(now.Add(-9*time.Hour - time.Minute)); err != nil {
		t.Fatal(err)
	}
	if es := list(AuditFilter{}); len(es) != 2 {
		t.Fatalf("prune: %+v", es)
	}
}

func TestAuditImport(t *testing.T) {
	st := openTemp(t)
	at := time.Date(2026, 12, 17, 2, 7, 16, 0, time.UTC)
	// names as they were before the columns: no creator
	for _, n := range []string{"lake.ddns.example", "gone.ddns.example", "new.ddns.example"} {
		if _, _, err := st.AddNew(NewRecord{FQDN: n, Zone: "ddns.example", CreatedBy: "keep"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.db.Exec(`UPDATE records SET created_at = 0, created_by = '' WHERE fqdn <> 'new.ddns.example.'`); err != nil {
		t.Fatal(err)
	}
	e := func(sec int, user, action, detail string) AuditEntry {
		return AuditEntry{At: at.Add(time.Duration(sec) * time.Second), User: user, Peer: "192.0.2.1", Action: action, Detail: detail}
	}
	in := []AuditEntry{
		e(-90, "someone", "ddns-add", "fqdn=lake.ddns.example. zone=ddns.example. ttl=60"),
		e(-80, "someone", "ddns-del", "fqdn=lake.ddns.example."),
		e(0, "haris", "ddns-add", "fqdn=lake.ddns.example. zone=ddns.example. ttl=60"),
		e(1, "haris", "account-security", "totp"), e(2, "haris", "account-security", "totp"), // two actions, not one twice
		e(3, "haris", "ddns-add", "fqdn=gone.ddns.example. zone=ddns.example. ttl=60"),
		e(4, "haris", "ddns-del", "fqdn=gone.ddns.example."),
		e(5, "haris", "ddns-add", "fqdn=new.ddns.example. zone=ddns.example. ttl=60"),
	}
	added, names, err := st.AuditImport(in)
	if err != nil || added != int64(len(in)) || names != 1 {
		t.Fatalf("import: added=%d names=%d err=%v", added, names, err)
	}
	if r, _ := st.Get("lake.ddns.example"); r.CreatedBy != "haris" || !r.CreatedAt.Equal(at) {
		t.Fatalf("creator from the last add: %+v", r)
	}
	if r, _ := st.Get("gone.ddns.example"); r.CreatedBy != "" { // deleted after its last known add: whoever made this one isn't in the log
		t.Fatalf("creator of a deleted name kept: %+v", r)
	}
	if r, _ := st.Get("new.ddns.example"); r.CreatedBy != "keep" {
		t.Fatalf("a recorded creator was replaced: %+v", r)
	}
	if added, names, err = st.AuditImport(in); err != nil || added != 0 || names != 0 {
		t.Fatalf("second import: added=%d names=%d err=%v", added, names, err)
	}
}
