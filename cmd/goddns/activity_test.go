package main

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/store"
)

func TestReadAuditLog(t *testing.T) {
	const log = "2026/12/17 02:06:26 admin-audit user=? peer=192.0.2.1 login-failed\n" +
		"2026/12/17 02:07:16 admin-audit user=haris peer=192.0.2.1 ddns-add fqdn=lake.ddns.example. zone=ddns.example. ttl=60\n" +
		"2026/12/17 03:04:17 updated lake.ddns.example. -> 203.0.113.8\n"
	dir := t.TempDir()
	plain, packed := filepath.Join(dir, "goddns.log"), filepath.Join(dir, "goddns.log-1.gz")
	os.WriteFile(plain, []byte(log), 0o600)
	f, _ := os.Create(packed)
	gz := gzip.NewWriter(f)
	gz.Write([]byte(log))
	gz.Close()
	f.Close()
	for _, p := range []string{plain, packed} {
		es, err := readAuditLog(p)
		if err != nil || len(es) != 1 || es[0].User != "haris" || es[0].Action != "ddns-add" {
			t.Errorf("%s: %+v %v", p, es, err)
		}
	}
	twice := filepath.Join(dir, "twice.log")
	os.WriteFile(twice, []byte(log+log), 0o600)
	if es, err := readAuditLogs([]string{plain, packed, twice}); err != nil || len(es) != 2 {
		t.Errorf("a copy counted again, or a repeat lost: %+v %v", es, err)
	}
	if _, err := readAuditLog(filepath.Join(dir, "none")); err == nil {
		t.Error("a missing file read as empty")
	}
}

// A console edit is kept when the daemon's database is there, and never
// creates one.
func TestCLIAuditKeptInExistingDatabase(t *testing.T) {
	cfg := &config.Config{DBPath: filepath.Join(t.TempDir(), "goddns.db")}
	cliAudit(cfg, "record-add zone=%s", "example.com")
	if _, err := os.Stat(cfg.DBPath); !os.IsNotExist(err) {
		t.Fatal("cliAudit created the database")
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cliAudit(cfg, "record-add zone=%s", "example.com")
	if es, err := st.AuditList(store.AuditFilter{Limit: 5}); err != nil || len(es) != 1 || es[0].Action != "record-add" {
		t.Fatalf("kept: %+v %v", es, err)
	}
}
