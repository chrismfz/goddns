package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/chrismfz/goddns/internal/config"
)

func TestNamedIncludesAndSplit(t *testing.T) {
	nc := filepath.Join(t.TempDir(), "named.conf")
	os.WriteFile(nc, []byte("options { };\ninclude \"/etc/named/acme.key\";\n  include \"/etc/named/goddns-zones.conf\";\n// include \"/commented\";\n"), 0o644)
	if got := namedIncludes(nc); !slices.Equal(got, []string{"/etc/named/acme.key", "/etc/named/goddns-zones.conf"}) {
		t.Fatalf("includes: %v", got)
	}
	if got := splitPaths("/etc/ssh, /etc/passwd\n/etc/hosts"); !slices.Equal(got, []string{"/etc/ssh", "/etc/passwd", "/etc/hosts"}) {
		t.Fatalf("split: %v", got)
	}
}

// The plan always covers goddns's config dir, both databases (as consistent
// copies), the MFA key and the extras — and never sessions.db.
func TestBackupPlan(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{NamedConf: filepath.Join(dir, "named.conf"), DBPath: filepath.Join(dir, "state/goddns.db"),
		ManagedInclude: filepath.Join(dir, "named/goddns-zones.conf"), EditableZonesFile: filepath.Join(dir, "etc/editable-zones")}
	o := backupPlan(cfg, filepath.Join(dir, "etc/goddns.conf"), []string{"/etc/ssh"})
	if !slices.Equal(o.Required, []string{cfg.NamedConf}) {
		t.Fatalf("required: %v", o.Required)
	}
	if !slices.Equal(o.DBs, []string{cfg.DBPath, filepath.Join(dir, "state/auth.db")}) {
		t.Fatalf("dbs: %v", o.DBs)
	}
	for _, want := range []string{filepath.Join(dir, "etc"), filepath.Join(dir, "state/mfa.key"), filepath.Join(dir, "named"), "/etc/ssh"} {
		if !slices.Contains(o.Optional, want) {
			t.Errorf("plan lacks %s: %v", want, o.Optional)
		}
	}
	for _, p := range append(o.Optional, o.DBs...) {
		if filepath.Base(p) == "sessions.db" {
			t.Error("sessions.db must not be backed up")
		}
	}
}
