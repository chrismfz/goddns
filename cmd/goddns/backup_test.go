package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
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

// named.conf that doesn't parse: the plan falls back to BIND's directory
// (top-level files + dynamic/ + slaves/, not data/) and records a warning.
func TestBackupPlanFallsBackWhenNamedConfIsBroken(t *testing.T) {
	dir := t.TempDir()
	zones := filepath.Join(dir, "named")
	for _, p := range []string{"example.com.hosts", "dynamic/ddns.example.com.hosts", "slaves/s.hosts", "data/named.run"} {
		os.MkdirAll(filepath.Dir(filepath.Join(zones, p)), 0o755)
		os.WriteFile(filepath.Join(zones, p), []byte("x"), 0o644)
	}
	nc := filepath.Join(dir, "named.conf")
	os.WriteFile(nc, []byte("options { directory \""+zones+"\"; };\nzone \"broken\" { type master; file \"x\" \n"), 0o644)
	cfg := &config.Config{NamedConf: nc, DBPath: filepath.Join(dir, "state/goddns.db")}
	o := backupPlan(cfg, filepath.Join(dir, "etc/goddns.conf"), nil)
	if len(o.Warnings) == 0 || !strings.Contains(o.Warnings[0], "named-checkconf failed") {
		t.Fatalf("warnings: %v", o.Warnings)
	}
	for _, want := range []string{filepath.Join(zones, "example.com.hosts"), filepath.Join(zones, "dynamic"), filepath.Join(zones, "slaves")} {
		if !slices.Contains(o.Optional, want) {
			t.Errorf("fallback lacks %s", want)
		}
	}
	if slices.Contains(o.Optional, filepath.Join(zones, "data")) {
		t.Error("BIND's data/ (logs) must not be included")
	}
	for _, p := range o.Optional {
		if strings.TrimSpace(p) == "" {
			t.Error("an empty path got into the plan")
		}
	}
}

func TestNamedDirectory(t *testing.T) {
	nc := filepath.Join(t.TempDir(), "named.conf")
	os.WriteFile(nc, []byte("options {\n\tmanaged-keys-directory \"/var/named/dynamic\";\n\tdirectory\t\"/srv/named\";\n};\n"), 0o644)
	if got := namedDirectory(nc); got != "/srv/named" {
		t.Fatalf("directory: %q", got)
	}
	if got := namedDirectory(filepath.Join(t.TempDir(), "none")); got != "/var/named" {
		t.Fatalf("default: %q", got)
	}
}
