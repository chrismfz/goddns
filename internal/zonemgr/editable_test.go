package zonemgr

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/named"
)

const staticZone = "$TTL 3600\n@ IN SOA ns1.example.com. hostmaster.example.com. 2026112801 3600 600 2419200 300\n" +
	"@ IN NS ns1.example.com.\nwww IN A 192.0.2.10\n"

// editRig is a Manager over a temp dir: a static zone with a real file
// (the preflight reads it), a dynamic one, a slave, and a managed include.
func editRig(t *testing.T) (*Manager, string) {
	t.Helper()
	dir := t.TempDir()
	zf := filepath.Join(dir, "static.example.hosts")
	if err := os.WriteFile(zf, []byte(staticZone), 0o640); err != nil {
		t.Fatal(err)
	}
	inv := &named.Inventory{Zones: []named.Zone{
		{Name: "static.example", Type: "master", Path: zf},
		{Name: "dyn.example", Type: "master", Dynamic: true, Path: zf},
		{Name: "slave.example", Type: "slave", Path: zf},
		{Name: "conf.example", Type: "master", Path: zf},
	}}
	inc := filepath.Join(dir, "goddns-zones.conf")
	os.WriteFile(inc, []byte("zone \"made.example\" { type master; file \"/x\"; };\n"), 0o644)
	m := &Manager{
		NamedConf: filepath.Join(dir, "named.conf"), Include: inc, LockDir: filepath.Join(dir, "l"),
		EditableFile: filepath.Join(dir, "editable-zones"), ConfigEditable: []string{"conf.example"},
		Inv:       func() (*named.Inventory, error) { return inv, nil },
		HostPanel: func() string { return "" }, // hermetic
	}
	return m, dir
}

func TestSetEditableEnableDisable(t *testing.T) {
	m, _ := editRig(t)

	// Preview validates and writes nothing.
	p, err := m.SetEditable("Static.Example.", true, false)
	if err != nil || !p.Changed || p.Zone != "static.example" || !strings.HasSuffix(p.File, "static.example.hosts") {
		t.Fatalf("preview: %+v %v", p, err)
	}
	if _, err := os.Stat(m.EditableFile); !os.IsNotExist(err) {
		t.Fatal("preview wrote the list")
	}

	if _, err := m.SetEditable("static.example", true, true); err != nil {
		t.Fatal(err)
	}
	if z, _ := ReadEditableFile(m.EditableFile); !slices.Equal(z, []string{"static.example"}) {
		t.Fatalf("list: %v", z)
	}
	if fi, _ := os.Stat(m.EditableFile); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v, want 0640 (the daemon reads it through its group)", fi.Mode().Perm())
	}
	if src := EditableSource(m.ConfigEditable, m.Include, m.EditableFile, "static.example"); src != SourceEnabled {
		t.Fatalf("source %q", src)
	}
	if !slices.Contains(EditableZones(m.ConfigEditable, m.Include, m.EditableFile), "static.example") {
		t.Fatal("EditableZones misses the file")
	}

	// Idempotent: enabling again changes nothing.
	if p, err := m.SetEditable("static.example", true, true); err != nil || p.Changed {
		t.Fatalf("re-enable: %+v %v", p, err)
	}

	if _, err := m.SetEditable("static.example", false, true); err != nil {
		t.Fatal(err)
	}
	if z, _ := ReadEditableFile(m.EditableFile); len(z) != 0 {
		t.Fatalf("after disable: %v", z)
	}
	if _, err := m.SetEditable("static.example", false, true); !IsRefused(err) {
		t.Fatalf("disabling a zone that isn't enabled: %v", err)
	}
}

func TestSetEditableRefusals(t *testing.T) {
	m, _ := editRig(t)
	for zone, want := range map[string]string{
		"dyn.example":          "dynamic",
		"slave.example":        "slave",
		"nope.example":         "not in named.conf",
		"made.example":         "managed include",
		"bad zone":             "not valid",
		"../etc/passwd":        "not valid",
		"x.example # hid":      "not valid",
		"a.example\nb.example": "not valid",
	} {
		_, err := m.SetEditable(zone, true, true)
		if !IsRefused(err) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want refusal mentioning %q, got %v", zone, want, err)
		}
	}
	if _, err := m.SetEditable("conf.example", false, true); !IsRefused(err) || !strings.Contains(err.Error(), "goddns.conf") {
		t.Fatalf("disabling a goddns.conf zone must be refused: %v", err)
	}
	if _, err := os.Stat(m.EditableFile); !os.IsNotExist(err) {
		t.Fatal("a refusal wrote the list")
	}
	// Enabling a goddns.conf zone copies it into the list (migration path).
	if p, err := m.SetEditable("conf.example", true, true); err != nil || !p.Changed {
		t.Fatalf("enable goddns.conf zone: %+v %v", p, err)
	}
	if z, _ := ReadEditableFile(m.EditableFile); !slices.Equal(z, []string{"conf.example"}) {
		t.Fatalf("list: %v", z)
	}
	m.ConfigEditable = nil // the operator drops the goddns.conf line: still editable
	if EditableSource(nil, m.Include, m.EditableFile, "conf.example") != SourceEnabled {
		t.Fatal("not editable after dropping the goddns.conf line")
	}
	m.EditableFile = ""
	if _, err := m.SetEditable("static.example", true, true); !IsRefused(err) {
		t.Fatalf("no editable_zones_file: %v", err)
	}
}

func TestReadEditableFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "list")
	if z, err := ReadEditableFile(p); err != nil || z != nil {
		t.Fatalf("missing file: %v %v", z, err)
	}
	os.WriteFile(p, []byte("# header\n\nA.example.  # trailing\nb.example\na.example\n"), 0o640)
	if z, err := ReadEditableFile(p); err != nil || !slices.Equal(z, []string{"a.example", "b.example"}) {
		t.Fatalf("parse: %v %v", z, err)
	}
	// An unreadable list is an error (a writer must not treat it as empty).
	os.Remove(p)
	os.Mkdir(p, 0o700)
	if _, err := ReadEditableFile(p); err == nil {
		t.Fatal("a directory read as a list")
	}
}

func TestEditableKeepsCommentsAndReportsStale(t *testing.T) {
	m, _ := editRig(t)
	os.WriteFile(m.EditableFile, []byte("# mine\nstatic.example   # company zone, ask first\n\ngone.example\n"), 0o640)
	inv, _ := m.Inv()
	inv.Zones = append(inv.Zones, inv.Zones[0])
	inv.Zones[len(inv.Zones)-1].Name = "other.example"
	// The preview already reports the stale entry (gone.example isn't in
	// named.conf now); the apply keeps it — and every operator line.
	if p, err := m.SetEditable("other.example", true, false); err != nil || !slices.Equal(p.Stale, []string{"gone.example"}) {
		t.Fatalf("preview: %+v %v", p, err)
	}
	p, err := m.SetEditable("other.example", true, true)
	if err != nil || !slices.Equal(p.Stale, []string{"gone.example"}) {
		t.Fatalf("enable: %+v %v", p, err)
	}
	b, _ := os.ReadFile(m.EditableFile)
	if got := string(b); got != "# mine\nstatic.example   # company zone, ask first\n\ngone.example\nother.example\n" {
		t.Fatalf("file:\n%s", got)
	}
	// A stale entry can be disabled (disable needs no preflight).
	if _, err := m.SetEditable("gone.example", false, true); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetEditable("other.example", false, true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(m.EditableFile); string(b) != "# mine\nstatic.example   # company zone, ask first\n\n" {
		t.Fatalf("after disable:\n%q", b)
	}
}

func TestValidZoneName(t *testing.T) {
	for z, ok := range map[string]bool{
		"example.com": true, "49.54.84.in-addr.arpa": true, "_acme-challenge.example.com": true,
		"": false, "a b": false, "a\nb.example": false, "a\x00b": false, "x#y": false, "../etc": false, "é.example": false,
	} {
		if ValidZoneName(z) != ok {
			t.Errorf("%q: want %v", z, ok)
		}
	}
	p := filepath.Join(t.TempDir(), "list")
	os.WriteFile(p, []byte("good.example\nbad zone\n\x01evil.example\n"), 0o640)
	if z, _ := ReadEditableFile(p); !slices.Equal(z, []string{"good.example"}) {
		t.Fatalf("invalid lines must be ignored: %v", z)
	}
}

func TestEditableFileProblem(t *testing.T) {
	dir := t.TempDir()
	if EditableFileProblem(filepath.Join(dir, "absent")) != "" {
		t.Fatal("a missing file is not a problem")
	}
	os.Mkdir(filepath.Join(dir, "d"), 0o700)
	if !strings.Contains(EditableFileProblem(filepath.Join(dir, "d")), "root:goddns 0640") {
		t.Fatal("an unreadable list must be reported")
	}
}
