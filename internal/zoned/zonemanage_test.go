package zoned

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/zonemgr"
)

// zone-create / zone-delete through the helper: a preview writes nothing, an
// apply creates the file and stanza, and a refusal comes back flagged so the
// daemon can answer 400 rather than 500.
func TestZonedZoneCreateDelete(t *testing.T) {
	dir := t.TempDir()
	nc, inc := filepath.Join(dir, "named.conf"), filepath.Join(dir, "goddns-zones.conf")
	os.WriteFile(nc, []byte("include \""+inc+"\";\n"), 0o644)
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example.com", Type: "master", Path: "/x"}}}
	cfg := &config.Config{}
	srv := &Server{
		Cfg: func() (*config.Config, error) { return cfg, nil },
		zoneMgr: func(*config.Config) *zonemgr.Manager {
			return &zonemgr.Manager{NamedConf: nc, Include: inc, ZoneDir: filepath.Join(dir, "z"), LockDir: filepath.Join(dir, "l"),
				Inv: func() (*named.Inventory, error) { return inv, nil }, CheckZone: func(string, []byte) error { return nil },
				CheckConf: func() error { return nil }, Reconfig: func() error { return nil }, Verify: func(string) error { return nil }}
		},
	}
	sock := filepath.Join(dir, "zoned.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx, ln)

	resp, err := Call(sock, Request{Zone: "new.example.org", Action: "zone-create", NS: []string{"ns1.example.com"}})
	if err != nil || !strings.Contains(resp.Content, "SOA") {
		t.Fatalf("preview: %+v %v", resp, err)
	}
	if _, err := os.Stat(inc); !os.IsNotExist(err) {
		t.Fatal("preview wrote the include")
	}
	if _, err := Call(sock, Request{Zone: "new.example.org", Action: "zone-create", NS: []string{"ns1.example.com"}, Apply: true}); err != nil {
		t.Fatal(err)
	}
	if z, _ := zonemgr.ManagedZones(inc); len(z) != 1 {
		t.Fatalf("include: %v", z)
	}
	resp, err = Call(sock, Request{Zone: "example.com", Action: "zone-delete", Apply: true})
	if err == nil || resp == nil || !resp.Refused {
		t.Fatalf("deleting an operator zone must be a flagged refusal: %+v %v", resp, err)
	}
	if _, err := Call(sock, Request{Zone: "new.example.org", Action: "zone-delete", Apply: true}); err != nil {
		t.Fatal(err)
	}
}

// zone-enable / zone-disable through the helper: it runs the preflight on
// ITS config, writes only on apply, and flags a refusal.
func TestZonedEditable(t *testing.T) {
	dir := t.TempDir()
	zf := filepath.Join(dir, "static.example.hosts")
	os.WriteFile(zf, []byte("$TTL 3600\n@ IN SOA ns1.example.com. h.example.com. 1 3600 600 2419200 300\n@ IN NS ns1.example.com.\n"), 0o640)
	list := filepath.Join(dir, "editable-zones")
	inv := &named.Inventory{Zones: []named.Zone{
		{Name: "static.example", Type: "master", Path: zf},
		{Name: "dyn.example", Type: "master", Dynamic: true, Path: zf},
	}}
	srv := &Server{
		Cfg: func() (*config.Config, error) { return &config.Config{}, nil },
		zoneMgr: func(*config.Config) *zonemgr.Manager {
			return &zonemgr.Manager{LockDir: filepath.Join(dir, "l"), EditableFile: list, HostPanel: func() string { return "" },
				Inv: func() (*named.Inventory, error) { return inv, nil }}
		},
	}
	sock := filepath.Join(dir, "zoned.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx, ln)

	resp, err := Call(sock, Request{Zone: "static.example", Action: "zone-enable"})
	if err != nil || !resp.Changed || resp.File != zf {
		t.Fatalf("preview: %+v %v", resp, err)
	}
	if _, err := os.Stat(list); !os.IsNotExist(err) {
		t.Fatal("preview wrote the list")
	}
	if _, err := Call(sock, Request{Zone: "static.example", Action: "zone-enable", Apply: true}); err != nil {
		t.Fatal(err)
	}
	if z, _ := zonemgr.ReadEditableFile(list); len(z) != 1 || z[0] != "static.example" {
		t.Fatalf("list: %v", z)
	}
	resp, err = Call(sock, Request{Zone: "dyn.example", Action: "zone-enable", Apply: true})
	if err == nil || resp == nil || !resp.Refused {
		t.Fatalf("a dynamic zone must be a flagged refusal: %+v %v", resp, err)
	}
	if _, err := Call(sock, Request{Zone: "static.example", Action: "zone-disable", Apply: true}); err != nil {
		t.Fatal(err)
	}
	if z, _ := zonemgr.ReadEditableFile(list); len(z) != 0 {
		t.Fatalf("after disable: %v", z)
	}
}

// zone-create with dynamic: the helper passes the flag on, and the key in
// the stanza is the helper's own (its config's tsig_name).
func TestZonedZoneCreateDynamic(t *testing.T) {
	dir := t.TempDir()
	nc, inc := filepath.Join(dir, "named.conf"), filepath.Join(dir, "goddns-zones.conf")
	os.WriteFile(nc, []byte("include \""+inc+"\";\n"), 0o644)
	os.MkdirAll(filepath.Join(dir, "z", "dynamic"), 0o770)
	inv := &named.Inventory{Zones: []named.Zone{{Name: "example.com", Type: "master", Path: "/x"}}}
	cfg := &config.Config{TSIGName: "helper-key."}
	srv := &Server{
		Cfg: func() (*config.Config, error) { return cfg, nil },
		zoneMgr: func(c *config.Config) *zonemgr.Manager {
			return &zonemgr.Manager{NamedConf: nc, Include: inc, ZoneDir: filepath.Join(dir, "z"), LockDir: filepath.Join(dir, "l"),
				DynamicKey: c.TSIGName, Inv: func() (*named.Inventory, error) { return inv, nil }, CheckZone: func(string, []byte) error { return nil },
				CheckConf: func() error { return nil }, Reconfig: func() error { return nil }, Verify: func(string) error { return nil }}
		},
	}
	resp := srv.process(Request{Action: "zone-create", Zone: "dyn.example.com", NS: []string{"ns1.example.com"}, Dynamic: true, Apply: true})
	if !resp.OK || !strings.Contains(resp.Stanza, "update-policy { grant helper-key. subdomain dyn.example.com. A AAAA; }") ||
		!strings.Contains(resp.File, filepath.Join("z", "dynamic")) {
		t.Fatalf("dynamic create: %+v", resp)
	}
	// without the flag: a plain static zone
	resp = srv.process(Request{Action: "zone-create", Zone: "static.example.com", NS: []string{"ns1.example.com"}, Apply: false})
	if !resp.OK || strings.Contains(resp.Stanza, "update-policy") {
		t.Fatalf("static: %+v", resp)
	}
}
