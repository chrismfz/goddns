package backup

import (
	"archive/tar"
	"compress/gzip"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// tree builds a small fake host under a temp dir.
func tree(t *testing.T) (root string) {
	t.Helper()
	root = t.TempDir()
	must := func(p, body string) {
		p = filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	must("etc/named.conf", "options { directory \"/var/named\"; };\n")
	must("etc/named/goddns-zones.conf", "// managed\n")
	must("var/named/example.com.hosts", "$TTL 300\n@ IN SOA ns1 h 1 1 1 1 1\n")
	must("var/named/dynamic/ddns.example.com.hosts", "zone\n")
	must("var/named/dynamic/ddns.example.com.hosts.jnl", "journal\n")
	must("etc/goddns/goddns.conf", "listen = \":8245\"\n")
	must("etc/goddns/proxy.d/a.conf", "[proxy.\"a\"]\n")
	os.Symlink("goddns.conf", filepath.Join(root, "etc/goddns/link.conf"))
	return root
}

// liveDB makes a WAL-mode SQLite database with rows still in the WAL.
func liveDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA wal_autocheckpoint=0; CREATE TABLE t(x TEXT)`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if _, err := db.Exec(`INSERT INTO t VALUES ('row')`); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func readTar(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeSymlink {
			out[h.Name] = "-> " + h.Linkname
			continue
		}
		if h.Typeflag == tar.TypeDir {
			out[h.Name] = "<dir>"
			continue
		}
		b, _ := io.ReadAll(tr)
		out[h.Name] = string(b)
	}
}

func TestRunWritesAVerifiedArchive(t *testing.T) {
	root := tree(t)
	dbPath := filepath.Join(root, "var/lib/goddns/goddns.db")
	os.MkdirAll(filepath.Dir(dbPath), 0o750)
	liveDB(t, dbPath) // open, rows in the WAL, as in production
	dest := filepath.Join(t.TempDir(), "out")

	res, err := Run(Options{
		Dest:     dest,
		Required: []string{filepath.Join(root, "etc/named.conf")},
		Optional: []string{
			filepath.Join(root, "etc/named"),
			filepath.Join(root, "var/named/example.com.hosts"),
			filepath.Join(root, "var/named/dynamic/ddns.example.com.hosts"),
			filepath.Join(root, "var/named/dynamic/ddns.example.com.hosts.jnl"),
			filepath.Join(root, "etc/goddns"),
			filepath.Join(root, "etc/not-there"),
		},
		DBs:     []string{dbPath, filepath.Join(root, "var/lib/goddns/auth.db")},
		Version: "test",
		Now:     func() time.Time { return time.Date(2026, 12, 6, 1, 2, 3, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(res.Path) != "goddns-20261206-010203.tar.gz" {
		t.Fatalf("name: %s", res.Path)
	}
	if fi, _ := os.Stat(res.Path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("archive mode %v (it holds secrets)", fi.Mode().Perm())
	}
	if len(res.Warnings) != 2 { // etc/not-there, auth.db absent
		t.Fatalf("warnings: %v", res.Warnings)
	}
	m, err := Verify(res.Path)
	if err != nil {
		t.Fatal(err)
	}
	files := readTar(t, res.Path)
	rel := func(p string) string { return strings.TrimPrefix(filepath.ToSlash(filepath.Join(root, p)), "/") }
	for _, p := range []string{"etc/named.conf", "etc/named/goddns-zones.conf", "var/named/example.com.hosts",
		"var/named/dynamic/ddns.example.com.hosts.jnl", "etc/goddns/goddns.conf", "etc/goddns/proxy.d/a.conf",
		"var/lib/goddns/goddns.db"} {
		if _, ok := files[rel(p)]; !ok {
			t.Errorf("missing %s", p)
		}
		if !slices.Contains(m.Files, rel(p)) {
			t.Errorf("%s not in the manifest", p)
		}
	}
	if files[rel("etc/goddns/link.conf")] != "-> goddns.conf" {
		t.Errorf("symlink stored as %q", files[rel("etc/goddns/link.conf")])
	}
	if !strings.Contains(files["MANIFEST"], "# goddns test") || !strings.Contains(files["MANIFEST"], "# warning") {
		t.Errorf("manifest header:\n%s", files["MANIFEST"])
	}

	// The SQLite copy is a complete, standalone database (the WAL rows are in).
	cp := filepath.Join(t.TempDir(), "restored.db")
	os.WriteFile(cp, []byte(files[rel("var/lib/goddns/goddns.db")]), 0o600)
	db, err := sql.Open("sqlite", "file:"+cp+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM t`).Scan(&n); err != nil || n != 50 {
		t.Fatalf("restored rows: %d %v", n, err)
	}
	if _, err := os.Stat(filepath.Join(dest, ".goddns-20261206-010203.tar.gz.tmp")); !os.IsNotExist(err) {
		t.Fatal("temp file left behind")
	}
}

func TestRunRequiredMissingFails(t *testing.T) {
	dest := t.TempDir()
	if _, err := Run(Options{Dest: dest, Required: []string{"/nonexistent/named.conf"}}); err == nil {
		t.Fatal("a missing required file must fail the backup")
	}
	if ents, _ := os.ReadDir(dest); len(ents) != 0 {
		t.Fatalf("a failed backup left files: %v", ents)
	}
}

func TestVerifyCatchesTampering(t *testing.T) {
	root := tree(t)
	res, err := Run(Options{Dest: t.TempDir(), Required: []string{filepath.Join(root, "etc/goddns")}})
	if err != nil {
		t.Fatal(err)
	}
	files := readTar(t, res.Path)
	// Rebuild the archive with one file changed but the same MANIFEST.
	bad := filepath.Join(t.TempDir(), "bad.tar.gz")
	f, _ := os.Create(bad)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if strings.HasPrefix(body, "-> ") {
			tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: strings.TrimPrefix(body, "-> ")})
			continue
		}
		if body == "<dir>" {
			tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: 0o755})
			continue
		}
		if strings.HasSuffix(name, "goddns.conf") {
			body = "listen = \":1\"\n"
		}
		tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Size: int64(len(body)), Mode: 0o600})
		io.WriteString(tw, body)
	}
	tw.Close()
	gz.Close()
	f.Close()
	if _, err := Verify(bad); err == nil || !strings.Contains(err.Error(), "doesn't match") {
		t.Fatalf("tampering not caught: %v", err)
	}
}

func TestPruneKeepsOnlyOurNewest(t *testing.T) {
	dest := t.TempDir()
	root := tree(t)
	for i, d := range []int{1, 2, 3, 4} {
		_ = i
		when := time.Date(2026, 12, d, 0, 30, 0, 0, time.UTC)
		if _, err := Run(Options{Dest: dest, Keep: 2, Required: []string{filepath.Join(root, "etc/named.conf")},
			Now: func() time.Time { return when }}); err != nil {
			t.Fatal(err)
		}
	}
	// Someone else's files in the same directory (Webmin's job) are never touched.
	other := filepath.Join(dest, "configs-26-12-01-00-00-01.tar.gz")
	os.WriteFile(other, []byte("x"), 0o600)
	res, err := Run(Options{Dest: dest, Keep: 2, Required: []string{filepath.Join(root, "etc/named.conf")},
		Now: func() time.Time { return time.Date(2026, 12, 5, 0, 30, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Pruned, []string{"goddns-20261203-003000.tar.gz"}) {
		t.Fatalf("pruned: %v", res.Pruned)
	}
	var names []string
	ents, _ := os.ReadDir(dest)
	for _, e := range ents {
		names = append(names, e.Name())
	}
	want := []string{"configs-26-12-01-00-00-01.tar.gz", "goddns-20261204-003000.tar.gz", "goddns-20261205-003000.tar.gz"}
	if !slices.Equal(names, want) {
		t.Fatalf("left: %v", names)
	}
}

// Owners, groups and full modes (setgid included) are kept, and directories
// are archived too, so `tar x` as root restores a working layout.
func TestOwnersModesAndDirs(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown")
	}
	root := tree(t)
	conf := filepath.Join(root, "etc/goddns")
	os.Chown(filepath.Join(conf, "goddns.conf"), 0, 98)
	os.Chmod(filepath.Join(conf, "goddns.conf"), 0o640)
	pd := filepath.Join(conf, "proxy.d")
	os.Chown(pd, 0, 98)
	os.Chmod(pd, 0o2770|os.ModeSetgid)
	res, err := Run(Options{Dest: t.TempDir(), Required: []string{conf}})
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(res.Path)
	defer f.Close()
	gz, _ := gzip.NewReader(f)
	tr := tar.NewReader(gz)
	hdrs := map[string]*tar.Header{}
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		hdrs[h.Name] = h
	}
	rel := strings.TrimPrefix(filepath.ToSlash(conf), "/")
	h := hdrs[rel+"/goddns.conf"]
	if h == nil || h.Gid != 98 || h.Mode&0o777 != 0o640 {
		t.Fatalf("file header: %+v", h)
	}
	d := hdrs[rel+"/proxy.d/"]
	if d == nil || d.Typeflag != tar.TypeDir || d.Gid != 98 || d.Mode&0o7777 != 0o2770 {
		t.Fatalf("dir header: %+v", d)
	}
}

// A path that covers a database's directory doesn't add the live file (or
// its -wal/-shm) next to the consistent copy: the archive still verifies.
func TestDBInsideAnExtraDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	os.MkdirAll(dir, 0o750)
	db := filepath.Join(dir, "goddns.db")
	liveDB(t, db)
	os.WriteFile(filepath.Join(dir, "mfa.key"), []byte("k"), 0o600)
	res, err := Run(Options{Dest: t.TempDir(), Optional: []string{dir}, DBs: []string{db}})
	if err != nil {
		t.Fatal(err)
	}
	m, err := Verify(res.Path)
	if err != nil {
		t.Fatal(err)
	}
	name := strings.TrimPrefix(filepath.ToSlash(db), "/")
	n := 0
	for _, f := range m.Files {
		if strings.HasPrefix(f, name) {
			n++
			if f != name {
				t.Errorf("live database file archived: %s", f)
			}
		}
	}
	if n != 1 {
		t.Fatalf("database entries: %d", n)
	}
}

// Two runs in the same second: the second fails, the first archive stays.
func TestSameSecondNeverReplaces(t *testing.T) {
	root := tree(t)
	dest := t.TempDir()
	when := func() time.Time { return time.Date(2026, 12, 6, 0, 30, 0, 0, time.UTC) }
	o := Options{Dest: dest, Required: []string{filepath.Join(root, "etc/named.conf")}, Now: when}
	first, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(first.Path)
	if _, err := Run(o); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second run: %v", err)
	}
	after, _ := os.ReadFile(first.Path)
	if string(before) != string(after) {
		t.Fatal("the first archive was replaced")
	}
}

// Planning warnings (named.conf didn't parse) reach the MANIFEST.
func TestPlanWarningsInManifest(t *testing.T) {
	root := tree(t)
	res, err := Run(Options{Dest: t.TempDir(), Required: []string{filepath.Join(root, "etc/named.conf")},
		Warnings: []string{"named-checkconf: syntax error"}})
	if err != nil {
		t.Fatal(err)
	}
	m, _ := Verify(res.Path)
	if !slices.Contains(m.Warnings, "named-checkconf: syntax error") {
		t.Fatalf("manifest warnings: %v", m.Warnings)
	}
}
