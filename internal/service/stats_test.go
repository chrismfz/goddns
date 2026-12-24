package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"github.com/chrismfz/goddns/internal/store"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chrismfz/goddns/internal/backup"
	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/insights"
	"github.com/chrismfz/goddns/internal/named"
)

func writeCert(t *testing.T, path string, notAfter time.Time) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.net"},
		DNSNames: []string{"*.example.net", "example.net"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestStats(t *testing.T) {
	s, st, _, _ := newSvc(t, "")
	dir := t.TempDir()
	cfg := s.cfg()
	cfg.DBPath = filepath.Join(dir, "goddns.db") // the backup status is read next to it: never /var/lib/goddns
	cfg.CertFile = filepath.Join(dir, "cert.pem")
	cfg.TLSMode = config.TLSFiles
	writeCert(t, cfg.CertFile, time.Now().Add(60*24*time.Hour))
	inv := &named.Inventory{Zones: []named.Zone{
		{Name: "example.com", Type: "master", Path: "/x/a"},
		{Name: "dyn.example.com", Type: "master", Path: "/x/b", Dynamic: true},
		{Name: ".", Type: "hint"}, {Name: "sec.example", Type: "slave"},
	}}
	s.Inv = func(*config.Config) (*named.Inventory, error) { return inv, nil }
	s.LiveSerial = func(_ *config.Config, z string) (uint32, bool) { return 7, z != "dyn.example.com" }

	r, _, _ := st.Add("home.example.com", "example.com", 60)
	st.MarkUpdated(r.ID, "192.0.2.1", store.Client{})
	st.SnapshotPut("example.com", 1, "a", 50)
	st.SnapshotPut("example.com", 2, "b", 50)
	st.AddTraffic("a.example.net", time.Now().UTC().Format("2006-01-02"), 30, 0, 0)

	if _, err := s.Stats(Actor{User: "ann", Role: RoleUser}, nil, nil); !IsForbidden(err) {
		t.Fatalf("user: %v", err)
	}
	cards, cerr := s.ZoneCards(who)
	x, err := s.Stats(who, cards, cerr)
	if err != nil {
		t.Fatal(err)
	}
	if x.Zones != 2 || x.Static != 1 || x.Dynamic != 1 {
		t.Errorf("zones: %+v", x)
	}
	if len(x.DDNSChanges.Days) != statsDays || x.DDNSChanges.Total != 1 || x.ZoneChanges.Total != 1 || x.Requests.Total != 30 || x.Requests.Max != 30 {
		t.Errorf("series: %+v %+v %+v", x.DDNSChanges, x.ZoneChanges, x.Requests)
	}
	if len(x.TopHosts) != 1 || x.TopHosts[0].Requests != 30 {
		t.Errorf("top hosts: %+v", x.TopHosts)
	}
	if x.CertDays < 58 || x.CertDays > 60 || !strings.Contains(x.CertNames, "*.example.net") {
		t.Errorf("cert: %d %q", x.CertDays, x.CertNames)
	}
	got := map[string]Check{}
	for _, c := range x.Health {
		got[c.Title] = c
	}
	if c := got["named"]; c.State != "err" || !strings.Contains(c.Detail, "1 of 2 zones: dyn.example.com") {
		t.Errorf("named: %+v", x.Health)
	}
	if c := got["Backup"]; c.State != "warn" || !strings.Contains(c.Detail, "no scheduled backup") {
		t.Errorf("backup: %+v", x.Health)
	}
	if c := got["goddns-zoned"]; c.State != "info" {
		t.Errorf("zoned: %+v", x.Health)
	}
	if c := got["Certificate"]; c.State != "ok" {
		t.Errorf("cert check: %+v", x.Health)
	}
	y, _ := s.Stats(who, nil, errors.New("named.conf:3: unknown option"))
	if y.Health[0].State != "err" || !strings.Contains(y.Health[0].Detail, "unknown option") || y.Zones != 0 {
		t.Errorf("unreadable BIND config: %+v", y.Health)
	}
}

func TestBackupCheck(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	backup.WriteStatus(dir, backup.Status{Time: now.Add(-2 * time.Hour), OK: true, Files: 77})
	if _, c := backupCheck(dir, now); c.State != "ok" || !strings.Contains(c.Detail, "77 files, verified") {
		t.Errorf("good: %+v", c)
	}
	if _, c := backupCheck(dir, now.Add(48*time.Hour)); c.State != "warn" || c.Title != "Backup is late" {
		t.Errorf("late: %+v", c)
	}
	backup.WriteStatus(dir, backup.Status{Time: now, Error: "dest: no space left on device"})
	if b, c := backupCheck(dir, now); c.State != "err" || !strings.Contains(c.Detail, "no space") || b == nil {
		t.Errorf("failed: %+v", c)
	}
}

func TestCertCheck(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.pem")
	for days, want := range map[int]string{10: "warn", 3: "err", -2: "err", 90: "ok"} {
		writeCert(t, p, time.Now().Add(time.Duration(days)*24*time.Hour+time.Hour))
		if _, _, c := certCheck(p, time.Now()); c.State != want {
			t.Errorf("%d days: %+v", days, c)
		}
	}
	if d, _, c := certCheck(filepath.Join(t.TempDir(), "none.pem"), time.Now()); d != -1 || c.State != "warn" {
		t.Errorf("missing: %d %+v", d, c)
	}
}

func TestDaySeries(t *testing.T) {
	today := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	d := daySeries(map[string]int64{"2026-12-07": 3, "2026-12-01": 5, "2026-11-01": 9}, today, 7)
	if len(d.Days) != 7 || d.Days[0] != "2026-12-01" || d.Days[6] != "2026-12-07" || d.Count[0] != 5 || d.Count[6] != 3 || d.Total != 8 || d.Max != 5 {
		t.Fatalf("%+v", d)
	}
}

func TestAttention(t *testing.T) {
	cards := []ZoneCard{
		{Name: "two.example", Mail: MailSetup{MX: 1, SPF: true, SPFCount: 2, DMARC: true}},
		{Name: "many.example", Mail: MailSetup{MX: 1, SPF: true, SPFCount: 1, SPFLookups: 12, DMARC: true}},
		{Name: "nine.example", Mail: MailSetup{MX: 1, SPF: true, SPFCount: 1, SPFLookups: 9}},
		{Name: "bare.example", Mail: MailSetup{MX: 2, DMARC: true}},
		{Name: "fine.example", Mail: MailSetup{MX: 1, SPF: true, SPFCount: 1, SPFLookups: 2, DMARC: true}},
		{Name: "web.example"}, // no mail at all: nothing to say
		{Name: "org.example", Mail: MailSetup{SPF: true, SPFCount: 1, DMARC: true}},
		{Name: "mail.org.example", Mail: MailSetup{MX: 1, SPF: true, SPFCount: 1}}, // inherits org.example's DMARC
	}
	var lines []string
	for _, c := range Attention(cards, []string{"cam.example.org."}, nil) {
		lines = append(lines, c.State+" "+c.Title)
	}
	want := []string{
		"err two.example has 2 SPF records",
		"err many.example SPF needs 12 DNS lookups",
		"warn nine.example SPF uses 9 of 10 lookups",
		"warn nine.example has no DMARC record",
		"warn bare.example receives mail but has no SPF",
		"warn cam.example.org. hasn't called in over a week",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s", strings.Join(lines, "\n"))
	}
}

// With an automatic Insights result, a zone's problems come from it, in
// place of the snapshot's mail checks.
func TestAttentionInsights(t *testing.T) {
	cards := []ZoneCard{
		{Name: "a.example", Mail: MailSetup{MX: 1}}, // no SPF/DMARC by the snapshot
		{Name: "b.example", Mail: MailSetup{MX: 1}},
	}
	probs := map[string][]insights.Check{
		"a.example": {{State: insights.Err, Title: "NS at the zone vs the parent", Detail: "the parent lists ns3", Fix: "add NS ns3"}},
	}
	var got []string
	for _, c := range Attention(cards, nil, probs) {
		got = append(got, c.State+" "+c.Title+" | "+c.Href)
	}
	want := []string{
		"err a.example: NS at the zone vs the parent | /insights?d=a.example",
		"warn b.example receives mail but has no SPF | /zone?name=b.example&t=mail",
		"warn b.example has no DMARC record | /zone?name=b.example&t=mail",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s", strings.Join(got, "\n"))
	}
	if cs := Attention(cards[:1], nil, map[string][]insights.Check{"a.example": nil}); len(cs) != 0 {
		t.Fatalf("a clean Insights result: %+v", cs)
	}
}
