package tlsmgr

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
)

// writeCert generates a self-signed cert for the given SANs and validity
// window, writes cert.pem/key.pem into a temp dir, and returns their paths.
func writeCert(t *testing.T, notBefore, notAfter time.Time, sans ...string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: sans[0]},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     sans,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

// fakeACME is a stand-in cert source: it records calls and returns a sentinel
// cert (or an error) without touching a real CA.
type fakeACME struct {
	calls []string
	fail  bool
	cert  *tls.Certificate
}

func (f *fakeACME) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.calls = append(f.calls, hello.ServerName)
	if f.fail {
		return nil, errors.New("acme boom")
	}
	return f.cert, nil
}

func hello(name string) *tls.ClientHelloInfo { return &tls.ClientHelloInfo{ServerName: name} }

func newFilesFor(t *testing.T, notBefore, notAfter time.Time, sans ...string) *Files {
	t.Helper()
	c, k := writeCert(t, notBefore, notAfter, sans...)
	f, err := NewFiles(c, k)
	if err != nil {
		t.Fatalf("NewFiles: %v", err)
	}
	return f
}

func TestHybridFileCoversName(t *testing.T) {
	now := time.Now()
	f := newFilesFor(t, now.Add(-time.Hour), now.Add(time.Hour), "*.internal.myip.gr", "internal.myip.gr")
	fa := &fakeACME{cert: &tls.Certificate{}}
	h := NewHybrid(f)
	h.SetACME(fa)
	h.SetAllowed([]string{"ha.internal.myip.gr"})

	// a wildcard-covered name is served from the file; ACME is never consulted
	cert, err := h.GetCertificate(hello("ha.internal.myip.gr"))
	if err != nil || cert != f.cert {
		t.Fatalf("expected the file cert, got cert=%p err=%v", cert, err)
	}
	if len(fa.calls) != 0 {
		t.Fatalf("ACME must not be called when the file covers the name: %v", fa.calls)
	}
}

func TestHybridFallsBackToACME(t *testing.T) {
	now := time.Now()
	f := newFilesFor(t, now.Add(-time.Hour), now.Add(time.Hour), "internal.myip.gr")
	acmeCert := &tls.Certificate{}
	fa := &fakeACME{cert: acmeCert}
	h := NewHybrid(f)
	h.SetACME(fa)
	h.SetAllowed([]string{"sub.tou-filou.com"})

	// a name the file does NOT cover, but which IS on the allowlist -> ACME
	cert, err := h.GetCertificate(hello("sub.tou-filou.com"))
	if err != nil || cert != acmeCert {
		t.Fatalf("expected the ACME cert, got cert=%p err=%v", cert, err)
	}
	if len(fa.calls) != 1 || fa.calls[0] != "sub.tou-filou.com" {
		t.Fatalf("ACME should have been asked once for the name: %v", fa.calls)
	}
}

func TestHybridOffListNeverHitsACME(t *testing.T) {
	now := time.Now()
	f := newFilesFor(t, now.Add(-time.Hour), now.Add(time.Hour), "internal.myip.gr")
	fa := &fakeACME{cert: &tls.Certificate{}}
	h := NewHybrid(f)
	h.SetACME(fa)
	h.SetAllowed([]string{"known.myip.gr"}) // attacker SNI is NOT here

	// an uncovered, off-allowlist SNI must NOT trigger an ACME order (rate-limit
	// guard); it falls through to the file cert as a last resort.
	cert, err := h.GetCertificate(hello("evil-random-scan.example"))
	if err != nil || cert != f.cert {
		t.Fatalf("off-list name should last-resort to the file cert, got cert=%p err=%v", cert, err)
	}
	if len(fa.calls) != 0 {
		t.Fatalf("an off-allowlist name must never reach ACME: %v", fa.calls)
	}
	if h.Decide("evil-random-scan.example") == nil {
		t.Fatal("Decide must refuse an off-allowlist name")
	}
	if h.Decide("known.myip.gr") != nil {
		t.Fatal("Decide must allow an on-allowlist name")
	}
}

func TestHybridExpiredFileFallsBack(t *testing.T) {
	now := time.Now()
	// file cert covers the name but is EXPIRED -> not served; ACME picks it up
	f := newFilesFor(t, now.Add(-48*time.Hour), now.Add(-24*time.Hour), "sdns.myip.gr")
	acmeCert := &tls.Certificate{}
	fa := &fakeACME{cert: acmeCert}
	h := NewHybrid(f)
	h.SetACME(fa)
	h.SetAllowed([]string{"sdns.myip.gr"})

	if c := f.matching("sdns.myip.gr", now); c != nil {
		t.Fatal("an expired file cert must not match")
	}
	cert, err := h.GetCertificate(hello("sdns.myip.gr"))
	if err != nil || cert != acmeCert {
		t.Fatalf("expired file should fall back to ACME, got cert=%p err=%v", cert, err)
	}
}

func TestHybridACMEErrorLastResortsToFile(t *testing.T) {
	now := time.Now()
	f := newFilesFor(t, now.Add(-time.Hour), now.Add(time.Hour), "internal.myip.gr")
	fa := &fakeACME{fail: true}
	h := NewHybrid(f)
	h.SetACME(fa)
	h.SetAllowed([]string{"sub.tou-filou.com"})

	// allowed name, but ACME issuance fails -> serve the (mismatched) file cert
	// rather than abort the handshake
	cert, err := h.GetCertificate(hello("sub.tou-filou.com"))
	if err != nil || cert != f.cert {
		t.Fatalf("ACME failure should last-resort to the file cert, got cert=%p err=%v", cert, err)
	}
	if len(fa.calls) != 1 {
		t.Fatalf("ACME should have been attempted once: %v", fa.calls)
	}
}

func TestHybridNoFileBaseUsesACME(t *testing.T) {
	acmeCert := &tls.Certificate{}
	fa := &fakeACME{cert: acmeCert}
	h := NewHybrid(nil) // file pair failed to load
	h.SetACME(fa)
	h.SetAllowed([]string{"sdns.myip.gr"})

	cert, err := h.GetCertificate(hello("sdns.myip.gr"))
	if err != nil || cert != acmeCert {
		t.Fatalf("with no file base, an allowed name should come from ACME, got cert=%p err=%v", cert, err)
	}
}

func TestHybridEmptySNI(t *testing.T) {
	now := time.Now()
	f := newFilesFor(t, now.Add(-time.Hour), now.Add(time.Hour), "internal.myip.gr")
	fa := &fakeACME{cert: &tls.Certificate{}}
	h := NewHybrid(f)
	h.SetACME(fa)
	h.SetAllowed([]string{"internal.myip.gr"})

	// no SNI (bare IP client): never matches a name, never issues, last-resorts
	// to the file cert
	cert, err := h.GetCertificate(hello(""))
	if err != nil || cert != f.cert {
		t.Fatalf("empty SNI should last-resort to the file cert, got cert=%p err=%v", cert, err)
	}
	if len(fa.calls) != 0 {
		t.Fatalf("empty SNI must not reach ACME: %v", fa.calls)
	}
}

func TestHybridAllowlistNormalisation(t *testing.T) {
	h := NewHybrid(nil)
	h.SetAllowed([]string{"Foo.MyIP.gr.", "  bar.myip.gr  "})
	if !h.allowed("foo.myip.gr") || !h.allowed("BAR.MYIP.GR.") {
		t.Fatal("allowlist lookups should be case/trailing-dot/space insensitive")
	}
	if h.allowed("baz.myip.gr") {
		t.Fatal("unexpected name allowed")
	}
}

// A TLS-ALPN-01 validation hello (only "acme-tls/1") goes to ACME for a
// listed name even when the file cert covers it, and is refused off-list.
func TestHybridTLSALPNChallenge(t *testing.T) {
	now := time.Now()
	f := newFilesFor(t, now.Add(-time.Hour), now.Add(time.Hour), "*.myip.gr")
	fa := &fakeACME{cert: &tls.Certificate{}}
	h := NewHybrid(f)
	h.SetACME(fa)
	h.SetAllowed([]string{"parked.example.net", "x.myip.gr"})
	chal := func(n string) *tls.ClientHelloInfo {
		return &tls.ClientHelloInfo{ServerName: n, SupportedProtos: []string{ACMETLS1}}
	}
	for _, n := range []string{"parked.example.net", "x.myip.gr"} {
		if c, err := h.GetCertificate(chal(n)); err != nil || c != fa.cert {
			t.Errorf("%s: %v", n, err)
		}
	}
	if _, err := h.GetCertificate(chal("other.example.net")); err == nil {
		t.Error("off-list challenge answered")
	}
	if len(fa.calls) != 2 {
		t.Errorf("acme calls %v", fa.calls)
	}
	// a browser offering acme-tls/1 among others is a normal hello
	if c, _ := h.GetCertificate(&tls.ClientHelloInfo{ServerName: "x.myip.gr", SupportedProtos: []string{"h2", ACMETLS1}}); c == fa.cert {
		t.Error("normal hello treated as a challenge")
	}
}

func TestHybridFileCoversAndStatus(t *testing.T) {
	now := time.Now()
	f := newFilesFor(t, now.Add(-48*time.Hour), now.Add(-time.Hour), "*.myip.gr") // expired
	h := NewHybrid(f)
	h.SetACME(&fakeACME{})
	h.SetAllowed([]string{"a.myip.gr", "parked.example.net"})
	if !h.FileCovers("A.myip.gr.") || h.FileCovers("parked.example.net") || h.FileCovers("a.b.myip.gr") {
		t.Error("FileCovers")
	}
	// expired file, fake ACME without status: no source, listed
	if st := h.Status("a.myip.gr"); st.Source != "" || !st.Listed {
		t.Errorf("%+v", st)
	}
	if st := h.Status("nope.example.net"); st.Listed {
		t.Errorf("%+v", st)
	}
	g := NewHybrid(newFilesFor(t, now.Add(-time.Hour), now.Add(time.Hour), "*.myip.gr"))
	if st := g.Status("a.myip.gr"); st.Source != "file" || st.NotAfter.IsZero() {
		t.Errorf("%+v", st)
	}
}

// Each name reaches exactly one issuer: the gate refuses the other's names
// before any order is placed.
func TestGatedIssuerAndChallenge(t *testing.T) {
	ours := func(n string) bool { return n == "x.myip.gr" }
	dns := gatedIssuer{ACMEIssuer: &certmagic.ACMEIssuer{}, accept: ours, what: "DNS-01"}
	alpn := gatedIssuer{ACMEIssuer: &certmagic.ACMEIssuer{}, accept: func(n string) bool { return !ours(n) }, what: "TLS-ALPN-01"}
	if err := dns.PreCheck(context.Background(), []string{"parked.example.net"}, false); err == nil {
		t.Error("DNS-01 took a foreign name")
	}
	if err := alpn.PreCheck(context.Background(), []string{"x.myip.gr"}, false); err == nil {
		t.Error("TLS-ALPN-01 took our name")
	}
	a := &ACME{useDNS01: ours}
	if a.Challenge("x.myip.gr") != "DNS-01" || a.Challenge("parked.example.net") != "TLS-ALPN-01" {
		t.Error("Challenge")
	}
	if (&ACME{}).Challenge("parked.example.net") != "DNS-01" {
		t.Error("no split: DNS-01 for all")
	}
}

// A failed issuance backs the name off (file cert meanwhile), doubling, and a
// success clears it.
func TestHybridIssuanceBackoff(t *testing.T) {
	now := time.Now()
	fa := &fakeACME{fail: true}
	h := NewHybrid(newFilesFor(t, now.Add(-time.Hour), now.Add(time.Hour), "*.myip.gr"))
	h.SetACME(fa)
	h.SetAllowed([]string{"parked.example.net"})
	clock := now
	h.now = func() time.Time { return clock }
	try := func() { _, _ = h.GetCertificate(hello("parked.example.net")) }

	try()
	try() // within the backoff: no new attempt
	if len(fa.calls) != 1 {
		t.Fatalf("calls %v", fa.calls)
	}
	clock = clock.Add(backoffFirst + time.Second)
	try()
	if len(fa.calls) != 2 {
		t.Fatalf("after backoff: %v", fa.calls)
	}
	clock = clock.Add(backoffFirst + time.Second) // the second wait is 2x
	try()
	if len(fa.calls) != 2 {
		t.Fatalf("doubling: %v", fa.calls)
	}
	clock = clock.Add(backoffFirst)
	fa.fail, fa.cert = false, &tls.Certificate{}
	try()
	if len(fa.calls) != 3 || h.inBackoff("parked.example.net") {
		t.Fatalf("success: %v", fa.calls)
	}
	// TLS-ALPN challenge hellos are never held back by it
	h.noteResult("parked.example.net", false)
	if _, err := h.GetCertificate(&tls.ClientHelloInfo{ServerName: "parked.example.net", SupportedProtos: []string{ACMETLS1}}); err != nil {
		t.Fatal(err)
	}
}

// Degraded hybrid (no file cert): a backed-off listed name gets no second
// order in the same handshake nor during the backoff; a reload clears it and
// Status reports when the retry is.
func TestHybridBackoffWithoutFiles(t *testing.T) {
	fa := &fakeACME{fail: true}
	h := NewHybrid(nil)
	h.SetACME(fa)
	h.SetAllowed([]string{"parked.example.net"})
	if _, err := h.GetCertificate(hello("parked.example.net")); err == nil {
		t.Fatal("no error")
	}
	if len(fa.calls) != 1 {
		t.Fatalf("one handshake, calls %v", fa.calls)
	}
	_, _ = h.GetCertificate(hello("parked.example.net"))
	if len(fa.calls) != 1 {
		t.Fatalf("in backoff, calls %v", fa.calls)
	}
	if st := h.Status("parked.example.net"); st.RetryAt.IsZero() {
		t.Errorf("no RetryAt: %+v", st)
	}
	// an off-list name still goes to certmagic (its gate refuses orders)
	_, _ = h.GetCertificate(hello("other.example.net"))
	if len(fa.calls) != 2 {
		t.Fatalf("off-list, calls %v", fa.calls)
	}
	h.SetAllowed([]string{"parked.example.net"}) // a reload
	if st := h.Status("parked.example.net"); !st.RetryAt.IsZero() {
		t.Errorf("reload kept the backoff: %+v", st)
	}
	_, _ = h.GetCertificate(hello("parked.example.net"))
	if len(fa.calls) != 3 {
		t.Fatalf("after reload, calls %v", fa.calls)
	}
}

// statusACME is a fake ACME source that can report a held certificate.
type statusACME struct {
	fakeACME
	expiry time.Time
}

func (s *statusACME) Challenge(string) string { return "TLS-ALPN-01" }
func (s *statusACME) Expiry(string) (time.Time, bool) {
	return s.expiry, !s.expiry.IsZero()
}
func (s *statusACME) Holds(string) bool { return time.Now().Before(s.expiry) }

// In backoff, a certificate ACME already holds is still served (no order is
// placed for it); without one, ACME isn't asked.
func TestHybridBackoffServesHeldCert(t *testing.T) {
	now := time.Now()
	sa := &statusACME{fakeACME: fakeACME{cert: &tls.Certificate{}}}
	h := NewHybrid(newFilesFor(t, now.Add(-time.Hour), now.Add(time.Hour), "*.myip.gr"))
	h.SetACME(sa)
	h.SetAllowed([]string{"parked.example.net"})
	h.noteResult("parked.example.net", false)
	if c, _ := h.GetCertificate(hello("parked.example.net")); c == sa.cert || len(sa.calls) != 0 {
		t.Fatalf("in backoff without a cert: asked ACME %v", sa.calls)
	}
	sa.expiry = now.Add(80 * 24 * time.Hour) // the order finished after the handshake gave up
	if c, _ := h.GetCertificate(hello("parked.example.net")); c != sa.cert {
		t.Fatal("held cert not served during backoff")
	}
	if h.inBackoff("parked.example.net") {
		t.Error("serving it didn't clear the backoff")
	}
}
