package config

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "goddns.conf")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaultsAndFiles(t *testing.T) {
	p := write(t, `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8245" {
		t.Fatalf("default listen: %q", c.Listen)
	}
	if c.TLSMode != TLSFiles || c.DNSServer != "127.0.0.1:53" || c.ReloadInterval != 20 {
		t.Fatalf("defaults: %+v", c)
	}
	if c.TSIGName != "ddns-update." {
		t.Fatalf("tsig name not canonicalised: %q", c.TSIGName)
	}
	// ACME key falls back to main key
	if c.ACMETSIGName != "ddns-update." || c.ACMETSIGAlgo != "hmac-sha256" {
		t.Fatalf("acme tsig fallback: %q %q", c.ACMETSIGName, c.ACMETSIGAlgo)
	}
}

func TestFilesModeRequiresCert(t *testing.T) {
	if _, err := Load(write(t, `tls_mode = "files"`)); err == nil {
		t.Fatal("files mode without cert accepted")
	}
}

func TestACMEModeRequiresDomain(t *testing.T) {
	if _, err := Load(write(t, `tls_mode = "acme"`)); err == nil {
		t.Fatal("acme mode without domain accepted")
	}
	c, err := Load(write(t, `
tls_mode    = "acme"
acme_domain = "sdns.myip.gr"
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.ACMEStorage != "/var/lib/goddns/acme" {
		t.Fatalf("acme storage default: %q", c.ACMEStorage)
	}
}

func TestBadTLSMode(t *testing.T) {
	if _, err := Load(write(t, `tls_mode = "bogus"`)); err == nil {
		t.Fatal("bogus tls_mode accepted")
	}
}

func TestHybridModeRequiresCert(t *testing.T) {
	// hybrid needs the static base (cert_file/key_file); ACME is the fallback
	if _, err := Load(write(t, `tls_mode = "hybrid"`)); err == nil {
		t.Fatal("hybrid mode without cert_file/key_file accepted")
	}
	c, err := Load(write(t, `
tls_mode  = "hybrid"
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.TLSMode != TLSHybrid {
		t.Fatalf("tls_mode = %q, want hybrid", c.TLSMode)
	}
}

func TestEnvOverride(t *testing.T) {
	t.Setenv("GODDNS_TSIG_SECRET", "from-env")
	c, err := Load(write(t, `
cert_file   = "/tmp/c.pem"
key_file    = "/tmp/k.pem"
tsig_secret = "from-file"
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.TSIGSecret != "from-env" {
		t.Fatalf("env override: %q", c.TSIGSecret)
	}
	if c.ACMETSIGSecret != "from-env" {
		t.Fatalf("acme secret fallback: %q", c.ACMETSIGSecret)
	}
}

func TestTrustedProxies(t *testing.T) {
	c, err := Load(write(t, `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
trusted_proxies = ["127.0.0.1/32", "10.0.0.0/8"]
`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsTrusted(net.ParseIP("127.0.0.1")) || !c.IsTrusted(net.ParseIP("10.1.2.3")) {
		t.Fatal("trusted ip not matched")
	}
	if c.IsTrusted(net.ParseIP("8.8.8.8")) {
		t.Fatal("untrusted ip matched")
	}
	if _, err := Load(write(t, `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
trusted_proxies = ["not-a-cidr"]
`)); err == nil {
		t.Fatal("invalid cidr accepted")
	}
}

func TestMissingFileUsesDefaultsButFailsValidation(t *testing.T) {
	// Default tls_mode is "files" with no cert paths -> must error loudly
	// rather than start without TLS material.
	if _, err := Load(filepath.Join(t.TempDir(), "absent.conf")); err == nil {
		t.Fatal("missing config with files defaults accepted")
	}
}

func TestNeedsRestart(t *testing.T) {
	base := func() string {
		return `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
`
	}
	a, err := Load(write(t, base()))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Load(write(t, base()+`listen = ":443"`))
	if err != nil {
		t.Fatal(err)
	}
	if f := b.NeedsRestart(a); len(f) != 1 || f[0] != "listen" {
		t.Fatalf("needs restart: %v", f)
	}
	c2, _ := Load(write(t, base()+`tsig_name = "other-key"`))
	if f := c2.NeedsRestart(a); len(f) != 0 {
		t.Fatalf("tsig change should hot-reload, got %v", f)
	}
}

func TestProxyConfig(t *testing.T) {
	c, err := Load(write(t, `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
proxy_enabled = true

[proxy."Orion-IDRAC.internal.myip.gr."]
upstream   = "https://10.23.201.200"
allow      = ["84.54.49.0/24"]
rate_limit = 10
`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.ProxyEnabled || c.ProxyListen != ":443" {
		t.Fatalf("proxy defaults: %+v", c)
	}
	r, ok := c.Proxy["orion-idrac.internal.myip.gr"] // normalised key
	if !ok {
		t.Fatalf("host key not normalised: %v", c.ProxyHosts())
	}
	if r.Upstream != "https://10.23.201.200" || r.RateLimit != 10 || r.UpstreamVerify {
		t.Fatalf("rule: %+v", r)
	}

	if _, err := Load(write(t, `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
[proxy."a.x"]
upstream = "ftp://nope"
`)); err == nil {
		t.Fatal("bad upstream scheme accepted")
	}
	if _, err := Load(write(t, `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
[proxy."a.x"]
upstream = "https://10.0.0.1"
allow    = ["not-a-cidr"]
`)); err == nil {
		t.Fatal("bad allow cidr accepted")
	}
}

func TestProxyNeedsRestart(t *testing.T) {
	base := `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
`
	a, _ := Load(write(t, base))
	b, _ := Load(write(t, base+"proxy_enabled = true"))
	if f := b.NeedsRestart(a); len(f) == 0 {
		t.Fatal("enabling proxy should need restart")
	}
	// adding a host while enabled is hot
	c1, _ := Load(write(t, base+`
proxy_enabled = true
[proxy."a.x"]
upstream = "https://10.0.0.1"
`))
	c2, _ := Load(write(t, base+`
proxy_enabled = true
[proxy."a.x"]
upstream = "https://10.0.0.1"
[proxy."b.x"]
upstream = "https://10.0.0.2"
`))
	if f := c2.NeedsRestart(c1); len(f) != 0 {
		t.Fatalf("adding a proxy host should be hot: %v", f)
	}
}

func TestLogFile(t *testing.T) {
	c, err := Load(write(t, `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.LogFile != "" {
		t.Fatalf("log_file default should be empty (journald): %q", c.LogFile)
	}
	c, err = Load(write(t, `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
log_file  = "/var/log/goddns.log"
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.LogFile != "/var/log/goddns.log" {
		t.Fatalf("log_file: %q", c.LogFile)
	}
	// hot-swappable: must NOT appear in NeedsRestart
	a, _ := Load(write(t, "cert_file = \"/tmp/c.pem\"\nkey_file = \"/tmp/k.pem\"\n"))
	if f := c.NeedsRestart(a); len(f) != 0 {
		t.Fatalf("log_file change should be hot: %v", f)
	}
}

func TestAccessLog(t *testing.T) {
	c, err := Load(write(t, `
cert_file  = "/tmp/c.pem"
key_file   = "/tmp/k.pem"
access_log = "/var/log/goddns-access.log"
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.AccessLog != "/var/log/goddns-access.log" {
		t.Fatalf("access_log: %q", c.AccessLog)
	}
	a, _ := Load(write(t, "cert_file = \"/tmp/c.pem\"\nkey_file = \"/tmp/k.pem\"\n"))
	if a.AccessLog != "" {
		t.Fatalf("access_log default should be empty: %q", a.AccessLog)
	}
	if f := c.NeedsRestart(a); len(f) != 0 {
		t.Fatalf("access_log change should be hot: %v", f)
	}
}

func TestRejectsMisscopedKey(t *testing.T) {
	// The exact footgun: proxy_enabled placed AFTER [admin] becomes
	// admin.proxy_enabled and must now be a loud error, not silently ignored.
	_, err := Load(write(t, `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
[admin]
enabled = true
host    = "admin.x"
users   = ["a:$2a$10$abc"]
proxy_enabled = true
`))
	if err == nil {
		t.Fatal("misscoped proxy_enabled under [admin] should error")
	}
	if !strings.Contains(err.Error(), "proxy_enabled") {
		t.Fatalf("error should name the offending key: %v", err)
	}
	// A typo inside a proxy rule is caught too.
	if _, err := Load(write(t, `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
proxy_enabled = true
[proxy."a.x"]
upstream  = "https://10.0.0.1"
upstreamm = "typo"
`)); err == nil {
		t.Fatal("typo'd key inside a proxy rule should error")
	}
	// A correctly-ordered config still loads clean.
	if _, err := Load(write(t, `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
proxy_enabled = true
[admin]
enabled = true
host    = "admin.x"
users   = ["a:$2a$10$abc"]
[proxy."a.x"]
upstream = "https://10.0.0.1"
`)); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

// TestShippedExampleLoads guards against the shipped configs/goddns.conf
// ever drifting into a layout that strict decoding rejects (e.g. a
// top-level key accidentally placed below a [section]).
func TestShippedExampleLoads(t *testing.T) {
	if _, err := Load("../../configs/goddns.conf"); err != nil {
		t.Fatalf("shipped configs/goddns.conf does not load: %v", err)
	}
}

func mustWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestProxyFragments(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "goddns.conf")
	mustWrite(t, main, `
tls_mode = "files"
cert_file = "/x/c.pem"
key_file = "/x/k.pem"
[proxy."a.example"]
upstream = "https://10.0.0.1"
`)
	pd := filepath.Join(dir, "proxy.d")
	if err := os.MkdirAll(pd, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(pd, "b.conf"), `
[proxy."b.example"]
upstream = "http://10.0.0.2"
allow = ["10.0.0.0/8"]
`)

	c, err := Load(main)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, ok := c.Proxy["a.example"]; !ok {
		t.Error("base proxy host missing after merge")
	}
	if _, ok := c.Proxy["b.example"]; !ok {
		t.Error("fragment proxy host missing after merge")
	}

	// a host defined in both base and a fragment is rejected
	dup := filepath.Join(pd, "dup.conf")
	mustWrite(t, dup, "[proxy.\"a.example\"]\nupstream = \"http://10.0.0.9\"\n")
	if _, err := Load(main); err == nil || !strings.Contains(err.Error(), "already defined") {
		t.Errorf("expected duplicate-host error, got %v", err)
	}
	os.Remove(dup)

	// a fragment may contain only [proxy."..."] sections
	bad := filepath.Join(pd, "bad.conf")
	mustWrite(t, bad, "listen = \":9999\"\n")
	if _, err := Load(main); err == nil || !strings.Contains(err.Error(), "only [proxy") {
		t.Errorf("expected fragment-scope error, got %v", err)
	}
}

func TestTSIGKeysFile(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "tsig.keys")
	mustWrite(t, kf, `key "ddns-update" { algorithm hmac-sha256; secret "ZmFrZXNlY3JldGZha2VzZWNyZXRmYWtlc2VjMDA="; };`)
	main := filepath.Join(dir, "goddns.conf")
	body := "tls_mode=\"files\"\ncert_file=\"/x/c.pem\"\nkey_file=\"/x/k.pem\"\ntsig_name=\"ddns-update\"\ntsig_keys_file=\"" + kf + "\"\n"
	mustWrite(t, main, body)

	c, err := Load(main)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if c.TSIGSecret != "ZmFrZXNlY3JldGZha2VzZWNyZXRmYWtlc2VjMDA=" {
		t.Errorf("secret not sourced from key file: %q", c.TSIGSecret)
	}
	if len(c.TSIGKeys()) != 1 {
		t.Errorf("keyring not loaded: %v", c.TSIGKeys())
	}

	// tsig_name absent from the file -> a clear error
	bad := "tls_mode=\"files\"\ncert_file=\"/x/c.pem\"\nkey_file=\"/x/k.pem\"\ntsig_name=\"missing\"\ntsig_keys_file=\"" + kf + "\"\n"
	mustWrite(t, main, bad)
	if _, err := Load(main); err == nil || !strings.Contains(err.Error(), "no key") {
		t.Errorf("expected 'no key' error, got %v", err)
	}
}

func TestConsolePortsParseAndAggregate(t *testing.T) {
	c, err := Load(write(t, `
tls_mode = "files"
cert_file = "/x/c.pem"
key_file  = "/x/k.pem"
proxy_enabled = true
proxy_listen  = ":443"

[proxy."idrac.myip.gr"]
upstream = "https://10.0.0.5"
console_ports = [5900]

[proxy."ilo.myip.gr"]
upstream = "https://10.0.0.6"
console_ports = [17990, 5900]
`))
	if err != nil {
		t.Fatal(err)
	}
	// distinct + sorted across hosts
	got := c.ConsolePorts()
	if len(got) != 2 || got[0] != 5900 || got[1] != 17990 {
		t.Fatalf("ConsolePorts() = %v, want [5900 17990]", got)
	}
}

func TestConsolePortRejectsCollisionAndRange(t *testing.T) {
	bad := func(ports string) {
		_, err := Load(write(t, `
tls_mode = "files"
cert_file = "/x/c.pem"
key_file  = "/x/k.pem"
proxy_enabled = true
proxy_listen  = ":443"

[proxy."idrac.myip.gr"]
upstream = "https://10.0.0.5"
console_ports = `+ports+`
`))
		if err == nil {
			t.Fatalf("console_ports = %s should have been rejected", ports)
		}
	}
	bad("[443]")   // collides with proxy_listen
	bad("[70000]") // out of range
	bad("[0]")     // out of range
}

func TestTLSNoneListenRules(t *testing.T) {
	base := "tls_mode = \"none\"\n"
	for _, c := range []struct {
		extra string
		ok    bool
	}{
		{`listen = "127.0.0.1:8245"`, true},
		{`listen = "[::1]:8245"`, true},
		{`listen = "localhost:8245"`, false}, // names are not trusted to be loopback
		{`listen = ""`, false},
		{`listen = "unix:/run/goddns-serve/goddns.sock"`, true},
		{`listen = ":8245"`, false},           // every interface: tokens in clear text
		{`listen = "84.54.49.3:8245"`, false}, // public address
		{`listen = "unix:relative.sock"`, false},
		{"listen = \"127.0.0.1:8245\"\nproxy_enabled = true", false}, // proxy/admin are TLS-only
	} {
		_, err := loadString(t, base+c.extra+"\n")
		if (err == nil) != c.ok {
			t.Errorf("%q: ok=%v, err=%v", c.extra, c.ok, err)
		}
	}
	// a unix socket needs tls_mode = "none"
	if _, err := loadString(t, "cert_file = \"/tmp/c\"\nkey_file = \"/tmp/k\"\nlisten = \"unix:/run/x.sock\"\n"); err == nil {
		t.Fatal("unix listen accepted with TLS")
	}
	c, err := loadString(t, base+`listen = "unix:/run/goddns-serve/goddns.sock"`+"\n")
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := c.UnixListen(); !ok || p != "/run/goddns-serve/goddns.sock" {
		t.Fatalf("UnixListen: %q %v", p, ok)
	}
}

func loadString(t *testing.T, body string) (*Config, error) {
	t.Helper()
	return Load(write(t, body))
}

func TestIgnoredTLSSettings(t *testing.T) {
	c, err := loadString(t, "tls_mode = \"none\"\nlisten = \"127.0.0.1:8245\"\ncert_file = \"/x\"\nkey_file = \"/y\"\nacme_domain = \"a.example\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.IgnoredTLSSettings(), ","); got != "cert_file/key_file,acme_domain" {
		t.Fatalf("ignored: %q", got)
	}
}

func TestZoneHostmasterValidated(t *testing.T) {
	base := "cert_file = \"/tmp/c\"\nkey_file = \"/tmp/k\"\n"
	c, err := loadString(t, base+"zone_hostmaster = \"Admin@MyIP.gr\"\n")
	if err != nil || c.ZoneHostmaster != "admin.myip.gr" {
		t.Fatalf("normalized: %q %v", c.ZoneHostmaster, err)
	}
	if _, err := loadString(t, base+"zone_hostmaster = \"admin myip.gr\"\n"); err == nil {
		t.Fatal("bad hostmaster accepted at load")
	}
}

func TestAdminHostDefaultsToPublicHost(t *testing.T) {
	base := "cert_file = \"/tmp/c.pem\"\nkey_file = \"/tmp/k.pem\"\nproxy_enabled = true\n"
	c, err := loadString(t, base+"public_host = \"DNS.Example.com.\"\n[admin]\nenabled = true\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Admin.Host != "dns.example.com" {
		t.Fatalf("admin host = %q, want public_host", c.Admin.Host)
	}
	// An explicit [admin] host still wins.
	c, err = loadString(t, base+"public_host = \"dns.example.com\"\n[admin]\nenabled = true\nhost = \"admin.example.com\"\n")
	if err != nil || c.Admin.Host != "admin.example.com" {
		t.Fatalf("explicit host: %q %v", c.Admin.Host, err)
	}
	// Neither set: a clear error naming both.
	if _, err := loadString(t, base+"[admin]\nenabled = true\n"); err == nil || !strings.Contains(err.Error(), "public_host") {
		t.Fatalf("want public_host error, got %v", err)
	}
	// public_host with a port is not a vhost name.
	if _, err := loadString(t, base+"public_host = \"dns.example.com:8245\"\n[admin]\nenabled = true\n"); err == nil {
		t.Fatal("public_host with a port should be rejected as the admin vhost")
	}
	// public_host colliding with a proxy rule names public_host.
	_, err = loadString(t, base+"public_host = \"dns.example.com\"\n[admin]\nenabled = true\n[proxy.\"dns.example.com\"]\nupstream = \"https://10.0.0.1\"\n")
	if err == nil || !strings.Contains(err.Error(), "public_host") {
		t.Fatalf("want collision error naming public_host, got %v", err)
	}
}

func TestAutoDefaults(t *testing.T) {
	certs := "cert_file = \"/tmp/c.pem\"\nkey_file = \"/tmp/k.pem\"\n"
	// Pure DDNS: no admin, no vhost -> no proxy, no :80, but the helper socket.
	c, err := loadString(t, certs)
	if err != nil {
		t.Fatal(err)
	}
	if c.ProxyEnabled || c.ProxyRedirectListen != "" || c.ZonedSocket != DefaultZonedSocket {
		t.Fatalf("pure DDNS: proxy=%v redirect=%q zoned=%q", c.ProxyEnabled, c.ProxyRedirectListen, c.ZonedSocket)
	}
	// The admin UI turns the proxy (and the :80 redirect) on by itself.
	c, err = loadString(t, certs+"public_host = \"dns.example.com\"\n[admin]\nenabled = true\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c.ProxyEnabled || c.ProxyListen != ":443" || c.ProxyRedirectListen != ":80" {
		t.Fatalf("admin: proxy=%v listen=%q redirect=%q", c.ProxyEnabled, c.ProxyListen, c.ProxyRedirectListen)
	}
	// So does a vhost.
	c, err = loadString(t, certs+"[proxy.\"nas.example.com\"]\nupstream = \"http://10.0.0.5\"\n")
	if err != nil || !c.ProxyEnabled {
		t.Fatalf("vhost: %v %v", c.ProxyEnabled, err)
	}
	// Explicit values always win, including false and "".
	c, err = loadString(t, certs+"proxy_enabled = false\nzoned_socket = \"\"\n[proxy.\"nas.example.com\"]\nupstream = \"http://10.0.0.5\"\n")
	if err != nil || c.ProxyEnabled || c.ZonedSocket != "" || c.ProxyRedirectListen != "" {
		t.Fatalf("explicit off: proxy=%v zoned=%q redirect=%q %v", c.ProxyEnabled, c.ZonedSocket, c.ProxyRedirectListen, err)
	}
	c, err = loadString(t, certs+"proxy_redirect_listen = \"\"\n[admin]\nenabled = true\nhost = \"admin.example.com\"\n")
	if err != nil || !c.ProxyEnabled || c.ProxyRedirectListen != "" {
		t.Fatalf("explicit no redirect: %v %q %v", c.ProxyEnabled, c.ProxyRedirectListen, err)
	}
	// A proxy on a non-standard port doesn't claim :80.
	c, err = loadString(t, certs+"proxy_listen = \":8443\"\n[admin]\nenabled = true\nhost = \"admin.example.com\"\n")
	if err != nil || c.ProxyRedirectListen != "" {
		t.Fatalf(":8443 redirect: %q %v", c.ProxyRedirectListen, err)
	}
	// tls_mode = "none" (behind another proxy) never auto-enables the proxy.
	c, err = loadString(t, "tls_mode = \"none\"\nlisten = \"127.0.0.1:8245\"\n[proxy.\"nas.example.com\"]\nupstream = \"http://10.0.0.5\"\n")
	if err != nil || c.ProxyEnabled {
		t.Fatalf("tls none: %v %v", c.ProxyEnabled, err)
	}
}

func TestDescribeRedactsAndMarksSource(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "goddns.conf")
	os.WriteFile(conf, []byte("cert_file = \"/tmp/c.pem\"\nkey_file = \"/tmp/k.pem\"\ntsig_secret = \"c2VjcmV0c2VjcmV0c2VjcmV0\"\n"+
		"public_host = \"dns.example.com\"\n[admin]\nenabled = true\nusers = [\"chris:$2a$10$abcdefghijklmnopqrstuv\"]\n"), 0o600)
	set, err := Describe(conf)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Setting{}
	var all strings.Builder
	for _, s := range set {
		got[s.Key] = s
		all.WriteString(s.Key + "=" + s.Value + "\n")
	}
	if strings.Contains(all.String(), "c2VjcmV0") || strings.Contains(all.String(), "$2a$") {
		t.Fatalf("a secret leaked:\n%s", all.String())
	}
	if s := got["tsig_secret"]; !s.InFile || s.Value != `"<redacted>"` {
		t.Fatalf("tsig_secret: %+v", s)
	}
	if s := got["admin.users"]; !s.InFile || s.Value != "[<1 redacted>]" {
		t.Fatalf("admin.users: %+v", s)
	}
	if s := got["listen"]; s.InFile || s.Value != `":8245"` {
		t.Fatalf("listen default: %+v", s)
	}
	if s := got["proxy_enabled"]; s.InFile || s.Value != "true" {
		t.Fatalf("proxy_enabled auto: %+v", s)
	}
	if s := got["admin.host"]; s.Value != `"dns.example.com"` {
		t.Fatalf("admin.host: %+v", s)
	}
}

func TestAdminHosts(t *testing.T) {
	base := "cert_file = \"/tmp/c.pem\"\nkey_file = \"/tmp/k.pem\"\npublic_host = \"dns.example.com\"\n"
	// host + extra hosts: the primary first, normalised, de-duplicated.
	c, err := loadString(t, base+"[admin]\nenabled = true\nhost = \"admin.example.com\"\nhosts = [\"DNS.example.com.\", \"admin.example.com\", \"ops.example.com\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Admin.Host != "admin.example.com" || strings.Join(c.Admin.Hosts, ",") != "admin.example.com,dns.example.com,ops.example.com" {
		t.Fatalf("hosts: %q %v", c.Admin.Host, c.Admin.Hosts)
	}
	for _, h := range []string{"ADMIN.example.com", "dns.example.com.", "ops.example.com"} {
		if !c.Admin.Serves(h) {
			t.Errorf("%s not served", h)
		}
	}
	if c.Admin.Serves("evil.example.com") || c.Admin.Serves("") {
		t.Error("serves a foreign name")
	}
	// hosts alone: the first is the primary. Neither: public_host, alone.
	if c, err = loadString(t, base+"[admin]\nenabled = true\nhosts = [\"ops.example.com\", \"dns.example.com\"]\n"); err != nil || c.Admin.Host != "ops.example.com" || len(c.Admin.Hosts) != 2 {
		t.Fatalf("hosts only: %q %v %v", c.Admin.Host, c.Admin.Hosts, err)
	}
	if c, err = loadString(t, base+"[admin]\nenabled = true\n"); err != nil || strings.Join(c.Admin.Hosts, ",") != "dns.example.com" {
		t.Fatalf("default: %v %v", c.Admin.Hosts, err)
	}
	// Each extra name is validated and may not collide with a proxy vhost.
	if _, err := loadString(t, base+"[admin]\nenabled = true\nhost = \"admin.example.com\"\nhosts = [\"bad host\"]\n"); err == nil || !strings.Contains(err.Error(), "hosts") {
		t.Fatalf("bad extra host: %v", err)
	}
	if _, err := loadString(t, base+"[admin]\nenabled = true\nhost = \"admin.example.com\"\nhosts = [\"nas.example.com\"]\n[proxy.\"nas.example.com\"]\nupstream = \"http://10.0.0.5\"\n"); err == nil || !strings.Contains(err.Error(), "proxy") {
		t.Fatalf("extra host colliding with a vhost: %v", err)
	}
	// Changing the names needs a restart (the router is built at start).
	a, _ := loadString(t, base+"[admin]\nenabled = true\nhost = \"admin.example.com\"\n")
	b, _ := loadString(t, base+"[admin]\nenabled = true\nhost = \"admin.example.com\"\nhosts = [\"dns.example.com\"]\n")
	if f := b.NeedsRestart(a); !strings.Contains(strings.Join(f, ","), "admin") {
		t.Fatalf("hosts change should need a restart: %v", f)
	}
}

// A disabled proxy rule is validated, then kept out of everything that serves
// (routes, console ports) and listed apart.
func TestProxyDisabled(t *testing.T) {
	base := `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
proxy_enabled = true

[proxy."ha.example.net"]
upstream = "http://10.0.0.20:8123"

[proxy."IDRAC.example.net."]
upstream      = "https://10.0.0.202"
console_ports = [5900]
disabled      = true
`
	c, err := loadString(t, base)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.ProxyHosts(), ","); got != "ha.example.net" {
		t.Errorf("served: %q", got)
	}
	if got := strings.Join(c.DisabledProxyHosts(), ","); got != "idrac.example.net" {
		t.Errorf("disabled: %q", got)
	}
	if len(c.ConsolePorts()) != 0 {
		t.Errorf("a disabled host's console port stays closed: %v", c.ConsolePorts())
	}
	if _, err := loadString(t, base+"\n[proxy.\"bad.example.net\"]\nupstream = \"ftp://x\"\ndisabled = true\n"); err == nil {
		t.Error("a broken disabled rule must still fail the load")
	}
	if _, err := loadString(t, base+"\n[admin]\nenabled = true\nhost = \"idrac.example.net\"\n"); err == nil {
		t.Error("the admin host may not share a name with a disabled proxy rule")
	}

	// a fragment named *.conf.disabled is disabled by its name alone
	conf := write(t, "cert_file = \"/tmp/c.pem\"\nkey_file = \"/tmp/k.pem\"\n")
	pd := filepath.Join(filepath.Dir(conf), "proxy.d")
	os.MkdirAll(pd, 0o755)
	os.WriteFile(filepath.Join(pd, "nas.example.net.conf.disabled"), []byte("[proxy.\"nas.example.net\"]\nupstream = \"http://10.0.0.40\"\n"), 0o640)
	os.WriteFile(filepath.Join(pd, "ha.example.net.conf"), []byte("[proxy.\"ha.example.net\"]\nupstream = \"http://10.0.0.20\"\n"), 0o640)
	c, err = Load(conf)
	if err != nil || strings.Join(c.ProxyHosts(), ",") != "ha.example.net" || strings.Join(c.DisabledProxyHosts(), ",") != "nas.example.net" {
		t.Fatalf("fragments: %v %v %v", c.ProxyHosts(), c.DisabledProxyHosts(), err)
	}
	// <host>.conf beside <host>.conf.disabled (re-created on an older goddns,
	// which can't see the .disabled one): the .conf wins, with a note, and
	// the start doesn't fail
	os.WriteFile(filepath.Join(pd, "nas.example.net.conf"), []byte("[proxy.\"nas.example.net\"]\nupstream = \"http://10.0.0.41\"\n"), 0o640)
	c, err = Load(conf)
	if err != nil || c.Proxy["nas.example.net"].Upstream != "http://10.0.0.41" || len(c.DisabledProxyHosts()) != 0 ||
		len(c.ProxyNotes) != 1 || !strings.Contains(c.ProxyNotes[0], "nas.example.net.conf.disabled is ignored") {
		t.Fatalf("conf + conf.disabled: %v %+v %v", err, c.ProxyNotes, c.DisabledProxyHosts())
	}
	// any other duplicate still fails the load
	os.WriteFile(filepath.Join(pd, "other.conf"), []byte("[proxy.\"ha.example.net\"]\nupstream = \"http://10.0.0.20\"\n"), 0o640)
	if _, err := Load(conf); err == nil {
		t.Error("ha in two different fragments must fail")
	}
}

func TestInsightsConfig(t *testing.T) {
	c, err := loadString(t, "cert_file = \"/tmp/c\"\nkey_file = \"/tmp/k\"\n")
	if err != nil || c.Insights.Public || c.Insights.PerHour != 20 || c.Insights.TotalPerHour != 300 || c.Insights.AutoHours != 6 {
		t.Fatalf("defaults: %+v %v", c.Insights, err)
	}
	c, err = loadString(t, "cert_file = \"/tmp/c\"\nkey_file = \"/tmp/k\"\n[insights]\npublic = true\nper_hour = 5\ncors = [\"https://myip.example\"]\n")
	if err != nil || !c.Insights.Public || c.Insights.PerHour != 5 || c.Insights.TotalPerHour != 300 {
		t.Fatalf("set: %+v %v", c.Insights, err)
	}
	for _, bad := range []string{"cors = [\"myip.example\"]", "cors = [\"https://x.example/path\"]", "per_hour = -1"} {
		if _, err := loadString(t, "cert_file = \"/tmp/c\"\nkey_file = \"/tmp/k\"\n[insights]\n"+bad+"\n"); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestProxyRedirectConfig(t *testing.T) {
	c, err := Load(write(t, `
cert_file = "/tmp/c.pem"
key_file  = "/tmp/k.pem"
[proxy."parked.example.net"]
redirect = "https://www.example.net"
keep_path = true
`))
	if err != nil {
		t.Fatal(err)
	}
	r := c.Proxy["parked.example.net"]
	if r.Redirect != "https://www.example.net" || r.Code() != 301 || !r.KeepPath || r.Upstream != "" {
		t.Fatalf("%+v", r)
	}
	for _, bad := range []string{
		"redirect = \"https://parked.example.net\"",
		"redirect = \"https://www.example.net\"\nupstream = \"http://10.0.0.1\"",
		"redirect = \"https://www.example.net\"\nredirect_code = 200",
		"redirect = \"https://www.example.net\"\nbmc_compat = true",
		"upstream = \"http://10.0.0.5\"\nkeep_path = true",
		"upstream = \"http://10.0.0.5\"\nredirect_code = 302",
	} {
		if _, err := Load(write(t, "cert_file = \"/tmp/c.pem\"\nkey_file = \"/tmp/k.pem\"\n[proxy.\"parked.example.net\"]\n"+bad+"\n")); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

func TestGuardedRuleAndGuardDeny(t *testing.T) {
	head := `
tls_mode = "files"
cert_file = "/x/c.pem"
key_file  = "/x/k.pem"
proxy_enabled = true
proxy_listen  = ":443"
proxy_guard_deny = ["203.0.113.0/24", "2001:db8::/32"]
`
	for _, rule := range []string{
		`upstream = "http://198.51.100.1"` + "\nconsole_ports = [5900]",
		`upstream = "http://198.51.100.1"` + "\nbmc_compat = true",
		`redirect = "https://example.com"`,
	} {
		_, err := Load(write(t, head+"\n[proxy.\"free.example.com\"]\nguarded = true\n"+rule+"\n"))
		if err == nil || !strings.Contains(err.Error(), "guarded") {
			t.Fatalf("%q: %v", rule, err)
		}
	}
	c, err := Load(write(t, head+"\n[proxy.\"free.example.com\"]\nguarded = true\nupstream = \"http://198.51.100.1\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Proxy["free.example.com"].Guarded || !c.GuardDenied(net.ParseIP("203.0.113.9")) || !c.GuardDenied(net.ParseIP("2001:db8::1")) || c.GuardDenied(net.ParseIP("198.51.100.1")) {
		t.Fatalf("guarded/deny: %+v", c.Proxy)
	}
	if _, err := Load(write(t, `proxy_guard_deny = ["not-a-cidr"]`)); err == nil {
		t.Fatal("a bad CIDR was accepted")
	}
}
