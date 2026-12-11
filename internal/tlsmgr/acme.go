package tlsmgr

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/rfc2136"
	"go.uber.org/zap"
)

// ACMEOptions configures the self-issued certificate path. The DNS-01
// challenge TXT record is written through the local BIND with RFC2136/TSIG,
// so issuance never needs port 80/443 — goddns stays on its own port.
type ACMEOptions struct {
	Domain       string   // certificate hostname
	ExtraDomains []string // additional hostnames (proxy mode), each gets its own cert
	Email        string
	CA           string // ACME directory; empty = Let's Encrypt production
	Storage      string // directory for account + certs
	DNSServer    string // addr:port of the BIND that serves the zone
	TSIGName     string
	TSIGAlgo     string // hmac-sha256 etc. (named.conf spelling)
	TSIGSecret   string // base64

	// OnDemand (hybrid mode): issue certs lazily on first handshake for a name,
	// instead of pre-obtaining Domain+ExtraDomains up front. Decide gates which
	// names may be issued — REQUIRED when OnDemand is set, since the listener is
	// public and an ungated solver would let any SNI trigger unbounded ACME
	// orders (a Let's Encrypt rate-limit DoS). Returns nil to allow.
	OnDemand bool
	Decide   func(name string) error

	// UseDNS01 (on-demand only) splits names between two challenges: true =
	// DNS-01 through the local BIND (our own names, whose _acme-challenge
	// zones the ACME key can write); false = TLS-ALPN-01, answered on the
	// proxy listener itself (any other name that points here: a customer's
	// parked domain, a proxy host in a zone we don't write). nil = DNS-01
	// for every name, the behaviour before TLS-ALPN-01.
	UseDNS01 func(name string) bool
	// TLSALPNListen is the proxy listener (host:port) that answers the
	// TLS-ALPN-01 challenge; the CA always connects to port 443, so the
	// challenge only works when the listener is reachable there.
	TLSALPNListen string
}

// ACME wraps a certmagic Config; renewals happen in the background and the
// renewed cert is served from memory — no restart, no reload needed.
type ACME struct {
	magic    *certmagic.Config
	cache    *certmagic.Cache
	issuer   string // the issuer key certs are stored under (same CA for both challenges)
	useDNS01 func(string) bool
}

// gatedIssuer is one challenge's issuer, used only for the names its gate
// accepts: certmagic tries the issuers in order and skips one whose PreCheck
// fails, so each name gets exactly one challenge type and no wasted order.
// The wrapper hides *ACMEIssuer from certmagic's type checks, so renewals in
// this mode go without ARI's "replaces" hint (plain renewal windows instead).
type gatedIssuer struct {
	*certmagic.ACMEIssuer
	accept func(name string) bool
	what   string
}

func (g gatedIssuer) PreCheck(ctx context.Context, names []string, interactive bool) error {
	for _, n := range names {
		if !g.accept(n) {
			return fmt.Errorf("%s is not used for %q", g.what, n)
		}
	}
	return g.ACMEIssuer.PreCheck(ctx, names, interactive)
}

func NewACME(ctx context.Context, o ACMEOptions) (*ACME, error) {
	if o.TSIGSecret == "" {
		return nil, fmt.Errorf("acme: TSIG secret not set (acme_tsig_secret / GODDNS_ACME_TSIG_SECRET)")
	}
	logger, err := zap.NewProduction()
	if err != nil {
		logger = zap.NewNop()
	}

	var magic *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			return magic, nil
		},
		Logger: logger,
	})
	magic = certmagic.New(cache, certmagic.Config{
		Storage: &certmagic.FileStorage{Path: o.Storage},
		Logger:  logger,
	})

	ca := o.CA
	if ca == "" {
		ca = certmagic.LetsEncryptProductionCA
	}
	issuer := certmagic.NewACMEIssuer(magic, certmagic.ACMEIssuer{
		CA:                      ca,
		Email:                   o.Email,
		Agreed:                  true,
		DisableHTTPChallenge:    true,
		DisableTLSALPNChallenge: true,
		DNS01Solver: &certmagic.DNS01Solver{
			DNSManager: certmagic.DNSManager{
				DNSProvider: &rfc2136.Provider{
					Server:  o.DNSServer,
					KeyName: o.TSIGName,
					KeyAlg:  o.TSIGAlgo,
					Key:     o.TSIGSecret,
				},
				// Records land directly on the authoritative server;
				// query it instead of the resolver chain.
				Resolvers:          []string{o.DNSServer},
				PropagationTimeout: 2 * time.Minute,
				Logger:             logger,
			},
		},
		Logger: logger,
	})
	magic.Issuers = []certmagic.Issuer{issuer}
	a := &ACME{magic: magic, cache: cache, issuer: issuer.IssuerKey(), useDNS01: o.UseDNS01}

	if o.OnDemand && o.UseDNS01 != nil {
		// Same CA and account, so both store certs under the same issuer key.
		alpn := certmagic.ACMEIssuer{
			CA:                   ca,
			Email:                o.Email,
			Agreed:               true,
			DisableHTTPChallenge: true,
			Logger:               logger,
		}
		if h, p, err := net.SplitHostPort(o.TLSALPNListen); err == nil {
			// certmagic finds this address taken by the proxy listener and
			// leaves the answer to it (magic.GetCertificate serves the
			// challenge certificate for an "acme-tls/1" hello).
			alpn.ListenHost = h
			if n, err := strconv.Atoi(p); err == nil {
				alpn.AltTLSALPNPort = n
			}
		}
		useDNS := o.UseDNS01
		notOurs := func(n string) bool { return !useDNS(n) }
		magic.Issuers = []certmagic.Issuer{
			gatedIssuer{issuer, useDNS, "DNS-01"},
			gatedIssuer{certmagic.NewACMEIssuer(magic, alpn), notOurs, "TLS-ALPN-01"},
			// then DNS-01 again for those, as before this split: a name in a
			// zone the ACME key can write (an acme-update grant) still gets
			// its cert when 443 isn't reachable for the CA; in a zone it
			// can't write, the RFC 2136 update is refused before any
			// validation is attempted
			gatedIssuer{issuer, notOurs, "DNS-01 (fallback)"},
		}
	}

	if o.OnDemand {
		// Hybrid: issue lazily on first handshake, gated by Decide so only
		// known names (proxy hosts / acme_domain / admin / public_host) can
		// trigger an order. No up-front ManageSync — certs are obtained and
		// then renewed the moment a permitted name is first requested.
		decide := o.Decide
		magic.OnDemand = &certmagic.OnDemandConfig{
			DecisionFunc: func(_ context.Context, name string) error {
				if decide == nil {
					return fmt.Errorf("on-demand issuance for %q refused: no decision gate", name)
				}
				return decide(name)
			},
		}
		return a, nil
	}

	// Loads from storage or obtains from the CA, then keeps it renewed.
	domains := append([]string{o.Domain}, o.ExtraDomains...)
	if err := magic.ManageSync(ctx, domains); err != nil {
		return nil, fmt.Errorf("acme: obtaining certificate for %v: %w", domains, err)
	}
	return a, nil
}

// Manage adds domains to the managed set (idempotent; cached certs are
// no-ops). Used when a config reload introduces new proxied hostnames.
func (a *ACME) Manage(ctx context.Context, domains []string) error {
	return a.magic.ManageSync(ctx, domains)
}

// GetCertificate is plugged into tls.Config.GetCertificate.
func (a *ACME) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return a.magic.GetCertificate(hello)
}

// Challenge is how name's certificate is (or would be) obtained.
func (a *ACME) Challenge(name string) string {
	if a.useDNS01 == nil || a.useDNS01(name) {
		return "DNS-01"
	}
	return "TLS-ALPN-01"
}

// Expiry returns the NotAfter of the certificate held for name: the one in
// memory, else the one in storage (after a restart, before its first
// handshake). ok is false when there is none yet.
func (a *ACME) Expiry(name string) (notAfter time.Time, ok bool) {
	for _, c := range a.cache.AllMatchingCertificates(name) {
		if c.Leaf != nil && c.Leaf.NotAfter.After(notAfter) {
			notAfter, ok = c.Leaf.NotAfter, true
		}
	}
	if ok {
		return notAfter, true
	}
	raw, err := a.magic.Storage.Load(context.Background(), certmagic.StorageKeys.SiteCert(a.issuer, name))
	if err != nil {
		return time.Time{}, false
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		return time.Time{}, false
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return time.Time{}, false
	}
	return leaf.NotAfter, true
}

// Holds reports whether an in-date certificate for name is in memory.
func (a *ACME) Holds(name string) bool {
	now := time.Now()
	for _, c := range a.cache.AllMatchingCertificates(name) {
		if c.Leaf != nil && now.Before(c.Leaf.NotAfter) {
			return true
		}
	}
	return false
}
