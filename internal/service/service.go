// Package service is goddns's single funnel for everything an operator can do:
// read the BIND inventory and zones, edit records (dynamic via RFC2136, enabled
// static zones in place), restore snapshots, manage DDNS tokens and proxy.d/
// vhosts. The admin UI is one front-end over it; the machine API and the CLI
// are meant to be others, so the rules (routing by zone ownership, the
// console-port collision check, audit lines, reload-after-write) live here
// ONCE instead of being re-derived per surface.
//
// It is transport-agnostic: no HTTP, no templates, no sessions. Callers own
// authentication and presentation; every mutating call takes the Actor it
// audits as, and the Actor's role is checked HERE, so no front-end can forget
// it (per-zone grants come next and are enforced the same way).
package service

import (
	"context"
	"sync"

	"errors"
	"fmt"
	"github.com/chrismfz/goddns/internal/insights"
	"log"
	"strings"
	"time"
	"unicode"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/filezone"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/recordmut"
	"github.com/chrismfz/goddns/internal/store"
	"github.com/chrismfz/goddns/internal/tsig"
	"github.com/chrismfz/goddns/internal/vhostmut"
	"github.com/chrismfz/goddns/internal/zonemgr"
)

// Store is the slice of the SQLite store the service needs.
type Store interface {
	List() ([]store.Record, error)
	Add(name, zone string, ttl uint32) (store.Record, string, error)
	AddNew(n store.NewRecord) (store.Record, string, error)
	SetNote(name, note string) error
	Del(name string) error
	Rotate(name string) (store.Record, string, error)
	Get(name string) (store.Record, error)
	TrafficMonthly(months int) ([]store.TrafficRow, error)
	TrafficDaily(days int) ([]store.TrafficRow, error)
	DDNSChangesDaily(days int) (map[string]int64, error)
	ZoneChangesDaily(days int) (map[string]int64, error)
	RequestsDaily(days int) (map[string]int64, error)
	ZoneInsightPut(z store.ZoneInsight) error
	ZoneInsights() (map[string]store.ZoneInsight, error)
	ZoneInsightsPrune(keep map[string]bool) error
	InsightsIgnore(zone, title, by string) error
	InsightsUnignore(zone, title string) error
	InsightsIgnored() (map[string]map[string]bool, error)
	SnapshotList(zone string, limit int) ([]store.Snapshot, error)
	SnapshotByID(id int64) (store.Snapshot, bool, error)
	SnapshotPut(zone string, serial uint32, content string, keep int) (int64, error)

	// The old users table (logins now live in goauth): read once by
	// MigrateLegacyUsers; PurgeUser drops what goddns keeps for a deleted
	// login (grants, DDNS records, API tokens, and its old users row).
	UserList() ([]store.User, error)
	PurgeUser(name string) error

	APITokenAdd(user, name string, scopes, allowNets []string, expires time.Time) (store.APIToken, string, error)
	APITokenLookup(tok string) (store.APIToken, error)
	APITokenGet(id int64) (store.APIToken, error)
	APITokenList(user string) ([]store.APIToken, error)
	APITokenDel(id int64) error
	APITokenTouch(id int64, now time.Time) error

	GrantAdd(user, zone string) error
	GrantDel(user, zone string) error
	GrantsFor(user string) ([]string, error)
	GrantsAll() (map[string][]string, error)
	GrantsDelZone(zone string) error

	NameGrantAdd(user, kind, name, by string) error
	NameGrantDel(user, kind, name string) error
	HasNameGrant(user, kind, name string) (bool, error)
	NameGrantsFor(user string) ([]store.NameGrant, error)
	NameGrantsAll() ([]store.NameGrant, error)
	NameGrantsDropName(kind, name string) (int64, error)
	NameGrantsDropDDNSInZone(zone string) (int64, error)

	ProvisionOwner(login string) (string, bool, error)
	ProvisionOwnerPut(login, client string) error
	ProvisionOwnerDel(login string) error
	ProvisionOwners() (map[string]string, error)

	LimitsGet(user string) (store.LoginLimits, bool, error)
	LimitsPut(user string, l store.Limits, by string) error
	LimitsDel(user string) (bool, error)
	LimitsAll() (map[string]store.LoginLimits, error)

	SharedAdd(kind, name, by string) (bool, error)
	SharedDel(kind, name string) (bool, error)
	SharedList(kind string) ([]store.SharedDomain, error)
	IsShared(kind, name string) (bool, error)

	AuditAdd(e store.AuditEntry) error
	AuditList(f store.AuditFilter) ([]store.AuditEntry, error)
	AuditImport(entries []store.AuditEntry) (added, names int64, err error)

	SSOPut(hash, login string, expires time.Time) error
	SSOTake(hash string, now time.Time) (string, bool, error)
}

// Actor is who performs a call: the audit line names them and their Role
// decides what they may do (see requireAdmin). Front-ends build it from an
// authenticated session (UI), a token (API) or the local root shell (CLI).
type Actor struct {
	User string
	Peer string // client address, "?" when unknown
	Role string // RoleAdmin | RoleUser
	Via  string // how it came in when not a session or the CLI, e.g. "api:ci" (audited as auth=; not via=, which a static edit's line already uses for the writer)
}

// Service is the operation layer. Construct with New; the zero value of the
// optional fields means "feature off".
type Service struct {
	cfg   func() *config.Config // live config (hot-reloaded)
	store Store

	// Accounts is where logins live (goauth, via accounts.Store).
	Accounts Accounts

	// ConfPath locates goddns.conf (and so proxy.d/); empty ⇒ vhost editing off.
	ConfPath string
	// Reload, if set, is called after a successful vhost write so the change
	// applies now instead of on the next config poll.
	Reload func()
	// FileEd overrides the static-zone editor builder (tests inject stubs);
	// nil ⇒ FileEditor.
	FileEd func(*config.Config) *filezone.Editor
	// ZoneMgr overrides the zone creator/deleter (tests inject one with
	// seams); nil ⇒ zonemgr.ForConfig, through zoned when a socket is set.
	ZoneMgr func(*config.Config) *zonemgr.Manager
	// Inv overrides how the BIND inventory is read (tests inject one); nil ⇒
	// `named-checkconf -p` on cfg.NamedConf.
	Inv func(*config.Config) (*named.Inventory, error)
	// PublicNS is who answers for a domain on the internet (the DynDNS
	// wizard); nil = a walk from the root servers. Tests stand one in.
	PublicNS func(domain string) ([]string, error)
	// LookupHost resolves a name's addresses (the proxy form's "does it
	// point here?"); nil = the system resolver. Tests stand one in.
	LookupHost func(ctx context.Context, name string) ([]string, error)
	// ZoneRecords overrides how a zone's live records are read for
	// CheckRecord (tests inject them); nil ⇒ AXFR from dns_server.
	ZoneRecords func(cfg *config.Config, zone string) ([]dns.RR, error)
	// LiveSerial overrides how a zone's current SOA serial is read for the
	// history page (tests inject it); nil ⇒ a SOA query to dns_server.
	LiveSerial func(cfg *config.Config, zone string) (uint32, bool)
	// CertCovers overrides whether the file certificate names a host (a
	// shared proxy domain needs a wildcard; tests stand one in); nil ⇒ read
	// cert_file.
	CertCovers func(name string) bool
	// DynEd overrides the RFC 2136 editor an undo writes a dynamic zone
	// with (tests); nil ⇒ the real one.
	DynEd func(cfg *config.Config) DynamicEditor
	// Checker overrides the Insights checker (tests: a fake network).
	Checker func() *insights.Checker

	insightsOnce sync.Once
	insights     *InsightsState
	// noAcctWarn says once that login-owned DDNS tokens are refused because
	// the account store isn't open (DDNSTokenAllowed).
	noAcctWarn sync.Once
	// Logf is where audit lines go; nil ⇒ log.Printf.
	Logf func(format string, a ...any)
}

func New(cfg func() *config.Config, st Store) *Service {
	return &Service{cfg: cfg, store: st}
}

// InvalidError marks a request the caller got wrong (missing or malformed
// input, a snapshot/vhost that isn't there, a conflicting setting), as opposed
// to an operation that failed. Front-ends map it to "400"-class. Missing is
// set when a required field was absent.
type InvalidError struct {
	Msg      string
	Missing  bool
	NoChange bool // nothing to do: the zone is already as asked (not a failure for the CLI)
	Conflict bool // it exists and belongs to someone else (the API's 409)
}

func (e *InvalidError) Error() string { return e.Msg }

func invalid(format string, a ...any) error { return &InvalidError{Msg: fmt.Sprintf(format, a...)} }

func missing(msg string) error { return &InvalidError{Msg: msg, Missing: true} }

// RateLimitError: the caller has used up a quota (public Insights); try
// later. Front-ends map it to 429.
type RateLimitError struct{ Msg string }

func (e *RateLimitError) Error() string { return e.Msg }

func rateLimited(format string, a ...any) error {
	return &RateLimitError{Msg: fmt.Sprintf(format, a...)}
}

// IsRateLimited reports whether err is (or wraps) a RateLimitError.
func IsRateLimited(err error) bool {
	var re *RateLimitError
	return errors.As(err, &re)
}

func noChange(format string, a ...any) error {
	return &InvalidError{Msg: fmt.Sprintf(format, a...), NoChange: true}
}

// IsNoChange reports whether err only says there is nothing to do (a
// restore to a snapshot the zone already matches).
func IsNoChange(err error) bool {
	var ie *InvalidError
	return errors.As(err, &ie) && ie.NoChange
}

func conflict(format string, a ...any) error {
	return &InvalidError{Msg: fmt.Sprintf(format, a...), Conflict: true}
}

// IsConflict reports whether err says the thing exists and isn't the
// caller's to take (a login or zone of someone else).
func IsConflict(err error) bool {
	var ie *InvalidError
	return errors.As(err, &ie) && ie.Conflict
}

// IsInvalid reports whether err is (or wraps) an InvalidError.
func IsInvalid(err error) bool {
	var ie *InvalidError
	return errors.As(err, &ie)
}

// IsMissing reports whether err is an InvalidError for an absent required field.
func IsMissing(err error) bool {
	var ie *InvalidError
	return errors.As(err, &ie) && ie.Missing
}

// Audit writes one admin-audit line, and keeps the action in the database
// (the Activity page; see keepAudit). The line's format is relied on by operators'
// log searches, so it stays exactly what the admin UI always wrote, and it is
// defined only here: front-ends audit their own events (login) through it too.
func (s *Service) Audit(a Actor, format string, args ...any) {
	msg := auditLineText(fmt.Sprintf(format, args...))
	defer s.keepAudit(a, msg) // after the line: the log never waits for the database
	logf := s.Logf
	if logf == nil {
		logf = log.Printf
	}
	if a.Via != "" {
		logf("admin-audit user=%s auth=%s peer=%s %s", auditSafe(a.User), auditSafe(a.Via), auditSafe(a.Peer), msg)
		return
	}
	logf("admin-audit user=%s peer=%s %s", auditSafe(a.User), auditSafe(a.Peer), msg)
}

// auditLineText keeps an action's text on one line and off a terminal's
// control codes: a value with a newline in it must not become a second,
// forged line (ParseAuditLine would believe it).
func auditLineText(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// auditSafe makes a caller-supplied value (a typed login name) safe for one
// space-separated audit line: whitespace, control characters, '=' and '"'
// become '?', so a crafted name can't split the line or forge fields.
func auditSafe(s string) string {
	if s == "" {
		return `""`
	}
	return strings.Map(func(r rune) rune {
		if r <= ' ' || r == 0x7f || r == '=' || r == '"' || unicode.IsSpace(r) || !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// EditorKeys returns goddns's keyring (from tsig_keys_file) or the single key.
func EditorKeys(cfg *config.Config) []tsig.Key {
	if ks := cfg.TSIGKeys(); len(ks) > 0 {
		return ks
	}
	return []tsig.Key{{Name: strings.TrimSuffix(cfg.TSIGName, "."), Algo: cfg.TSIGAlgo, Secret: cfg.TSIGSecret}}
}

// RecordEditor builds the RFC2136 (dynamic-zone) editor from cfg, wired to
// snap for snapshot-before-write. The named.conf / DNS server defaults come
// from config.Load (and the editors' own fallbacks), not from here.
func RecordEditor(cfg *config.Config, snap recordmut.Snapshotter) *recordmut.Editor {
	return &recordmut.Editor{NamedConf: cfg.NamedConf, DNSServer: cfg.DNSServer, Keys: EditorKeys(cfg), Snap: snap, Keep: cfg.HistoryKeep}
}

// FileEditor builds the file-as-truth editor for enabled static zones.
func FileEditor(cfg *config.Config) *filezone.Editor {
	return &filezone.Editor{NamedConf: cfg.NamedConf, DNSServer: cfg.DNSServer,
		Editable: zonemgr.EditableZonesFor(cfg), Keep: cfg.HistoryKeep}
}

// EditsInPlace is THE routing rule for a record edit: true when zone is an
// enabled static master (edited in its file), false for everything else,
// including a dynamic zone mistakenly listed in editable_zones (RFC2136).
// CanEdit re-reads the live dynamic flag, so routing can't disagree with what
// Zone reports. Every surface (service, CLI) routes through this.
func EditsInPlace(fed *filezone.Editor, zone string) bool {
	return fed.CanEdit(fed.Lookup(zone))
}

// ParseRR parses one record in zone-file syntax with the zone as $ORIGIN, so a
// relative owner ("www", "@") qualifies against the zone on every path.
func ParseRR(line, zone string) (dns.RR, error) {
	rr, err := filezone.ParseRR(line, zone)
	if err != nil {
		return nil, invalid("parse record %q: %v", line, err)
	}
	return rr, nil
}

func (s *Service) recordEditor(cfg *config.Config) *recordmut.Editor {
	return RecordEditor(cfg, s.store)
}

func (s *Service) fileEditor(cfg *config.Config) *filezone.Editor {
	if s.FileEd != nil {
		return s.FileEd(cfg)
	}
	return FileEditor(cfg)
}

func (s *Service) vhostEditor() *vhostmut.Editor { return vhostmut.ForConfig(s.ConfPath, s.cfg()) }
