// Package accounts keeps goddns's logins in goauth (github.com/chrismfz/goauth),
// the auth library cfm and argus use: users, password hashes (argon2id),
// server-side sessions, TOTP / recovery codes, passkeys and the auth audit
// log. goddns keeps its own authorization model on top — the admin/user role
// (a goauth role), zone grants, DDNS records and API tokens — keyed by the
// login name, in goddns.db.
package accounts

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/chrismfz/goauth"

	"github.com/chrismfz/goddns/internal/auth"
)

// Roles, as goauth roles. A login holds exactly one of them.
const (
	RoleAdmin = "admin"
	RoleUser  = "user"
)

// Errors the service maps to its own.
var (
	ErrNotFound    = goauth.ErrUserNotFound
	ErrExists      = goauth.ErrUserExists
	ErrBadPassword = goauth.ErrBadCredentials
)

// Account is one login as goddns sees it.
type Account struct {
	Name    string
	Role    string // RoleAdmin | RoleUser ("" if goauth holds neither)
	Active  bool
	MFA     bool
	Created time.Time
	Updated time.Time // moves on a password, role or active change
}

// Store is goddns's view of the goauth user store.
type Store struct{ U *goauth.UserStore }

func roleOf(roles []string) string {
	switch {
	case slices.Contains(roles, RoleAdmin):
		return RoleAdmin
	case slices.Contains(roles, RoleUser):
		return RoleUser
	}
	return ""
}

func fromUser(u *goauth.User) Account {
	return Account{Name: u.Username, Role: roleOf(u.Roles), Active: u.Active, MFA: u.MFAEnabled,
		Created: u.CreatedAt, Updated: u.UpdatedAt}
}

func (s Store) Get(name string) (Account, error) {
	u, err := s.U.GetByUsername(name)
	if err != nil {
		return Account{}, err
	}
	return fromUser(u), nil
}

func (s Store) List() ([]Account, error) {
	us, err := s.U.List()
	if err != nil {
		return nil, err
	}
	out := make([]Account, 0, len(us))
	for _, u := range us {
		out = append(out, fromUser(u))
	}
	slices.SortFunc(out, func(a, b Account) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func (s Store) Create(name, pass, role string) error { return s.U.Create(name, pass, []string{role}) }

func (s Store) CreateWithHash(name, hash, role string) error {
	return s.U.CreateWithHash(name, hash, []string{role})
}

func (s Store) SetPassword(name, pass string) error { return s.U.SetPassword(name, pass) }
func (s Store) SetRole(name, role string) error     { return s.U.SetRoles(name, []string{role}) }
func (s Store) SetActive(name string, on bool) error {
	return s.U.SetActive(name, on)
}
func (s Store) Delete(name string) error { return s.U.Delete(name) }
func (s Store) ResetMFA(name string) error {
	return s.U.ResetMFA(name)
}

// Factors is a login's second factors, for the account page.
type Factors struct {
	TOTP          bool // an authenticator app is enrolled (goauth's mfa_enabled)
	RecoveryCodes int  // unused recovery codes left
	Passkeys      int
}

// Factors reports name's second factors.
func (s Store) Factors(name string) (Factors, error) {
	u, err := s.U.GetByUsername(name)
	if err != nil {
		return Factors{}, err
	}
	f := Factors{TOTP: u.MFAEnabled}
	if f.RecoveryCodes, err = s.U.CountRecoveryCodes(name); err != nil {
		return f, err
	}
	creds, err := s.U.ListWebAuthnCredentials(name)
	if err != nil {
		return f, err
	}
	f.Passkeys = len(creds)
	return f, nil
}

// Verify checks a password (for "prove your current password" flows).
func (s Store) Verify(name, pass string) error {
	_, err := s.U.Authenticate(name, pass)
	return err
}

// Paths is where goauth's state lives, next to goddns.db.
type Paths struct{ AuthDB, SessionDB, MFAKey string }

// PathsFor derives the goauth files from goddns.db's directory.
func PathsFor(dbPath string) Paths {
	dir := filepath.Dir(dbPath)
	return Paths{
		AuthDB:    filepath.Join(dir, "auth.db"),
		SessionDB: filepath.Join(dir, "sessions.db"),
		MFAKey:    filepath.Join(dir, "mfa.key"),
	}
}

// LoadMFAKey returns the key goauth encrypts TOTP secrets with:
// GOAUTH_MFA_ENCRYPTION_KEY if set, else the file at path, else a fresh
// 32-byte key persisted there (0600). Losing it makes enrolled TOTP secrets
// unreadable (users would re-enrol), so it belongs in backups.
func LoadMFAKey(path string) (string, error) {
	if v := strings.TrimSpace(os.Getenv("GOAUTH_MFA_ENCRYPTION_KEY")); v != "" {
		return v, nil
	}
	if b, err := os.ReadFile(path); err == nil {
		if k := strings.TrimSpace(string(b)); len(k) == 64 {
			return k, nil
		}
		return "", fmt.Errorf("%s: not a 64-hex-char key — fix or remove it (users then re-enrol TOTP)", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	k := hex.EncodeToString(raw)
	if err := os.WriteFile(path, []byte(k+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("persisting MFA key: %w", err)
	}
	return k, nil
}

// Options configure Open.
type Options struct {
	Paths      Paths
	SessionTTL time.Duration
	Issuer     string // TOTP issuer label (the admin host)
	// Passkeys: the relying party is the admin host; empty RPID = off.
	RPID    string
	Origins []string
}

// Open opens (creating if needed) goauth's databases. The cookie is
// __Host-sid (Secure, HttpOnly, SameSite=Strict, Path=/), which suits the
// admin UI's own vhost.
func Open(o Options) (*goauth.Manager, error) {
	key, err := LoadMFAKey(o.Paths.MFAKey)
	if err != nil {
		return nil, err
	}
	return goauth.New(goauth.Config{
		DBPath:           o.Paths.AuthDB,
		SessionDBPath:    o.Paths.SessionDB,
		SessionTTL:       o.SessionTTL,
		SecureCookie:     true,
		LoginRateLimit:   true,
		MFAEncryptionKey: key,
		MFAIssuer:        o.Issuer,
		WebAuthnRPID:     o.RPID,
		WebAuthnOrigins:  o.Origins,
		// The same minimum as goddns's own policy (auth.CheckPolicy), for
		// goauth's change-password handler.
		MinPasswordLength: auth.MinPasswordLen,
	})
}
