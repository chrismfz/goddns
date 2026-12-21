package service

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/auth"
	"github.com/chrismfz/goddns/internal/store"
)

// Roles. An admin may do everything. A user may change their own password
// and manage only the zones granted to it (grants.go): view, history, record
// edits, restore, and the DDNS tokens in those zones. Nothing server-wide.
const (
	RoleAdmin = accounts.RoleAdmin
	RoleUser  = accounts.RoleUser
)

// ErrForbidden is returned when the actor's role does not allow the call.
var ErrForbidden = errors.New("forbidden: this needs the admin role")

// ErrWrongPassword is ChangeOwnPassword's "current password is wrong" (an
// InvalidError); front-ends throttle on it like a failed login.
var ErrWrongPassword error = &InvalidError{Msg: "current password is wrong"}

// ErrBusy means the password check couldn't run (every hash slot taken):
// answer "try again", don't count it as a wrong password.
var ErrBusy = auth.ErrBusy

// IsForbidden reports whether err is (or wraps) ErrForbidden.
func IsForbidden(err error) bool { return errors.Is(err, ErrForbidden) }

func (s *Service) requireAdmin(a Actor) error {
	if a.Role != RoleAdmin {
		return ErrForbidden
	}
	return nil
}

// loginKey is the form login names compare in: ASCII letters lowercased,
// exactly like goauth's (and SQLite's) COLLATE NOCASE. goddns.db keeps a
// login's name as it was spelled (grants, record owners, API tokens), so
// every comparison with a login goes through here or COLLATE NOCASE.
func loginKey(name string) string {
	b := []byte(name)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// sameLogin reports whether two names are the same login.
func sameLogin(a, b string) bool { return loginKey(a) == loginKey(b) }

// usernameRe: lowercase, starts with a letter or digit, at most 32 chars, and
// none of ':' (the user:hash separator), '|' (the session separator) or space.
var usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

func validRole(r string) bool { return r == RoleAdmin || r == RoleUser }

// Accounts is where logins live: goauth (accounts.Store). Passwords go in as
// plaintext and goauth hashes them (argon2id).
type Accounts interface {
	Get(name string) (accounts.Account, error)
	List() ([]accounts.Account, error)
	Create(name, pass, role string) error
	CreateWithHash(name, hash, role string) error
	SetPassword(name, pass string) error
	SetRole(name, role string) error
	SetActive(name string, on bool) error
	Delete(name string) error
	ResetMFA(name string) error
	Verify(name, pass string) error
}

// Principal is an authenticated identity.
type Principal struct {
	Name string
	Role string
}

func (s *Service) accounts() (Accounts, error) {
	if s.Accounts == nil {
		return nil, errors.New("no account store configured")
	}
	return s.Accounts, nil
}

// Lookup resolves a login to its current principal, plus a fingerprint that
// CSRF tokens are bound to. The fingerprint moves on a role, active or
// password change (goauth bumps updated_at), so those invalidate outstanding
// forms; goauth itself ends the sessions. A disabled, deleted or role-less
// login is !ok.
func (s *Service) Lookup(name string) (p Principal, fingerprint string, ok bool) {
	acc, err := s.accounts()
	if err != nil || name == "" {
		return Principal{}, "", false
	}
	u, err := acc.Get(name)
	if err != nil || !u.Active || !validRole(u.Role) {
		return Principal{}, "", false
	}
	return Principal{Name: u.Name, Role: u.Role}, u.Role + "|" + strconv.FormatInt(u.Updated.UnixNano(), 10), true
}

// UserInfo is a login as the users page lists it (never the hash).
type UserInfo struct {
	Name     string
	Role     string
	Disabled bool
	MFA      bool
	Created  string
	Zones    []string  // granted zones (they apply while the role is "user")
	Names    UserNames // DynDNS names and proxy hosts held by name grant
	Client   string    // the billing client it belongs to ("whmcs:842"), "" if none: see ProvisionLink
	Limits   string    // its limits in one line (FormatLimits), "" if it has none
}

// Users lists every login.
func (s *Service) Users(a Actor) ([]UserInfo, error) {
	if err := s.requireAdmin(a); err != nil {
		return nil, err
	}
	acc, err := s.accounts()
	if err != nil {
		return nil, err
	}
	list, err := acc.List()
	if err != nil {
		return nil, err
	}
	grants, err := s.store.GrantsAll()
	if err != nil {
		return nil, err
	}
	names, err := s.NameGrantsAll(a)
	if err != nil {
		return nil, err
	}
	clients, err := s.store.ProvisionOwners()
	if err != nil {
		return nil, err
	}
	limits, err := s.store.LimitsAll()
	if err != nil {
		return nil, err
	}
	out := make([]UserInfo, 0, len(list))
	for _, u := range list {
		ui := UserInfo{Name: u.Name, Role: u.Role, Disabled: !u.Active, MFA: u.MFA,
			Created: u.Created.Format("2006-01-02"), Zones: grants[loginKey(u.Name)], Names: names[loginKey(u.Name)], Client: clients[u.Name]}
		if l, ok := limits[loginKey(u.Name)]; ok {
			ui.Limits = FormatLimits(l.Limits)
		}
		out = append(out, ui)
	}
	return out, nil
}

// userMu serialises the user mutations so the last-admin guard can't be
// raced by two demotions in this process. (A concurrent CLI run is a
// separate process; the guard still holds for each call on its own.)
var userMu sync.Mutex

// enabledAdmins counts the logins that can act as admin right now.
func (s *Service) enabledAdmins() (int, error) {
	acc, err := s.accounts()
	if err != nil {
		return 0, err
	}
	list, err := acc.List()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, u := range list {
		if u.Role == RoleAdmin && u.Active {
			n++
		}
	}
	return n, nil
}

// account loads a login this layer may change.
func (s *Service) account(name string) (accounts.Account, error) {
	acc, err := s.accounts()
	if err != nil {
		return accounts.Account{}, err
	}
	u, err := acc.Get(strings.TrimSpace(name))
	if errors.Is(err, accounts.ErrNotFound) {
		return accounts.Account{}, invalid("no user %q", name)
	}
	return u, err
}

// guardAdminLoss refuses a change that takes admin power away from u when
// that would leave no admin able to log in, and refuses it on yourself.
func (s *Service) guardAdminLoss(a Actor, u accounts.Account, verb string) error {
	if u.Role != RoleAdmin || !u.Active {
		return nil
	}
	if sameLogin(a.User, u.Name) {
		return invalid("you can't %s your own account", verb)
	}
	what := map[string]string{"demote": "demoting", "disable": "disabling", "delete": "deleting"}[verb]
	n, err := s.enabledAdmins()
	if err != nil {
		return err
	}
	if n <= 1 {
		return invalid("%s %q would leave no admin able to log in", what, u.Name)
	}
	return nil
}

// UserAdd creates a login.
func (s *Service) UserAdd(a Actor, name, pass, role string) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	name = strings.TrimSpace(name)
	if name == "" || pass == "" || role == "" {
		return missing("name, password and role are required")
	}
	if !usernameRe.MatchString(name) {
		return invalid("username %q: use 1-32 of a-z 0-9 . _ - (starting with a letter or digit)", name)
	}
	if !validRole(role) {
		return invalid("role must be %q or %q", RoleAdmin, RoleUser)
	}
	if err := auth.CheckPolicy(pass); err != nil {
		return invalid("%v", err)
	}
	acc, err := s.accounts()
	if err != nil {
		return err
	}
	userMu.Lock()
	defer userMu.Unlock()
	if err := acc.Create(name, pass, role); err != nil {
		if errors.Is(err, accounts.ErrExists) {
			return invalid("user %q already exists", name)
		}
		return err
	}
	s.Audit(a, "user-add name=%s role=%s", name, role)
	return nil
}

// UserSetRole changes a login's role.
func (s *Service) UserSetRole(a Actor, name, role string) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	if !validRole(role) {
		return invalid("role must be %q or %q", RoleAdmin, RoleUser)
	}
	userMu.Lock()
	defer userMu.Unlock()
	u, err := s.account(name)
	if err != nil {
		return err
	}
	if u.Role == role {
		return nil
	}
	if role != RoleAdmin {
		if err := s.guardAdminLoss(a, u, "demote"); err != nil {
			return err
		}
	}
	if err := s.Accounts.SetRole(u.Name, role); err != nil {
		return err
	}
	s.Audit(a, "user-role name=%s role=%s", u.Name, role)
	return nil
}

// UserSetDisabled disables or re-enables a login. goauth ends a disabled
// login's sessions at once.
func (s *Service) UserSetDisabled(a Actor, name string, disabled bool) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	userMu.Lock()
	defer userMu.Unlock()
	u, err := s.account(name)
	if err != nil {
		return err
	}
	if !u.Active == disabled {
		return nil
	}
	if disabled {
		if err := s.guardAdminLoss(a, u, "disable"); err != nil {
			return err
		}
	}
	if err := s.Accounts.SetActive(u.Name, !disabled); err != nil {
		return err
	}
	verb := "user-enable"
	if disabled {
		verb = "user-disable"
	}
	s.Audit(a, "%s name=%s", verb, u.Name)
	return nil
}

// UserSetPassword sets a login's password (admin reset; goauth ends their
// sessions). The password is never logged.
func (s *Service) UserSetPassword(a Actor, name, pass string) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	return s.setPassword(a, name, pass, "user-passwd")
}

func (s *Service) setPassword(a Actor, name, pass, verb string) error {
	if err := auth.CheckPolicy(pass); err != nil {
		return invalid("%v", err)
	}
	userMu.Lock()
	defer userMu.Unlock()
	u, err := s.account(name)
	if err != nil {
		return err
	}
	if err := s.Accounts.SetPassword(u.Name, pass); err != nil {
		return err
	}
	s.Audit(a, "%s name=%s", verb, u.Name)
	return nil
}

// UserResetMFA removes a login's second factors (TOTP, recovery codes,
// passkeys) — the admin's way out for someone who lost their phone.
func (s *Service) UserResetMFA(a Actor, name string) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	userMu.Lock()
	defer userMu.Unlock()
	u, err := s.account(name)
	if err != nil {
		return err
	}
	if err := s.Accounts.ResetMFA(u.Name); err != nil {
		return err
	}
	s.Audit(a, "user-mfa-reset name=%s", u.Name)
	return nil
}

// UserDel removes a login and everything goddns keeps for it: its zone
// grants, its DDNS records and its API tokens.
//
// goddns.db is purged first, in one transaction, and the goauth login is
// deleted only after that succeeded. The other way round, a failed purge
// left the grants, records and tokens of a login that no longer existed,
// out of sight of the users page — and a later login of the same name (in
// any letter case: goauth matches names case-insensitively) would inherit
// them. The login is disabled before the purge so it can't add rows in
// between. A failure leaves it in place, disabled and still listed, and
// running UserDel again finishes the job (the purge is idempotent).
func (s *Service) UserDel(a Actor, name string) error {
	if err := s.requireAdmin(a); err != nil {
		return err
	}
	userMu.Lock()
	defer userMu.Unlock()
	u, err := s.account(name)
	if err != nil {
		if IsInvalid(err) { // no such login: still clear what a half-done delete left
			s.purgeLeftovers(a, strings.TrimSpace(name))
		}
		return err
	}
	if err := s.guardAdminLoss(a, u, "delete"); err != nil {
		return err
	}
	// Disabled first: goauth ends its sessions and Lookup refuses it, so the
	// login can't add a DDNS record or an API token between the purge and
	// the delete (rows the purge would never see).
	if u.Active {
		if err := s.Accounts.SetActive(u.Name, false); err != nil {
			return fmt.Errorf("user %q not deleted: disabling it failed: %w", u.Name, err)
		}
	}
	// its names on shared zones leave those zones first: PurgeUser forgets
	// them, and a label still in the zone could never be taken again
	if err := s.dropSharedNames(u.Name); err != nil {
		s.Audit(a, "user-del-incomplete name=%s step=shared-names err=%q", u.Name, err.Error())
		return fmt.Errorf("user %q not deleted (left disabled): removing its DynDNS names from shared zones failed: %w", u.Name, err)
	}
	// and its own hosts on shared proxy domains (by name grant: before the purge)
	if hosts, err := s.sharedProxyHostsOf(u.Name); err != nil {
		return fmt.Errorf("user %q not deleted (left disabled): listing its proxy hosts failed: %w", u.Name, err)
	} else {
		for _, h := range hosts {
			if _, err := s.removeCustomerHost(a, h, true); err != nil {
				s.Audit(a, "user-del-incomplete name=%s step=shared-hosts err=%q", u.Name, err.Error())
				return fmt.Errorf("user %q not deleted (left disabled): removing its proxy host %s failed: %w", u.Name, h, err)
			}
		}
	}
	if err := s.store.PurgeUser(u.Name); err != nil {
		s.Audit(a, "user-del-incomplete name=%s step=purge err=%q", u.Name, err.Error())
		return fmt.Errorf("user %q not deleted (left disabled): removing its grants, DDNS records and API tokens failed: %w", u.Name, err)
	}
	if err := s.Accounts.Delete(u.Name); err != nil {
		// its goddns data is gone already: the login is left disabled with
		// nothing, and deleting it again finishes the job
		s.Audit(a, "user-del-incomplete name=%s step=login err=%q", u.Name, err.Error())
		return fmt.Errorf("user %q: its grants, DDNS records and API tokens were removed, but deleting the login failed (run the delete again): %w", u.Name, err)
	}
	// once more: a request the login started before it was disabled may
	// have written a record or token after the first purge
	if err := s.store.PurgeUser(u.Name); err != nil {
		s.Audit(a, "user-del-incomplete name=%s step=repurge err=%q", u.Name, err.Error())
		return fmt.Errorf("user %q deleted, but clearing what it added meanwhile failed (delete %q again to retry): %w", u.Name, u.Name, err)
	}
	s.Audit(a, "user-del name=%s", u.Name)
	return nil
}

// purgeLeftovers clears goddns.db rows kept for a name goauth has no login
// for (a delete whose last purge failed). Nothing in them is usable — a
// token's owner is resolved in goauth — but a later login of that name
// would inherit them.
func (s *Service) purgeLeftovers(a Actor, name string) {
	if name == "" {
		return
	}
	if err := s.store.PurgeUser(name); err != nil {
		s.Audit(a, "user-del-incomplete name=%s step=leftovers err=%q", auditSafe(name), err.Error())
	}
}

// ChangeOwnPassword lets any login change its own password after proving the
// current one. goauth ends every session of the login, this one included,
// so the caller signs in again.
func (s *Service) ChangeOwnPassword(a Actor, current, next string) error {
	if a.User == "" {
		return ErrForbidden
	}
	if current == "" || next == "" {
		return missing("current and new password are required")
	}
	if _, _, ok := s.Lookup(a.User); !ok {
		return ErrForbidden
	}
	if err := s.Accounts.Verify(a.User, current); err != nil {
		if errors.Is(err, accounts.ErrBadPassword) {
			return ErrWrongPassword
		}
		return err
	}
	return s.setPassword(a, a.User, next, "account-passwd")
}

// HasAdminLogin reports whether at least one admin can log in (startup check).
func (s *Service) HasAdminLogin() (bool, error) {
	n, err := s.enabledAdmins()
	return n > 0, err
}

// MigratedUser is one goddns.db login as MigrateLegacyUsers handled it.
type MigratedUser struct {
	Name   string
	Action string // "migrated" | "needs-password" | "exists"
}

// LegacyUsers is the old goddns.db users table, read for the migration.
type LegacyUsers interface {
	UserList() ([]store.User, error)
}

// MigrateLegacyUsers copies the logins of goddns.db's old users table into
// goauth, once: an argon2id hash goes over as-is (same password); a bcrypt one
// (a goddns.conf import that never logged in since) can't — goauth verifies
// only argon2id — so that login is created with a random password nobody
// knows, keeping its name, role, grants and tokens, and reported as
// "needs-password" (goddns user passwd <name>). A login that already exists
// in goauth is left alone, so this is idempotent. The old table is NOT
// changed: the previous goddns version still finds its users on a rollback.
func (s *Service) MigrateLegacyUsers(legacy LegacyUsers) ([]MigratedUser, error) {
	acc, err := s.accounts()
	if err != nil {
		return nil, err
	}
	old, err := legacy.UserList()
	if err != nil {
		return nil, err
	}
	userMu.Lock()
	defer userMu.Unlock()
	var out []MigratedUser
	for _, u := range old {
		if !validRole(u.Role) {
			continue
		}
		if _, err := acc.Get(u.Name); err == nil {
			out = append(out, MigratedUser{u.Name, "exists"})
			continue
		} else if !errors.Is(err, accounts.ErrNotFound) {
			return out, err
		}
		action := "migrated"
		if strings.HasPrefix(u.PassHash, "$argon2id$") {
			err = acc.CreateWithHash(u.Name, u.PassHash, u.Role)
		} else {
			action = "needs-password"
			var pw string
			if pw, err = auth.RandomPassword(); err == nil {
				err = acc.Create(u.Name, pw, u.Role)
			}
		}
		if errors.Is(err, accounts.ErrExists) { // a concurrent migration (CLI vs serve) got there first
			out = append(out, MigratedUser{u.Name, "exists"})
			continue
		}
		if err != nil {
			return out, err
		}
		if u.Disabled {
			if err := acc.SetActive(u.Name, false); err != nil {
				return out, err
			}
		}
		s.Audit(Actor{User: "migration", Peer: "local"}, "user-migrate name=%s role=%s result=%s", u.Name, u.Role, action)
		out = append(out, MigratedUser{u.Name, action})
	}
	return out, nil
}
