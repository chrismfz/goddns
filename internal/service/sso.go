package service

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"
)

// SSOTTL is how long a sign-on link works (once).
const SSOTTL = 60 * time.Second

func ssoHash(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// SSOIssue makes a one-time sign-on token for a customer's login (admin;
// the API's provision scope — a billing system that has authenticated its
// customer). Only a user-role, enabled login that provisioning made or
// staff linked for this same client: never an admin, never someone else's,
// and not one that turned on two-factor here (the link would skip it).
// The token works once, within SSOTTL; only its hash is kept.
func (s *Service) SSOIssue(a Actor, login, client string) (string, error) {
	if err := s.requireAdmin(a); err != nil {
		return "", err
	}
	login, client = strings.TrimSpace(login), strings.TrimSpace(client)
	if login == "" || client == "" {
		return "", missing("login and client are required")
	}
	u, err := s.account(login)
	if err != nil {
		return "", err
	}
	owner, ok, err := s.store.ProvisionOwner(u.Name)
	if err != nil {
		return "", err
	}
	if !ok || owner != client {
		return "", conflict("%s isn't %s's login — no sign-on", u.Name, client)
	}
	if u.Role != RoleUser || !u.Active {
		return "", invalid("%s can't be signed on to (only an enabled user-role login)", u.Name)
	}
	if u.MFA { // they chose a second factor here: a link mustn't skip it
		return "", invalid("%s uses two-factor sign-in: sign in on the panel with your code", u.Name)
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	tok := base64.RawURLEncoding.EncodeToString(b[:])
	if err := s.store.SSOPut(ssoHash(tok), u.Name, time.Now().Add(SSOTTL)); err != nil {
		return "", err
	}
	s.Audit(a, "sso-issue login=%s client=%s", u.Name, auditSafe(client))
	return tok, nil
}

// SSOTake uses a sign-on token: the login it was issued for, if the token
// is valid, unused and unexpired, and the login is still an enabled
// user-role login. Either way the token is spent.
func (s *Service) SSOTake(tok string) (string, error) {
	tok = strings.TrimSpace(tok)
	if tok == "" || len(tok) > 128 {
		return "", invalid("this sign-on link isn't valid")
	}
	login, ok, err := s.store.SSOTake(ssoHash(tok), time.Now())
	if err != nil {
		return "", err
	}
	if !ok {
		return "", invalid("this sign-on link has expired or was already used — open it again from the client area")
	}
	u, err := s.account(login)
	if err != nil || u.Role != RoleUser || !u.Active {
		return "", invalid("this sign-on link isn't valid")
	}
	return u.Name, nil
}
