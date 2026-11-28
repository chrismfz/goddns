// Package acctest opens a real goauth (accounts) in a test's temp dir, so
// tests run against the same store production uses and never touch the live
// /var/lib/goddns.
package acctest

import (
	"path/filepath"
	"testing"

	"github.com/chrismfz/goauth"

	"github.com/chrismfz/goddns/internal/accounts"
)

// Manager returns a goauth manager on fresh files in t.TempDir(), closed at
// the end of the test. The cookie is __Host-sid, as in production.
func Manager(t testing.TB) *goauth.Manager {
	t.Helper()
	dir := t.TempDir()
	m, err := accounts.Open(accounts.Options{
		Paths: accounts.Paths{
			AuthDB:    filepath.Join(dir, "auth.db"),
			SessionDB: filepath.Join(dir, "sessions.db"),
			MFAKey:    filepath.Join(dir, "mfa.key"),
		},
		Issuer: "goddns-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m
}

// Store is Manager's user store as goddns uses it.
func Store(t testing.TB) accounts.Store { return accounts.Store{U: Manager(t).Users} }
