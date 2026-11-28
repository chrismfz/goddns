package accounts_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/accounts/acctest"
	"github.com/chrismfz/goddns/internal/auth"
)

func TestLoadMFAKey(t *testing.T) {
	t.Setenv("GOAUTH_MFA_ENCRYPTION_KEY", "")
	p := filepath.Join(t.TempDir(), "mfa.key")
	k1, err := accounts.LoadMFAKey(p)
	if err != nil || len(k1) != 64 {
		t.Fatalf("generate: %q %v", k1, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", fi.Mode().Perm())
	}
	if k2, _ := accounts.LoadMFAKey(p); k2 != k1 {
		t.Fatal("the key must persist (TOTP secrets are encrypted with it)")
	}
	os.WriteFile(p, []byte("short\n"), 0o600)
	if _, err := accounts.LoadMFAKey(p); err == nil {
		t.Fatal("a corrupt key file must be an error, never silently replaced")
	}
	t.Setenv("GOAUTH_MFA_ENCRYPTION_KEY", "from-env")
	if k, _ := accounts.LoadMFAKey(p); k != "from-env" {
		t.Fatal("env wins")
	}
}

func TestStoreRolesAndHashes(t *testing.T) {
	s := acctest.Store(t)
	if err := s.Create("alice", "alicepass1", accounts.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	a, err := s.Get("ALICE") // goauth names are case-insensitive
	if err != nil || a.Role != accounts.RoleAdmin || !a.Active || a.Name != "alice" {
		t.Fatalf("get: %+v %v", a, err)
	}
	if err := s.SetRole("alice", accounts.RoleUser); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.Get("alice"); a.Role != accounts.RoleUser {
		t.Fatalf("role: %q", a.Role)
	}
	// goddns's own argon2id hashes carry over (the legacy migration).
	h, _ := auth.Hash("bobpass123")
	if err := s.CreateWithHash("bob", h, accounts.RoleUser); err != nil {
		t.Fatal(err)
	}
	if err := s.Verify("bob", "bobpass123"); err != nil {
		t.Fatalf("migrated hash: %v", err)
	}
	if err := s.CreateWithHash("carol", "$2a$10$abcdefghijklmnopqrstuuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", accounts.RoleUser); err == nil ||
		!strings.Contains(err.Error(), "argon2id") {
		t.Fatalf("bcrypt must be refused: %v", err)
	}
	list, _ := s.List()
	if len(list) != 2 || list[0].Name != "alice" || list[1].Name != "bob" {
		t.Fatalf("list: %+v", list)
	}
}
