package service

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/chrismfz/goddns/internal/auth"
	"github.com/chrismfz/goddns/internal/config"
)

func TestLookupFollowsTheAccount(t *testing.T) {
	s, _, _, _ := newSvc(t, "")
	if err := s.UserAdd(who, "alice", "alicepass1", RoleUser); err != nil {
		t.Fatal(err)
	}
	p, fp1, ok := s.Lookup("alice")
	if !ok || p.Role != RoleUser || p.Name != "alice" {
		t.Fatalf("lookup: %+v %v", p, ok)
	}
	if _, _, ok := s.Lookup("nobody"); ok {
		t.Fatal("unknown login resolved")
	}
	// The fingerprint (CSRF binding) carries the role, so a role change moves
	// it at once. (A password change moves goauth's updated_at, whose
	// resolution is a second — but goauth ends the login's sessions then
	// anyway.) A disabled login doesn't resolve at all.
	s.UserSetRole(who, "alice", RoleAdmin)
	_, fp2, _ := s.Lookup("alice")
	if fp1 == fp2 {
		t.Fatalf("fingerprint did not move on a role change: %q", fp1)
	}
	if err := s.UserSetPassword(who, "alice", "newpass123"); err != nil {
		t.Fatal(err)
	}
	if err := s.Accounts.Verify("alice", "newpass123"); err != nil {
		t.Fatalf("new password: %v", err)
	}
	s.UserAdd(who, "keep", "keeppass12", RoleAdmin) // so disabling alice passes the guard
	s.UserSetDisabled(who, "alice", true)
	if _, _, ok := s.Lookup("alice"); ok {
		t.Fatal("disabled user still resolves")
	}
}

func TestUserRoleIsFailClosed(t *testing.T) {
	s, _, lines, conf := newSvc(t, "")
	s.ConfPath = conf
	u := Actor{User: "alice", Peer: "192.0.2.9", Role: RoleUser}
	none := Actor{User: "x"} // no role at all
	for _, a := range []Actor{u, none} {
		checks := map[string]error{}
		if a.Role == "" { // the user role gets these scoped (grants_test.go)
			_, checks["Zones"] = s.Zones(a)
			_, checks["NSVerdicts"] = s.NSVerdicts(a, nil)
			_, checks["DDNSList"] = s.DDNSList(a)
		}
		_, checks["Zone"] = s.Zone(a, "example", false)
		_, checks["History"] = s.History(a, "example")
		_, checks["Inventory"] = s.Inventory(a)
		_, checks["EditRecord"] = s.EditRecord(a, "example", ActionAdd, "a 60 IN A 1.1.1.1", true)
		_, checks["Restore"] = s.Restore(a, "example", 1, true)
		_, checks["DDNSGet"] = s.DDNSGet(a, "x")
		_, _, checks["DDNSAdd"] = s.DDNSAdd(a, "h.example", "example", 0)
		_, _, checks["DDNSRotate"] = s.DDNSRotate(a, "h.example")
		checks["DDNSDel"] = s.DDNSDel(a, "h.example")
		_, checks["TrafficMonthly"] = s.TrafficMonthly(a, 1)
		_, checks["TrafficDaily"] = s.TrafficDaily(a, 1)
		_, checks["VhostList"] = s.VhostList(a)
		_, checks["VhostGet"] = s.VhostGet(a, "h")
		_, checks["VhostSet"] = s.VhostSet(a, "h.example", config.ProxyRule{Upstream: "http://x"}, true)
		_, checks["VhostRemove"] = s.VhostRemove(a, "h.example", true)
		_, checks["Users"] = s.Users(a)
		checks["UserAdd"] = s.UserAdd(a, "eve", "evepass123", RoleAdmin)
		checks["UserSetRole"] = s.UserSetRole(a, "alice", RoleAdmin)
		checks["UserSetDisabled"] = s.UserSetDisabled(a, "alice", true)
		checks["UserSetPassword"] = s.UserSetPassword(a, "alice", "x12345678")
		checks["UserDel"] = s.UserDel(a, "alice")
		checks["UserResetMFA"] = s.UserResetMFA(a, "alice")
		for name, err := range checks {
			if !IsForbidden(err) {
				t.Errorf("%s as %q: want ErrForbidden, got %v", name, a.Role, err)
			}
		}
		if m := s.VhostManaged(a); len(m) != 0 {
			t.Errorf("VhostManaged leaked to %q", a.Role)
		}
	}
	if len(*lines) != 0 {
		t.Fatalf("a refused call audited: %v", *lines)
	}
}

func TestLastAdminGuard(t *testing.T) {
	s, _, _, _ := newSvc(t, "")
	if err := s.UserAdd(who, "alice", "alicepass1", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	alice := Actor{User: "alice", Role: RoleAdmin}
	for verb, err := range map[string]error{
		"demote":  s.UserSetRole(alice, "alice", RoleUser),
		"disable": s.UserSetDisabled(alice, "alice", true),
		"delete":  s.UserDel(alice, "alice"),
	} {
		if err == nil || err.Error() != "you can't "+verb+" your own account" {
			t.Errorf("%s self: %v", verb, err)
		}
	}
	// Someone else (the CLI) can't remove the last admin either.
	cli := Actor{User: "cli", Role: RoleAdmin}
	if err := s.UserDel(cli, "alice"); err == nil || !strings.Contains(err.Error(), "no admin") {
		t.Fatalf("deleting the last admin: %v", err)
	}
	s.UserAdd(cli, "bob", "bobpass123", RoleAdmin)
	if err := s.UserSetRole(cli, "alice", RoleUser); err != nil {
		t.Fatalf("demote with a second admin present: %v", err)
	}
	if err := s.UserDel(cli, "bob"); err == nil {
		t.Fatal("bob is now the last admin")
	}
	if ok, _ := s.HasAdminLogin(); !ok {
		t.Fatal("HasAdminLogin")
	}
}

func TestUserAddValidation(t *testing.T) {
	s, _, lines, _ := newSvc(t, "")
	cases := map[string]error{
		"bad name":   s.UserAdd(who, "Alice:x", "alicepass1", RoleUser),
		"bad role":   s.UserAdd(who, "alice", "alicepass1", "owner"),
		"short pass": s.UserAdd(who, "alice", "short", RoleUser),
	}
	for name, err := range cases {
		if !IsInvalid(err) {
			t.Errorf("%s: want InvalidError, got %v", name, err)
		}
	}
	if err := s.UserAdd(who, "", "", ""); !IsMissing(err) {
		t.Errorf("empty: want Missing, got %v", err)
	}
	s.UserAdd(who, "alice", "alicepass1", RoleUser)
	if err := s.UserAdd(who, "alice", "alicepass2", RoleUser); !IsInvalid(err) {
		t.Errorf("duplicate: %v", err)
	}
	if err := s.UserSetRole(who, "ghost", RoleUser); !IsInvalid(err) {
		t.Errorf("a missing user: %v", err)
	}
	if len(*lines) != 1 || !strings.Contains((*lines)[0], "user-add name=alice role=user") {
		t.Fatalf("audit: %v", *lines)
	}
	for _, l := range *lines {
		if strings.Contains(l, "alicepass") {
			t.Fatal("a password reached the audit log")
		}
	}
}

func TestChangeOwnPassword(t *testing.T) {
	s, _, _, _ := newSvc(t, "")
	s.UserAdd(who, "alice", "alicepass1", RoleUser)
	alice := Actor{User: "alice", Role: RoleUser}
	if err := s.ChangeOwnPassword(alice, "wrongpass1", "newpass123"); err != ErrWrongPassword {
		t.Fatalf("wrong current password: %v", err)
	}
	if err := s.ChangeOwnPassword(alice, "alicepass1", "short"); !IsInvalid(err) {
		t.Fatalf("policy: %v", err)
	}
	if err := s.ChangeOwnPassword(alice, "alicepass1", "newpass123"); err != nil {
		t.Fatal(err)
	}
	if err := s.Accounts.Verify("alice", "newpass123"); err != nil {
		t.Fatal("new password does not verify")
	}
	if err := s.ChangeOwnPassword(Actor{User: "ghost", Role: RoleAdmin}, "x", "newpass123"); !IsForbidden(err) {
		t.Fatalf("unknown login: %v", err)
	}
}

// Deleting a login removes what goddns keeps for it (grants, DDNS records,
// API tokens) so nothing comes back for a later login of the same name.
func TestUserDelPurgesGoddnsState(t *testing.T) {
	s, st, _, _ := newSvc(t, "")
	s.UserAdd(who, "alice", "alicepass1", RoleUser)
	if _, _, err := st.APITokenAdd("alice", "ci", nil, nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := st.GrantAdd("alice", "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := s.UserDel(who, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Accounts.Get("alice"); err == nil {
		t.Fatal("login still in goauth")
	}
	if toks, _ := st.APITokenList("alice"); len(toks) != 0 {
		t.Fatalf("tokens left: %v", toks)
	}
	if g, _ := st.GrantsFor("alice"); len(g) != 0 {
		t.Fatalf("grants left: %v", g)
	}
}

func TestAuditSanitizesNames(t *testing.T) {
	s, _, lines, _ := newSvc(t, "")
	s.Audit(Actor{User: "x peer=1.2.3.4 login-ok\nadmin-audit user=chris", Peer: "?"}, "login-failed")
	s.Audit(Actor{User: "", Peer: "192.0.2.1"}, "login-failed")
	if strings.ContainsAny((*lines)[0], "\n") || strings.Count((*lines)[0], "=") != 2 || strings.Count((*lines)[0], " ") != 3 {
		t.Fatalf("crafted name forged audit fields: %q", (*lines)[0])
	}
	if (*lines)[1] != `admin-audit user="" peer=192.0.2.1 login-failed` {
		t.Fatalf("empty user: %q", (*lines)[1])
	}
}

// The one-time move of goddns.db's old users table into goauth: argon2id
// logins keep their password, a bcrypt one gets an unknown password (an
// admin sets one), disabled stays disabled, and a second run changes nothing.
func TestMigrateLegacyUsers(t *testing.T) {
	s, st, lines, _ := newSvc(t, "")
	argon, _ := auth.Hash("alicepass1")
	bc, _ := bcrypt.GenerateFromPassword([]byte("ilipass123"), bcrypt.MinCost)
	argonOff, _ := auth.Hash("offpass123")
	for _, u := range [][3]string{{"alice", argon, RoleAdmin}, {"ilias", string(bc), RoleAdmin}, {"off", argonOff, RoleUser}} {
		if _, err := st.UserAdd(u[0], u[1], u[2]); err != nil {
			t.Fatal(err)
		}
	}
	st.UserSetDisabled("off", true)

	res, err := s.MigrateLegacyUsers(st)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"alice": "migrated", "ilias": "needs-password", "off": "migrated"}
	if len(res) != 3 {
		t.Fatalf("results: %+v", res)
	}
	for _, r := range res {
		if want[r.Name] != r.Action {
			t.Fatalf("%s: %s, want %s", r.Name, r.Action, want[r.Name])
		}
	}
	if err := s.Accounts.Verify("alice", "alicepass1"); err != nil {
		t.Fatalf("alice keeps her password: %v", err)
	}
	if err := s.Accounts.Verify("ilias", "ilipass123"); err == nil {
		t.Fatal("a bcrypt password can't carry over")
	}
	if p, _, ok := s.Lookup("ilias"); !ok || p.Role != RoleAdmin {
		t.Fatalf("ilias keeps name and role: %+v %v", p, ok)
	}
	if _, _, ok := s.Lookup("off"); ok {
		t.Fatal("a disabled login must stay disabled")
	}
	if !strings.Contains(strings.Join(*lines, "\n"), "user-migrate name=ilias role=admin result=needs-password") {
		t.Fatalf("audit: %v", *lines)
	}
	// Idempotent; the old table is untouched (rollback keeps working).
	res, _ = s.MigrateLegacyUsers(st)
	for _, r := range res {
		if r.Action != "exists" {
			t.Fatalf("second run: %+v", r)
		}
	}
	if old, _ := st.UserList(); len(old) != 3 {
		t.Fatalf("old table changed: %v", old)
	}
	// An admin sets ilias a password; it works.
	if err := s.UserSetPassword(who, "ilias", "fresh-pass-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Accounts.Verify("ilias", "fresh-pass-1"); err != nil {
		t.Fatal(err)
	}
}
