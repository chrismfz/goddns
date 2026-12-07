package service

import (
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/store"
)

var liakos = Actor{User: "liakos", Peer: "192.0.2.9", Role: RoleUser}

func hasLine(lines []string, sub string) bool {
	for _, l := range lines {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

// An admin assigns one DynDNS name; the login sees and rotates it, can't
// delete it, and nobody else sees it.
func TestNameGrantDDNS(t *testing.T) {
	s, st, lines, _ := newSvc(t, "")
	if err := s.Accounts.Create("liakos", "correct-horse-battery-9", RoleUser); err != nil {
		t.Fatal(err)
	}
	if err := s.Accounts.Create("other", "correct-horse-battery-9", RoleUser); err != nil {
		t.Fatal(err)
	}
	_, tok, _ := st.Add("liakos.ddns.example", "ddns.example", 60) // an admin's record
	st.Add("office.ddns.example", "ddns.example", 60)

	if err := s.NameGrant(liakos, "liakos", NameKindDDNS, "liakos.ddns.example"); err != ErrForbidden {
		t.Fatalf("a user can't grant: %v", err)
	}
	if err := s.NameGrant(who, "liakos", NameKindDDNS, "nope.ddns.example"); !IsInvalid(err) {
		t.Fatalf("unknown name: %v", err)
	}
	if err := s.NameGrant(who, "ghost", NameKindDDNS, "liakos.ddns.example"); !IsInvalid(err) {
		t.Fatalf("unknown login: %v", err)
	}
	if err := s.NameGrant(who, "liakos", "zone", "liakos.ddns.example"); !IsInvalid(err) {
		t.Fatalf("bad kind: %v", err)
	}
	if err := s.NameGrant(who, "liakos", NameKindDDNS, "Liakos.DDNS.example."); err != nil {
		t.Fatal(err)
	}
	if !hasLine(*lines, "name-grant-add user=liakos kind=ddns name=liakos.ddns.example") {
		t.Fatalf("audit: %q", *lines)
	}

	recs, err := s.DDNSList(liakos)
	if err != nil || len(recs) != 1 || recs[0].FQDN != "liakos.ddns.example." {
		t.Fatalf("list: %+v %v", recs, err)
	}
	if as, _ := s.DDNSAssigned(liakos); !as["liakos.ddns.example"] {
		t.Fatalf("assigned: %v", as)
	}
	if _, err := s.DDNSGet(liakos, "office.ddns.example"); err != ErrForbidden {
		t.Fatalf("a name not assigned: %v", err)
	}
	other := Actor{User: "other", Role: RoleUser}
	if recs, _ := s.DDNSList(other); len(recs) != 0 {
		t.Fatalf("other user sees: %+v", recs)
	}

	_, tok2, err := s.DDNSRotate(liakos, "liakos.ddns.example")
	if err != nil || tok2 == "" || tok2 == tok {
		t.Fatalf("rotate: %v", err)
	}
	if !hasLine(*lines, "user=liakos peer=192.0.2.9 ddns-rotate fqdn=liakos.ddns.example. via=name-grant") {
		t.Fatalf("rotate audit: %q", *lines)
	}
	if err := s.DDNSDel(liakos, "liakos.ddns.example"); err != ErrForbidden {
		t.Fatalf("an assigned name can't be deleted by the user: %v", err)
	}
	// the record has no owner: its token works whatever happens to grants
	if ok, err := s.DDNSTokenAllowed(store.Record{FQDN: "liakos.ddns.example.", Zone: "ddns.example."}); !ok || err != nil {
		t.Fatalf("unowned token: %v %v", ok, err)
	}

	// revoke, replacing the token: the old one stops, the new one is returned
	newTok, err := s.NameRevoke(who, "liakos", NameKindDDNS, "liakos.ddns.example", true)
	if err != nil || newTok == "" {
		t.Fatalf("revoke: %q %v", newTok, err)
	}
	if _, err := st.Lookup(tok2); err != store.ErrNotFound {
		t.Fatalf("liakos's token must stop after revoke+rotate: %v", err)
	}
	if _, err := st.Lookup(newTok); err != nil {
		t.Fatalf("new token: %v", err)
	}
	if !hasLine(*lines, "name-grant-del user=liakos kind=ddns name=liakos.ddns.example rotated=true") {
		t.Fatalf("revoke audit: %q", *lines)
	}
	if recs, _ := s.DDNSList(liakos); len(recs) != 0 {
		t.Fatalf("after revoke: %+v", recs)
	}
	if _, err := s.NameRevoke(who, "liakos", NameKindDDNS, "liakos.ddns.example", true); !IsInvalid(err) {
		t.Fatalf("revoke twice: %v", err)
	}

	// keep the token
	s.NameGrant(who, "liakos", NameKindDDNS, "liakos.ddns.example")
	if tk, err := s.NameRevoke(who, "liakos", NameKindDDNS, "liakos.ddns.example", false); err != nil || tk != "" {
		t.Fatalf("revoke keeping the token: %q %v", tk, err)
	}
	if _, err := st.Lookup(newTok); err != nil {
		t.Fatalf("kept token: %v", err)
	}

	// an admin deleting the name drops its grants
	s.NameGrant(who, "liakos", NameKindDDNS, "liakos.ddns.example")
	if err := s.DDNSDel(who, "liakos.ddns.example"); err != nil {
		t.Fatal(err)
	}
	if g, _ := st.NameGrantsFor("liakos"); len(g) != 0 {
		t.Fatalf("grants survived the record: %+v", g)
	}
	if !hasLine(*lines, "name-grant-drop kind=ddns name=liakos.ddns.example reason=record-deleted count=1") {
		t.Fatalf("drop audit: %q", *lines)
	}
}

// A zone grant and a name grant add up; revoking one leaves the other. A
// user's own record keeps its Delete; an assigned admin record has none.
func TestNameGrantOverlapsZoneGrant(t *testing.T) {
	s, st, _, _ := newSvc(t, "")
	s.Accounts.Create("liakos", "correct-horse-battery-9", RoleUser)
	st.GrantAdd("liakos", "ddns.example")
	st.AddFor("liakos", "own.ddns.example", "ddns.example", 60)
	st.Add("staff.ddns.example", "ddns.example", 60)

	if recs, _ := s.DDNSList(liakos); len(recs) != 1 {
		t.Fatalf("a zone grant alone must not show the admin's record: %+v", recs)
	}
	s.NameGrant(who, "liakos", NameKindDDNS, "staff.ddns.example")
	if recs, _ := s.DDNSList(liakos); len(recs) != 2 {
		t.Fatalf("zone + name: %+v", recs)
	}
	as, _ := s.DDNSAssigned(liakos)
	if !as["staff.ddns.example"] || as["own.ddns.example"] {
		t.Fatalf("assigned marks: %v", as)
	}
	st.GrantDel("liakos", "ddns.example")
	recs, _ := s.DDNSList(liakos)
	if len(recs) != 1 || recs[0].FQDN != "staff.ddns.example." {
		t.Fatalf("after the zone revoke only the assigned name stays: %+v", recs)
	}
	// own record + name grant on it (zone gone): the token still works
	s.NameGrant(who, "liakos", NameKindDDNS, "own.ddns.example")
	if ok, err := s.DDNSTokenAllowed(store.Record{FQDN: "own.ddns.example.", Zone: "ddns.example.", Owner: "liakos"}); !ok || err != nil {
		t.Fatalf("owned record held by name grant: %v %v", ok, err)
	}
	if err := s.DDNSDel(liakos, "own.ddns.example"); err != ErrForbidden {
		t.Fatalf("held only by name grant now: no delete, got %v", err)
	}
}

// A proxy host grant: the user sees the host and turns it off and on; it
// can't edit it, and a goddns.conf host can't be switched.
func TestNameGrantProxy(t *testing.T) {
	s, st, lines, conf := newSvc(t, "[proxy.\"base.example\"]\nupstream = \"http://10.0.0.9:80\"\n")
	s.ConfPath = conf
	reloads := 0
	s.Reload = func() { reloads++ }
	s.Accounts.Create("liakos", "correct-horse-battery-9", RoleUser)
	rule := config.ProxyRule{Upstream: "http://10.0.0.5:80", Allow: []string{"192.0.2.0/24"}}
	if _, err := s.VhostSet(who, "nas.example", rule, true); err != nil {
		t.Fatal(err)
	}
	if err := s.NameGrant(who, "liakos", NameKindProxy, "missing.example"); !IsInvalid(err) {
		t.Fatalf("unknown host: %v", err)
	}
	if err := s.NameGrant(who, "liakos", NameKindProxy, "NAS.example"); err != nil {
		t.Fatal(err)
	}
	if err := s.NameGrant(who, "liakos", NameKindProxy, "base.example"); err != nil {
		t.Fatal(err)
	}
	mine, err := s.MyVhosts(liakos)
	if err != nil || len(mine) != 2 {
		t.Fatalf("my vhosts: %+v %v", mine, err)
	}
	if _, err := s.MyVhosts(who); err != ErrForbidden {
		t.Fatalf("admin uses VhostList: %v", err)
	}
	if _, err := s.VhostSet(liakos, "nas.example", rule, true); err != ErrForbidden {
		t.Fatalf("a user can't edit the host: %v", err)
	}
	if _, err := s.VhostRemove(liakos, "nas.example", true); err != ErrForbidden {
		t.Fatalf("a user can't remove the host: %v", err)
	}
	if _, err := s.VhostSetDisabled(Actor{User: "other", Role: RoleUser}, "nas.example", true, true); err != ErrForbidden {
		t.Fatalf("not assigned: %v", err)
	}
	if _, err := s.VhostSetDisabled(liakos, "base.example", true, true); !IsInvalid(err) {
		t.Fatalf("goddns.conf host must be refused: %v", err)
	}
	before := reloads
	if _, err := s.VhostSetDisabled(liakos, "nas.example", true, true); err != nil {
		t.Fatal(err)
	}
	e, err := s.VhostGet(who, "nas.example")
	if err != nil || !e.Rule.Disabled || e.Rule.Upstream != rule.Upstream || len(e.Rule.Allow) != 1 {
		t.Fatalf("disabled, rest unchanged: %+v %v", e, err)
	}
	if reloads != before+1 || !hasLine(*lines, "user=liakos peer=192.0.2.9 vhost-disable host=nas.example via=name-grant") {
		t.Fatalf("reload/audit: %d %q", reloads, *lines)
	}
	if _, err := s.VhostSetDisabled(liakos, "nas.example", false, true); err != nil {
		t.Fatal(err)
	}
	if e, _ := s.VhostGet(who, "nas.example"); e.Rule.Disabled {
		t.Fatal("enable didn't take")
	}
	// removing the host drops its grants
	if _, err := s.VhostRemove(who, "nas.example", true); err != nil {
		t.Fatal(err)
	}
	if g, _ := st.NameGrantsFor("liakos"); len(g) != 1 || g[0].Name != "base.example" {
		t.Fatalf("grants after host removal: %+v", g)
	}
	if !hasLine(*lines, "name-grant-drop kind=proxy name=nas.example reason=host-removed count=1") {
		t.Fatalf("drop audit: %q", *lines)
	}
	// Users() carries them
	us, err := s.Users(who)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range us {
		if u.Name == "liakos" && (len(u.Names.Proxy) != 1 || u.Names.Proxy[0] != "base.example") {
			t.Fatalf("Users names: %+v", u.Names)
		}
	}
}

// A grant left behind by a delete that bypassed the service (or a login's
// purge) never comes back to life on a name made again later.
func TestNameGrantNoRevival(t *testing.T) {
	s, st, lines, conf := newSvc(t, "")
	s.ConfPath = conf
	s.Reload = func() {}
	s.Accounts.Create("alice", "correct-horse-battery-9", RoleUser)
	s.Accounts.Create("bob", "correct-horse-battery-9", RoleUser)

	// alice's own record, assigned to bob too; deleting alice drops bob's grant
	st.AddFor("alice", "cam.ddns.example", "ddns.example", 60)
	if err := s.NameGrant(who, "bob", NameKindDDNS, "cam.ddns.example"); err != nil {
		t.Fatal(err)
	}
	if err := st.PurgeUser("alice"); err != nil {
		t.Fatal(err)
	}
	if g, _ := st.NameGrantsFor("bob"); len(g) != 0 {
		t.Fatalf("bob kept a grant on the purged login's record: %+v", g)
	}

	// a stale grant (record deleted behind the service's back) is cleared
	// when the name is made again
	st.Add("gw.ddns.example", "ddns.example", 60)
	s.NameGrant(who, "bob", NameKindDDNS, "gw.ddns.example")
	st.Del("gw.ddns.example") // e.g. an old CLI
	if _, _, err := s.DDNSAdd(who, "gw.ddns.example", "ddns.example", 0); err != nil {
		t.Fatal(err)
	}
	if recs, _ := s.DDNSList(Actor{User: "bob", Role: RoleUser}); len(recs) != 0 {
		t.Fatalf("revived grant: %+v", recs)
	}
	if !hasLine(*lines, "name-grant-drop kind=ddns name=gw.ddns.example reason=name-created count=1") {
		t.Fatalf("audit: %q", *lines)
	}

	// same for a proxy host whose fragment was removed by hand
	if _, err := s.VhostSet(who, "nas.example", config.ProxyRule{Upstream: "http://10.0.0.5:80"}, true); err != nil {
		t.Fatal(err)
	}
	s.NameGrant(who, "bob", NameKindProxy, "nas.example")
	st.NameGrantAdd("bob", NameKindProxy, "nas.example", "x")        // still there
	if _, err := s.vhostEditor().Remove("nas.example"); err != nil { // behind the service
		t.Fatal(err)
	}
	if _, err := s.VhostSet(who, "nas.example", config.ProxyRule{Upstream: "http://10.0.0.6:80"}, true); err != nil {
		t.Fatal(err)
	}
	if g, _ := st.NameGrantsFor("bob"); len(g) != 0 {
		t.Fatalf("revived proxy grant: %+v", g)
	}

	// revoke spelled differently finds the grant
	s.NameGrant(who, "bob", NameKindProxy, "nas.example")
	if _, err := s.NameRevoke(who, "BOB", NameKindProxy, "NAS.example.", false); err != nil {
		t.Fatalf("mixed-case revoke: %v", err)
	}
}

// Proxy hosts can only be assigned where vhost editing is on (a user's
// proxy page needs it).
func TestNameGrantProxyNeedsEditing(t *testing.T) {
	s, _, _, _ := newSvc(t, "[proxy.\"base.example\"]\nupstream = \"http://10.0.0.9:80\"\n")
	s.Accounts.Create("bob", "correct-horse-battery-9", RoleUser)
	if err := s.NameGrant(who, "bob", NameKindProxy, "base.example"); err == nil {
		t.Fatal("assigning a proxy host with editing off must fail")
	}
}
