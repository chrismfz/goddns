package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/accounts"
	"github.com/chrismfz/goddns/internal/service"
	"github.com/chrismfz/goddns/internal/store"
)

func TestDDNSForNoteAndActivity(t *testing.T) {
	h, st := newHandler(t, mkConfig(t, ""))
	if err := h.svc.Accounts.Create("kim", "kimpass1234", accounts.RoleUser); err != nil {
		t.Fatal(err)
	}
	cookie, csrf := login(t, h), h.csrfFor("admin")
	add := func(f map[string]string) *httptest.ResponseRecorder {
		f["zone"], f["ttl"], f["csrf"] = "ddns.myip.gr", "60", csrf
		return do(h, "POST", "/ddns/add", "127.0.0.1:1", f, cookie)
	}
	// staff must say whom it is for
	if rr := add(map[string]string{"fqdn": "lake", "note": "  "}); !strings.Contains(rr.Body.String(), "Say whom the name is for") {
		t.Fatalf("add for nobody: %s", rr.Body.String())
	}
	if _, err := st.Get("lake.ddns.myip.gr"); err == nil {
		t.Fatal("made anyway")
	}
	if rr := add(map[string]string{"fqdn": "lake", "note": "<b>site</b>", "for": "kim"}); rr.Code != 200 || !strings.Contains(rr.Body.String(), "Save it now") {
		t.Fatalf("add: %d %s", rr.Code, rr.Body.String())
	}
	r, _ := st.Get("lake.ddns.myip.gr")
	if err := st.MarkSeen(r.ID, store.Client{Peer: "198.51.100.9", Proto: "simple", Agent: "MikroTik/7"}); err != nil {
		t.Fatal(err)
	}
	has := func(path string, c *http.Cookie, yes, no []string) {
		t.Helper()
		b := do(h, "GET", path, "127.0.0.1:1", nil, c).Body.String()
		for _, w := range yes {
			if !strings.Contains(b, w) {
				t.Errorf("%s lacks %q", path, w)
			}
		}
		for _, w := range no {
			if strings.Contains(b, w) {
				t.Errorf("%s shows %q", path, w)
			}
		}
	}
	has("/ddns", cookie, []string{">Created by</th>", ">For</th>", `<a href="/users">kim</a>`, "&lt;b&gt;site&lt;/b&gt;", "web UI", "198.51.100.9"}, []string{"<b>site</b>"})
	has("/ddns?name=lake.ddns.myip.gr", cookie, []string{"About this name", "MikroTik/7", `action="/ddns/note"`}, nil)

	// the login it is for: its name, nothing of staff's
	kim := signIn(t, h, "kim", "kimpass1234")
	for _, p := range []string{"/", "/ddns", "/ddns?name=lake.ddns.myip.gr"} {
		has(p, kim, []string{"lake.ddns.myip.gr"}, []string{"site", "Created by", "About this name", "/activity", "/ddns/note", `name="for"`})
	}
	if rr := do(h, "GET", "/activity", "127.0.0.1:1", nil, kim); rr.Code != http.StatusForbidden {
		t.Errorf("activity as a user: %d", rr.Code)
	}

	// the note is edited in place
	if rr := do(h, "POST", "/ddns/note", "127.0.0.1:1", map[string]string{"fqdn": "lake.ddns.myip.gr.", "note": "x"}, cookie); rr.Code != http.StatusBadRequest {
		t.Errorf("note without csrf: %d", rr.Code)
	}
	if rr := do(h, "POST", "/ddns/note", "127.0.0.1:1", map[string]string{"fqdn": "lake.ddns.myip.gr.", "note": "Iowa office", "csrf": csrf}, cookie); rr.Code != http.StatusSeeOther {
		t.Errorf("note: %d", rr.Code)
	}

	// both spellings of the name find all that was done to it
	for _, q := range []string{"lake.ddns.myip.gr", "lake.ddns.myip.gr."} {
		has("/activity?q="+q, cookie, []string{"ddns-add", "name-grant-add", "ddns-note", "Iowa office", "&lt;b&gt;site&lt;/b&gt;"}, []string{"login-ok</b>", "<b>site</b>"})
	}
	has("/activity?user=kim", cookie, []string{"<b>login-ok</b>"}, []string{"ddns-add"})

	// paging
	for range activityPageSize {
		h.svc.Audit(service.Actor{User: "bulk"}, "x")
	}
	has("/activity?user=bulk", cookie, nil, []string{"Older"})
	has("/activity", cookie, []string{"Older"}, []string{"Newer"})
	has("/activity?page=2", cookie, []string{"Newer", "ddns-add"}, []string{"Older"})
}
