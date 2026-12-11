package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/chrismfz/goddns/internal/config"
)

func TestRedirectURL(t *testing.T) {
	for _, c := range []struct {
		target, in string
		keep       bool
		want       string
	}{
		{"https://www.example.net", "/shop?id=7", false, "https://www.example.net"},
		{"https://www.example.net", "/shop?id=7", true, "https://www.example.net/shop?id=7"},
		{"https://www.example.net", "/", true, "https://www.example.net/"},
		{"https://www.example.net/", "/a/b", true, "https://www.example.net/a/b"},
		{"https://www.example.net/base/", "/a", true, "https://www.example.net/base/a"},
		{"https://www.example.net/landing?src=parked", "/x?y=1", true, "https://www.example.net/landing/x?src=parked&y=1"},
		{"https://www.example.net/landing?src=parked", "/", true, "https://www.example.net/landing?src=parked"},
		{"https://www.example.net", "/a%2Fb", true, "https://www.example.net/a%2Fb"},
	} {
		tu, _ := url.Parse(c.target)
		in, _ := url.ParseRequestURI(c.in)
		if got := redirectURL(tu, in, c.keep); got != c.want {
			t.Errorf("%s + %s keep=%t: %s, want %s", c.target, c.in, c.keep, got, c.want)
		}
	}
}

// A redirect host answers with its code and target over https; plain http
// goes straight to the target when the host is open, through https when it
// has gates.
func TestRedirectHost(t *testing.T) {
	p := newProxy(t, map[string]config.ProxyRule{
		"parked.example.net": {Redirect: "https://www.example.net", KeepPath: true},
		"temp.example.net":   {Redirect: "https://www.example.net/sale", RedirectCode: 302},
		"gated.example.net":  {Redirect: "https://www.example.net", Allow: []string{"10.0.0.0/8"}},
	})
	get := func(h http.Handler, host, path, remote string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Host, r.RemoteAddr = host, remote
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		return rr
	}
	if rr := get(p, "parked.example.net", "/shop?id=7", "192.0.2.5:1"); rr.Code != 301 || rr.Header().Get("Location") != "https://www.example.net/shop?id=7" {
		t.Errorf("https: %d %q", rr.Code, rr.Header().Get("Location"))
	}
	if rr := get(p, "temp.example.net", "/x", "192.0.2.5:1"); rr.Code != 302 || rr.Header().Get("Location") != "https://www.example.net/sale" {
		t.Errorf("302: %d %q", rr.Code, rr.Header().Get("Location"))
	}
	if rr := get(p, "gated.example.net", "/", "192.0.2.5:1"); rr.Code != http.StatusForbidden {
		t.Errorf("gated, outside: %d", rr.Code)
	}
	if rr := get(p, "gated.example.net", "/", "10.1.2.3:1"); rr.Code != 301 {
		t.Errorf("gated, inside: %d", rr.Code)
	}
	plain := p.RedirectHandler("443")
	if rr := get(plain, "parked.example.net", "/a?b=1", "192.0.2.5:1"); rr.Code != 301 || rr.Header().Get("Location") != "https://www.example.net/a?b=1" {
		t.Errorf("http, open: %d %q", rr.Code, rr.Header().Get("Location"))
	}
	if st := p.Stats(); !hasRequests(st, "parked.example.net") {
		t.Errorf("an http redirect isn't counted: %+v", st)
	}
	if rr := get(plain, "gated.example.net", "/a", "192.0.2.5:1"); rr.Code != http.StatusTemporaryRedirect || rr.Header().Get("Location") != "https://gated.example.net/a" {
		t.Errorf("http, gated: %d %q", rr.Code, rr.Header().Get("Location"))
	}

	// replacing a redirect host (no transport) with a proxy and back is fine
	if err := p.Update(&config.Config{Proxy: map[string]config.ProxyRule{"parked.example.net": {Upstream: "http://10.0.0.1"}}}); err != nil {
		t.Fatal(err)
	}
	if err := p.Update(&config.Config{Proxy: map[string]config.ProxyRule{"parked.example.net": {Redirect: "https://www.example.net"}}}); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRedirectRule(t *testing.T) {
	ok := config.ProxyRule{Redirect: "https://www.example.net/x", RedirectCode: 308, KeepPath: true, Allow: []string{"10.0.0.0/8"}}
	if err := ValidateRule("parked.example.net", ok); err != nil {
		t.Fatal(err)
	}
	for why, r := range map[string]config.ProxyRule{
		"points back at":     {Redirect: "https://parked.example.net/other"},
		"http(s)://":         {Redirect: "ftp://www.example.net"},
		"not both":           {Redirect: "https://www.example.net", Upstream: "http://10.0.0.1"},
		"redirect_code":      {Redirect: "https://www.example.net", RedirectCode: 303},
		"console_ports":      {Redirect: "https://www.example.net", ConsolePorts: []int{5900}},
		"no credentials":     {Redirect: "https://u:p@www.example.net"},
		"allow":              {Redirect: "https://www.example.net", Allow: []string{"nope"}},
		"for redirect hosts": {Upstream: "http://10.0.0.1", KeepPath: true},
	} {
		if err := ValidateRule("parked.example.net", r); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", why, err)
		}
	}
}

func hasRequests(st []HostStat, host string) bool {
	for _, s := range st {
		if s.Host == host && s.Requests > 0 {
			return true
		}
	}
	return false
}
