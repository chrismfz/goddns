package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/insights"
	"github.com/chrismfz/goddns/internal/service"
)

func TestInsightsAPI(t *testing.T) {
	f := newFixture(t)
	f.svc.Checker = func() *insights.Checker { // no network
		return &insights.Checker{Resolver: "x:53", Roots: []string{"r:53"},
			Exchange: func(context.Context, *dns.Msg, string, bool) (*dns.Msg, error) { return nil, errors.New("offline") }}
	}
	// public off: a token is needed
	if code, _ := f.do(t, "GET", "/api/v1/insights?d=example.org", "", ""); code != http.StatusUnauthorized {
		t.Fatalf("public off: %d", code)
	}
	tok := f.userWithToken(t, "alice", []string{service.ScopeZonesRead}, nil)
	code, out := f.do(t, "GET", "/api/v1/insights?d=example.org", tok, "")
	if code != 200 || out["domain"] != "example.org" || out["errors"] != float64(1) {
		t.Fatalf("token: %d %v", code, out)
	}
	if code, _ := f.do(t, "GET", "/api/v1/insights?d=a+b", tok, ""); code != http.StatusBadRequest {
		t.Fatalf("bad name: %d", code)
	}

	// public on: no token, within the quota per address
	f.cfg.Insights.Public, f.cfg.Insights.PerHour, f.cfg.Insights.TotalPerHour = true, 2, 100
	f.cfg.Insights.CORS = []string{"https://www.example.net"}
	if code, out := f.do(t, "GET", "/api/v1/insights?d=example.net", "", ""); code != 200 || out["domain"] != "example.net" || out["served_here"] != nil {
		t.Fatalf("public: %d %v", code, out)
	}
	f.do(t, "GET", "/api/v1/insights?d=example.net", "", "") // cached: free
	if code, _ := f.do(t, "GET", "/api/v1/insights?d=example.info", "", ""); code != 200 {
		t.Fatalf("second check: %d", code)
	}
	if code, out := f.do(t, "GET", "/api/v1/insights?d=example.biz", "", ""); code != http.StatusTooManyRequests {
		t.Fatalf("third check: %d %v", code, out)
	}
	f.peer = "203.0.113.11" // another address has its own quota
	if code, _ := f.do(t, "GET", "/api/v1/insights?d=example.biz", "", ""); code != 200 {
		t.Fatalf("other address: %d", code)
	}

	// CORS only for the listed origin
	req := httptest.NewRequest("GET", "/api/v1/insights?d=example.net", nil)
	req.Header.Set("Origin", "https://www.example.net")
	rr := httptest.NewRecorder()
	f.h.ServeHTTP(rr, req)
	if rr.Header().Get("Access-Control-Allow-Origin") != "https://www.example.net" {
		t.Fatalf("cors: %v", rr.Header())
	}
	req.Header.Set("Origin", "https://evil.example")
	rr = httptest.NewRecorder()
	f.h.ServeHTTP(rr, req)
	if rr.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("cors for an unlisted origin")
	}
}
