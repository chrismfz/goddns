package api

import (
	"net/http"
	"slices"
	"strconv"

	"github.com/chrismfz/goddns/internal/service"
)

// insights is GET /api/v1/insights?d=domain for a token (any scope).
func (h *Handler) insights(w http.ResponseWriter, r *http.Request, c ctxActor) {
	res, err := h.svc.Insights(c.a, r.URL.Query().Get("d"), r.URL.Query().Get("fresh") == "1")
	if err != nil {
		writeOpErr(w, c, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// publicInsights is the same without a token, when [insights] public is on,
// within its per-address and total quotas.
func (h *Handler) publicInsights(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if public, _ := h.svc.InsightsPublic(); !public {
		w.Header().Set("WWW-Authenticate", `Bearer realm="goddns"`)
		writeErr(w, http.StatusUnauthorized, "missing bearer token")
		return
	}
	ip := h.clientIP(r)
	if ip == nil {
		writeErr(w, http.StatusBadRequest, "no client address: the reverse proxy must send X-Forwarded-For")
		return
	}
	res, err := h.svc.PublicInsights(ip, r.URL.Query().Get("d"))
	switch {
	case service.IsRateLimited(err):
		w.Header().Set("Retry-After", strconv.Itoa(600))
		writeErr(w, http.StatusTooManyRequests, err.Error())
	case service.IsInvalid(err):
		writeErr(w, http.StatusBadRequest, err.Error())
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "the check failed; try again")
	default:
		writeJSON(w, http.StatusOK, res)
	}
}

// insightsCORS lets the listed origins' pages read the JSON (GET only, no
// credentials: the public answer, or a token the page holds itself).
func (h *Handler) insightsCORS(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return
	}
	if _, cors := h.svc.InsightsPublic(); slices.Contains(cors, origin) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Add("Vary", "Origin")
	}
}
