package service

import (
	"log"
	"regexp"
	"strings"
	"time"

	"github.com/chrismfz/goddns/internal/store"
)

// Activity: every audited action (Audit) is also kept in goddns.db, so "who
// did this, and when" has an answer after the log file has rotated away.

// ActivityKeep is how long actions are kept.
const ActivityKeep = 2 * 365 * 24 * time.Hour

// keepAudit stores one audited action, best-effort: the log line is written
// either way. What an unauthenticated visitor causes (user "?": failed
// logins, refused requests) stays in the log only, or anyone could fill the
// database. The log line holds the text whole; here it is cut (capAudit).
func (s *Service) keepAudit(a Actor, msg string) {
	if s.store == nil || a.User == "" || a.User == "?" {
		return
	}
	action, detail, _ := strings.Cut(capAudit(msg), " ")
	safe := func(v string) string { // as in the log line (ParseAuditLine must read back the same)
		if v == "" {
			return ""
		}
		return auditSafe(v)
	}
	if err := s.store.AuditAdd(store.AuditEntry{User: safe(a.User), Via: safe(a.Via), Peer: safe(a.Peer),
		Action: action, Detail: detail}); err != nil {
		logf := s.Logf
		if logf == nil {
			logf = log.Printf
		}
		logf("warning: action not kept for the Activity page (it is in the log): %v", err)
	}
}

// maxAuditLen bounds the text kept of one action, in bytes: a refused record
// is audited with what was typed, which may be megabytes.
const maxAuditLen = 4096

func capAudit(msg string) string {
	if len(msg) <= maxAuditLen {
		return msg
	}
	return strings.ToValidUTF8(msg[:maxAuditLen], "") + "…"
}

// Activity lists the kept actions f picks, newest first (admin only).
func (s *Service) Activity(a Actor, f store.AuditFilter) ([]store.AuditEntry, error) {
	if err := s.requireAdmin(a); err != nil {
		return nil, err
	}
	f.Text, f.User = strings.TrimSpace(f.Text), strings.TrimSpace(f.User)
	if f.Limit <= 0 {
		f.Limit = 100
	}
	f.Limit = min(f.Limit, 1000)
	f.Offset = max(f.Offset, 0)
	return s.store.AuditList(f)
}

// auditLine is an admin-audit line as Audit writes it, with the standard
// logger's stamp: "2026/12/17 02:07:16 admin-audit user=x [auth=y] peer=z
// action details" (auth= was via= before December 2026).
var auditLine = regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) admin-audit user=(\S+)(?: (?:auth|via)=(\S+))? peer=(\S+) (\S+)(?: (.*))?$`)

// ParseAuditLine reads one line of an old log file; ok is false for any line
// that isn't an action Audit would have kept. The stamp is local time.
func ParseAuditLine(line string, loc *time.Location) (store.AuditEntry, bool) {
	m := auditLine.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
	if m == nil || m[2] == "?" || m[2] == `""` {
		return store.AuditEntry{}, false
	}
	at, err := time.ParseInLocation("2006/01/02 15:04:05", m[1], loc)
	if err != nil {
		return store.AuditEntry{}, false
	}
	peer := m[4]
	if peer == `""` {
		peer = ""
	}
	// as keepAudit stores it, or an action kept already would look new
	msg := m[5]
	if m[6] != "" {
		msg += " " + m[6]
	}
	action, detail, _ := strings.Cut(capAudit(auditLineText(msg)), " ")
	return store.AuditEntry{At: at, User: m[2], Via: m[3], Peer: peer, Action: action, Detail: detail}, true
}

// ActivityImport keeps actions read from old log files (admin only): how
// many were new, and how many DynDNS names got their creator filled in.
func (s *Service) ActivityImport(a Actor, entries []store.AuditEntry) (added, names int64, err error) {
	if err := s.requireAdmin(a); err != nil {
		return 0, 0, err
	}
	added, names, err = s.store.AuditImport(entries)
	if err == nil {
		s.Audit(a, "activity-import read=%d added=%d names=%d", len(entries), added, names)
	}
	return added, names, err
}
