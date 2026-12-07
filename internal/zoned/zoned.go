// Package zoned is the Phase-4 Stage-4 privileged write helper (design option b).
// The unprivileged goddns daemon (admin UI) never writes /var/named or runs
// rndc; instead it sends a STRUCTURED record op over a unix socket to this
// helper, which runs as root, RE-VALIDATES everything from its own config
// (never trusting the client), and performs the file edit + reload. So a
// compromised internet-facing daemon can at most request a single record edit on
// an already-enabled static zone — it never holds a file descriptor into the
// zone directory.
package zoned

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"syscall"
	"time"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/ddns"
	"github.com/chrismfz/goddns/internal/filezone"
	"github.com/chrismfz/goddns/internal/zonefile"
	"github.com/chrismfz/goddns/internal/zonemgr"
)

const maxRequest = 1 << 20 // cap an untrusted request body (a batch restore of a big zone)

// maxBatch caps the ops of one batch request.
const maxBatch = 5000

// Request is one structured record edit. The helper re-derives the op and
// re-validates the zone against its OWN config — Zone is a hint, not a grant.
type Request struct {
	Zone   string    `json:"zone"`
	Action string    `json:"action"`        // "add" | "del" | "replace" | "batch" | "zone-create" | "zone-delete" | "zone-enable" | "zone-disable"
	RR     string    `json:"rr"`            // zone-file line (add/del; the new record of a replace)
	Old    string    `json:"old,omitempty"` // replace: the record removed in the same write
	Ops    []BatchOp `json:"ops,omitempty"` // batch: add/del records in ONE write (a restore)
	NS     []string  `json:"ns,omitempty"`  // apex nameservers (zone-create)
	// Dynamic (zone-create): a dynamic CHILD zone, updatable with the
	// helper's own DDNS key (its config's tsig_name, never the client's).
	Dynamic bool `json:"dynamic,omitempty"`
	Apply   bool `json:"apply"` // false = preview (diff only), true = write
}

// BatchOp is one record of a batch: Action "add" or "del", RR a zone-file
// line. The helper adds the guards itself (filezone.Guarded): the batch
// applies only to the file it was computed from.
type BatchOp struct {
	Action string `json:"action"`
	RR     string `json:"rr"`
}

// Response is the preview/apply result (mirrors the filezone.Result fields the
// UI needs).
type Response struct {
	OK      bool     `json:"ok"`
	Error   string   `json:"error,omitempty"`
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
	Serial  uint32   `json:"serial,omitempty"`
	Backup  string   `json:"backup,omitempty"`

	// zone-create / zone-delete
	File    string `json:"file,omitempty"`
	Stanza  string `json:"stanza,omitempty"`
	Content string `json:"content,omitempty"`
	Parent  string `json:"parent,omitempty"`
	MovedTo string `json:"moved_to,omitempty"`
	Refused bool   `json:"refused,omitempty"` // the error is a refusal of the request, not a failure

	// zone-enable / zone-disable
	List    string   `json:"list,omitempty"`    // the editable-zones file
	Changed bool     `json:"changed,omitempty"` // false: already in that state
	Stale   []string `json:"stale,omitempty"`   // other listed zones named.conf doesn't serve now
}

// Server is the helper. Cfg loads the CURRENT config each request (so
// editable_zones / named_conf are re-read, never taken from the client).
type Server struct {
	Cfg     func() (*config.Config, error)
	PeerGID int                                   // >0: require the connecting peer be uid 0 or this gid (SO_PEERCRED)
	Editor  func(*config.Config) *filezone.Editor // tests override (also other packages' tests); nil = from cfg
	zoneMgr func(*config.Config) *zonemgr.Manager // tests override; nil = zonemgr.ForConfig
}

// Serve handles one request per connection on ln until ctx is cancelled, with a
// small bound on concurrent handlers (a root service must not let a local flood
// spawn unbounded goroutines / concurrent zone writes).
func (s *Server) Serve(ctx context.Context, ln net.Listener) {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	sem := make(chan struct{}, 8)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return // ln closed on ctx cancel
		}
		sem <- struct{}{}
		go func() {
			defer func() { <-sem }()
			s.serveConn(conn)
		}()
	}
}

func (s *Server) serveConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if !peerOK(conn, s.PeerGID) {
		writeResp(conn, Response{Error: "permission denied"})
		return
	}
	var req Request
	if err := json.NewDecoder(io.LimitReader(conn, maxRequest)).Decode(&req); err != nil {
		writeResp(conn, Response{Error: "bad request: " + err.Error()})
		return
	}
	writeResp(conn, s.process(req))
}

// peerOK verifies the connecting peer's credentials (SO_PEERCRED) as defence in
// depth over the socket's 0660 root:goddns perms: only uid 0 or the goddns gid.
// allowGID <= 0 disables the check (tests / no group resolved).
func peerOK(conn net.Conn, allowGID int) bool {
	if allowGID <= 0 {
		return true
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var cred *syscall.Ucred
	var cerr error
	if cerr = raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); cerr != nil {
		return false
	}
	return cred != nil && (cred.Uid == 0 || int(cred.Gid) == allowGID)
}

// process re-validates and runs the edit. Everything (allowlist, static-master,
// panel, surgical safety, checkzone) is enforced by filezone against the
// helper's own config — the client's claims are never trusted.
func (s *Server) process(req Request) Response {
	switch req.Action {
	case "zone-create", "zone-delete":
		return s.processZone(req)
	case "zone-enable", "zone-disable":
		return s.processEditable(req)
	case "batch":
		return s.processBatch(req)
	case "add", "del", "replace":
	default:
		return Response{Error: fmt.Sprintf("unsupported action %q (helper accepts add/del/replace/batch/zone-create/zone-delete/zone-enable/zone-disable)", req.Action)}
	}
	cfg, err := s.Cfg()
	if err != nil {
		return Response{Error: "config: " + err.Error()}
	}
	rr, err := filezone.ParseRR(req.RR, req.Zone)
	if err != nil {
		return Response{Error: fmt.Sprintf("parse %q: %v", req.RR, err)}
	}
	act := ddns.AddRR
	if req.Action == "del" {
		act = ddns.DelRR
	}
	ops := []ddns.Op{{Action: act, RR: rr}}
	if req.Action == "replace" {
		// Both records in ONE write: a new record that fails checkzone can't
		// leave the old one deleted.
		oldRR, err := filezone.ParseRR(req.Old, req.Zone)
		if err != nil {
			return Response{Error: fmt.Sprintf("parse %q: %v", req.Old, err)}
		}
		ops = []ddns.Op{{Action: ddns.Require, RR: oldRR}, {Action: ddns.DelRR, RR: oldRR}, {Action: ddns.AddRR, RR: rr}}
	}

	ed := s.editorFor(cfg)
	// A replace never quietly becomes an add: its Require is checked by the
	// helper itself, inside the locked write.
	var res *filezone.Result
	if req.Apply {
		res, err = ed.Apply(req.Zone, ops)
	} else {
		res, err = ed.Preview(req.Zone, ops)
	}
	if errors.Is(err, ddns.ErrChanged) { // the Require failed inside the locked write
		return Response{Error: "the record being edited is no longer in the zone (changed meanwhile?) — reload the zone", Refused: true}
	}
	if r, ok := refusal(err); ok {
		return r
	}
	if err != nil {
		return Response{Error: err.Error()}
	}
	// Audit on the helper's own side: the daemon's audit log is the thing assumed
	// compromised in this threat model, so the root writer records what it applied.
	if req.Apply {
		// the parsed records — what was applied — not the daemon's text
		if req.Action == "replace" {
			log.Printf("zoned-audit: replace zone=%s old=%q rr=%q serial=%d backup=%s", req.Zone, ops[1].RR.String(), rr.String(), res.Serial, res.Backup)
		} else {
			log.Printf("zoned-audit: %s zone=%s rr=%q serial=%d backup=%s", req.Action, req.Zone, rr.String(), res.Serial, res.Backup)
		}
	}
	return Response{OK: true, Added: res.Added, Removed: res.Removed, Serial: res.Serial, Backup: res.Backup}
}

func (s *Server) editorFor(cfg *config.Config) *filezone.Editor {
	if s.Editor != nil {
		return s.Editor(cfg)
	}
	return &filezone.Editor{
		NamedConf: cfg.NamedConf, DNSServer: cfg.DNSServer,
		Editable: zonemgr.EditableZonesFor(cfg), Keep: cfg.HistoryKeep,
	}
}

// processBatch applies many add/del ops to one static zone in ONE locked
// write (one checkzone, one backup, one reload) — a restore. The daemon
// sends records, never a file (S2/S3): a batch is no more than the add/del
// requests it could send one by one, but all-or-nothing, and guarded so it
// changes nothing if the zone moved since the daemon computed it.
func (s *Server) processBatch(req Request) Response {
	cfg, err := s.Cfg()
	if err != nil {
		return Response{Error: "config: " + err.Error()}
	}
	if len(req.Ops) == 0 || len(req.Ops) > maxBatch {
		return Response{Error: fmt.Sprintf("a batch has 1-%d operations (got %d)", maxBatch, len(req.Ops)), Refused: true}
	}
	ops := make([]ddns.Op, 0, len(req.Ops))
	applied := make([]string, 0, len(req.Ops)) // what is audited: the parsed records, not the daemon's text
	for i, o := range req.Ops {
		rr, err := filezone.ParseRR(o.RR, req.Zone)
		if err != nil {
			return Response{Error: fmt.Sprintf("op %d: parse %q: %v", i, o.RR, err), Refused: true}
		}
		switch o.Action {
		case "add":
			ops = append(ops, ddns.Op{Action: ddns.AddRR, RR: rr})
		case "del":
			ops = append(ops, ddns.Op{Action: ddns.DelRR, RR: rr})
		default:
			return Response{Error: fmt.Sprintf("op %d: action %q (a batch has add/del)", i, o.Action), Refused: true}
		}
		applied = append(applied, o.Action+" "+rr.String())
	}
	ops = filezone.Guarded(ops)
	ed := s.editorFor(cfg)
	var res *filezone.Result
	if req.Apply {
		res, err = ed.Apply(req.Zone, ops)
	} else {
		res, err = ed.Preview(req.Zone, ops)
	}
	if errors.Is(err, ddns.ErrChanged) {
		return Response{Error: "the zone changed since this was computed — nothing was written; reload and try again", Refused: true}
	}
	if r, ok := refusal(err); ok {
		return r
	}
	if err != nil {
		return Response{Error: err.Error()}
	}
	if req.Apply {
		log.Printf("zoned-audit: batch zone=%s ops=%d serial=%d backup=%s", req.Zone, len(req.Ops), res.Serial, res.Backup)
		for _, l := range applied {
			log.Printf("zoned-audit: batch zone=%s %q", req.Zone, l)
		}
	}
	return Response{OK: true, Added: res.Added, Removed: res.Removed, Serial: res.Serial, Backup: res.Backup}
}

// refusal maps the errors that refuse a change (nothing written) to a
// refused response: checkzone rejecting the result, or a file layout that
// can't be edited line by line. The daemon shows them as a form error.
func refusal(err error) (Response, bool) {
	var cz *filezone.CheckZoneError
	if errors.As(err, &cz) {
		return Response{Error: err.Error() + " — nothing was written", Refused: true}, true
	}
	var unsafe *zonefile.UnsafeError
	if errors.As(err, &unsafe) {
		return Response{Error: "this can't be done line by line in the zone file (" + unsafe.Reason + ") — nothing was written; do it by hand or with goddns zone edit", Refused: true}, true
	}
	return Response{}, false
}

// processZone creates or deletes a managed zone. The helper re-derives
// everything from ITS config (include, zone dir, named.conf): the request
// names only the zone and its nameservers, and zonemgr re-validates both.
func (s *Server) processZone(req Request) Response {
	cfg, err := s.Cfg()
	if err != nil {
		return Response{Error: "config: " + err.Error()}
	}
	m := zonemgr.ForConfig(cfg)
	if s.zoneMgr != nil {
		m = s.zoneMgr(cfg)
	}
	var p *zonemgr.Plan
	switch {
	case req.Action == "zone-create" && req.Apply:
		p, err = m.Create(zonemgr.CreateRequest{Zone: req.Zone, NS: req.NS, Dynamic: req.Dynamic})
	case req.Action == "zone-create":
		p, err = m.PlanCreate(zonemgr.CreateRequest{Zone: req.Zone, NS: req.NS, Dynamic: req.Dynamic})
	case req.Apply:
		p, err = m.Delete(req.Zone)
	default:
		p, err = m.PlanDelete(req.Zone)
	}
	if err != nil {
		return Response{Error: err.Error(), Refused: zonemgr.IsRefused(err)}
	}
	if req.Apply {
		log.Printf("zoned-audit: %s zone=%s file=%s moved_to=%s dynamic=%t", req.Action, p.Zone, p.File, p.MovedTo, p.Dynamic)
	}
	return Response{OK: true, File: p.File, Stanza: p.Stanza, Content: p.Content, Parent: p.Parent, MovedTo: p.MovedTo}
}

// processEditable turns in-place editing of a static zone on or off. Like
// every helper action it re-derives everything from ITS config and re-runs
// the enable preflight itself (static master, not dynamic, not a symlink, not
// panel-managed, parses): the daemon only names the zone.
func (s *Server) processEditable(req Request) Response {
	cfg, err := s.Cfg()
	if err != nil {
		return Response{Error: "config: " + err.Error()}
	}
	m := zonemgr.ForConfig(cfg)
	if s.zoneMgr != nil {
		m = s.zoneMgr(cfg)
	}
	on := req.Action == "zone-enable"
	p, err := m.SetEditable(req.Zone, on, req.Apply)
	if err != nil {
		return Response{Error: err.Error(), Refused: zonemgr.IsRefused(err)}
	}
	if req.Apply && p.Changed {
		log.Printf("zoned-audit: %s zone=%s list=%s file=%s", req.Action, p.Zone, p.List, p.File)
	}
	return Response{OK: true, File: p.File, List: p.List, Changed: p.Changed, Stale: p.Stale}
}

func writeResp(conn net.Conn, r Response) {
	_ = json.NewEncoder(conn).Encode(r)
}

// Call sends a request to the helper socket and returns its response. Used by
// the daemon (admin UI) so it never touches /var/named itself.
func Call(socket string, req Request) (*Response, error) {
	conn, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("zoned helper not reachable at %s (%w) — is goddns-zoned running?", socket, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}
	var resp Response
	if err := json.NewDecoder(io.LimitReader(conn, maxRequest)).Decode(&resp); err != nil {
		return nil, err
	}
	if !resp.OK && resp.Error != "" {
		return &resp, fmt.Errorf("%s", resp.Error)
	}
	return &resp, nil
}
