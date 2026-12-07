package service

import (
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/ddns"
	"github.com/chrismfz/goddns/internal/history"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/recordmut"
	"github.com/chrismfz/goddns/internal/store"
)

// Change is one step of a zone's history: what changed between a snapshot and
// the one before it. Its ID is the newer snapshot's.
type Change struct {
	ID, PrevID           int64
	FromSerial, ToSerial uint32
	At                   time.Time
	Added, Removed       []string // zone-file lines, SOA and DNSSEC dropped
	Undoable             bool     // Undo has records to move (not only TTLs or a child zone's)
	TTLOnly              bool     // what changed is only TTLs (Undo leaves those)
}

// dnssecTypes are BIND's: re-signing changes them, which isn't an edit.
var dnssecTypes = map[uint16]bool{dns.TypeRRSIG: true, dns.TypeNSEC: true, dns.TypeNSEC3: true, dns.TypeNSEC3PARAM: true,
	dns.TypeDNSKEY: true, dns.TypeCDS: true, dns.TypeCDNSKEY: true}

// changeLines is what a step of the history shows: the diff without the
// SOA and DNSSEC lines BIND rewrites by itself (a signed zone re-signs
// daily: those steps would bury the real edits).
func changeLines(older, newer string) (added, removed []string) {
	a, r := history.Diff(older, newer)
	keep := func(lines []string) []string {
		var out []string
		for _, l := range history.DropSOA(lines) {
			if rr, err := dns.NewRR(l); err == nil && rr != nil && dnssecTypes[rr.Header().Rrtype] {
				continue
			}
			out = append(out, l)
		}
		return out
	}
	return keep(a), keep(r)
}

// changesMax is how many changes the timeline shows.
const changesMax = 30

// Changes is the zone's timeline, newest first: each stored snapshot against
// the one before it (at most changesMax). A step with no record change (a
// serial bump only) is left out.
func (s *Service) Changes(a Actor, zone string) ([]Change, error) {
	if err := s.authZone(a, zone); err != nil {
		return nil, err
	}
	snaps, err := s.store.SnapshotList(zone, changesMax+1)
	if err != nil {
		return nil, err
	}
	inv, invErr := s.inventory(s.cfg())
	var out []Change
	var newer *store.Snapshot
	for i := range snaps {
		cur, ok, err := s.store.SnapshotByID(snaps[i].ID)
		if err != nil || !ok {
			newer = nil
			continue
		}
		if newer != nil {
			added, removed := changeLines(cur.Content, newer.Content)
			c := Change{ID: newer.ID, PrevID: cur.ID, FromSerial: cur.Serial, ToSerial: newer.Serial, At: newer.TakenAt,
				Added: added, Removed: removed, Undoable: true}
			if invErr == nil { // else Undo itself says what's wrong
				ops, ttl, err := recordmut.UndoDelta(inv, zone, cur.Content, newer.Content)
				c.Undoable = err == nil && len(ops) > 0
				c.TTLOnly = err == nil && len(ops) == 0 && len(ttl) > 0
			}
			if len(c.Added)+len(c.Removed) > 0 {
				out = append(out, c)
			}
		}
		newer = &cur
	}
	return out, nil
}

// UndoResult is what undoing one change did, or would do.
type UndoResult struct {
	Zone           string
	Change         Change
	Added, Removed []string // what the undo adds back / deletes
	TTLOnly        []string // records whose only change was the TTL: left as they are
	PreSnapshot    int64    // the zone as it was before the undo (apply)

	Static bool
	Key    string // dynamic: the TSIG key that signed the UPDATE
	Serial uint32 // static: the new serial
	Backup string // static: the pre-edit file backup
	Via    string
}

// Undo reverts ONE change of the zone's history (id: the change's newer
// snapshot): the records it added are deleted, the ones it removed come back.
// Nothing else in the zone moves, unlike a restore. It refuses when any of
// those records changed since (a record to delete is gone, one to add back is
// already there): checked on the live zone first, and again inside the write
// (the UPDATE's prerequisites; the static batch's guards under the file
// lock). SOA and DNSSEC are left to BIND, a delegated child's records to the
// child, and a TTL-only change stays as it is. Like every write, the zone is
// snapshotted first, so an undo can itself be undone.
func (s *Service) Undo(a Actor, zone string, id int64, apply bool) (_ *UndoResult, err error) {
	defer func() {
		if apply && err != nil && !IsNoChange(err) && !IsForbidden(err) && !IsMissing(err) {
			s.Audit(a, "record-undo-%s zone=%s change=%d err=%q", refusedOrFailed(err), zone, id, err.Error())
		}
	}()
	zone = strings.TrimSpace(zone)
	if err := s.authZone(a, zone); err != nil {
		return nil, err
	}
	if zone == "" || id <= 0 {
		return nil, missing("missing fields")
	}
	ch, older, newer, err := s.changeByID(zone, id)
	if err != nil {
		return nil, err
	}
	cfg := s.cfg()
	inv, err := s.inventory(cfg)
	if err != nil {
		return nil, err
	}
	ops, ttlOnly, err := recordmut.UndoDelta(inv, zone, older.Content, newer.Content)
	if err != nil {
		return nil, invalid("%v", err)
	}
	if len(ops) == 0 {
		return nil, noChange("this change touched only SOA, DNSSEC, TTLs or a delegated zone's records — nothing to undo")
	}
	out := &UndoResult{Zone: zone, Change: ch, TTLOnly: ttlOnly}
	for _, op := range ops {
		if op.Action == ddns.DelRR {
			out.Removed = append(out.Removed, op.RR.String())
		} else {
			out.Added = append(out.Added, op.RR.String())
		}
	}

	// Still as the change left them? Read the live zone once and say what
	// moved since; the write checks again, atomically.
	live, err := s.zoneRecords(zone)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", zone, err)
	}
	if moved := undoConflicts(ops, live); len(moved) > 0 {
		return nil, invalid("changed since this change, so it can't be undone on its own: %s — use the record forms, or restore the whole zone", strings.Join(moved, "; "))
	}

	if fed := s.fileEditor(cfg); EditsInPlace(fed, zone) {
		out.Static = true
		if _, err := s.staticBatch(cfg, fed, zone, ops, false); err != nil || !apply {
			return out, err
		}
		var serial uint32
		if soa := named.SOAOf(live); soa != nil {
			serial = soa.Serial
		}
		pre, err := s.store.SnapshotPut(zone, serial, named.Canonical(live), cfg.HistoryKeep)
		if err != nil {
			return nil, fmt.Errorf("snapshot before the undo failed (%w) — refusing to write without a restore point", err)
		}
		out.PreSnapshot = pre
		b, err := s.staticBatch(cfg, fed, zone, ops, true)
		if err != nil {
			return nil, err
		}
		out.Added, out.Removed, out.Serial, out.Backup, out.Via = b.Added, b.Removed, b.Serial, b.Backup, b.Via
		s.Audit(a, "record-undo zone=%s change=%d serial=%d→%d removed=%d added=%d new-serial=%d backup=%s via=%s pre-snapshot=%d",
			zone, id, ch.FromSerial, ch.ToSerial, len(out.Removed), len(out.Added), out.Serial, out.Backup, out.Via, pre)
		return out, nil
	}

	// Dynamic: one signed UPDATE. Each record to delete is Required (its
	// whole RRset as read, a prerequisite of the UPDATE), so the undo lands
	// only on the zone it was checked against. (Re-adding a record that
	// appeared meanwhile would be a no-op in RFC 2136.)
	dyn := requireDeletes(ops)
	ed := s.dynamicEditor(cfg)
	if !apply {
		res, err := ed.Preview(zone, dyn)
		if err != nil {
			return nil, staleErr(zone, err)
		}
		out.Key = res.Key
		return out, nil
	}
	res, err := ed.Apply(zone, dyn)
	if err != nil {
		return nil, staleErr(zone, err)
	}
	out.Key, out.PreSnapshot = res.Key, res.Snapshot
	s.Audit(a, "record-undo zone=%s change=%d serial=%d→%d removed=%d added=%d key=%s pre-snapshot=%d",
		zone, id, ch.FromSerial, ch.ToSerial, len(out.Removed), len(out.Added), res.Key, res.Snapshot)
	return out, nil
}

// DynamicEditor is the RFC 2136 side of a write (recordmut.Editor); tests
// stand one in through Service.DynEd.
type DynamicEditor interface {
	Preview(zone string, ops []ddns.Op) (*recordmut.Result, error)
	Apply(zone string, ops []ddns.Op) (*recordmut.Result, error)
}

func (s *Service) dynamicEditor(cfg *config.Config) DynamicEditor {
	if s.DynEd != nil {
		return s.DynEd(cfg)
	}
	return s.recordEditor(cfg)
}

// requireDeletes puts a Require before each DelRR: recordmut turns it into
// the UPDATE's prerequisite (the record's whole RRset as read).
func requireDeletes(ops []ddns.Op) []ddns.Op {
	var out []ddns.Op
	for _, op := range ops {
		if op.Action == ddns.DelRR {
			out = append(out, ddns.Op{Action: ddns.Require, RR: op.RR})
		}
		out = append(out, op)
	}
	return out
}

// changeByID finds change id (its newer snapshot) of zone and the snapshot
// right before it.
func (s *Service) changeByID(zone string, id int64) (Change, store.Snapshot, store.Snapshot, error) {
	var none store.Snapshot
	newer, ok, err := s.store.SnapshotByID(id)
	if err != nil {
		return Change{}, none, none, fmt.Errorf("read snapshot #%d: %v", id, err)
	}
	if !ok || NormZone(newer.Zone) != NormZone(zone) {
		return Change{}, none, none, invalid("no change #%d in zone %q", id, zone)
	}
	snaps, err := s.store.SnapshotList(zone, 1000)
	if err != nil {
		return Change{}, none, none, err
	}
	for i, sn := range snaps {
		if sn.ID == id && i+1 < len(snaps) {
			older, ok, err := s.store.SnapshotByID(snaps[i+1].ID)
			if err != nil || !ok {
				return Change{}, none, none, fmt.Errorf("read snapshot #%d: %v", snaps[i+1].ID, err)
			}
			added, removed := changeLines(older.Content, newer.Content)
			return Change{ID: id, PrevID: older.ID, FromSerial: older.Serial, ToSerial: newer.Serial, At: newer.TakenAt,
				Added: added, Removed: removed}, older, newer, nil
		}
	}
	return Change{}, none, none, invalid("change #%d is where %s's history starts: there is nothing before it to go back to", id, zone)
}

// undoConflicts lists the records an undo would trip over: one to delete
// that is no longer there, one to add back that is already there.
func undoConflicts(ops []ddns.Op, live []dns.RR) []string {
	have := map[string]bool{}
	for _, rr := range live {
		have[undoKey(rr)] = true
	}
	var out []string
	for _, op := range ops {
		k := undoKey(op.RR)
		switch {
		case op.Action == ddns.DelRR && !have[k]:
			out = append(out, PrettyRR(op.RR.String())+" is no longer there")
		case op.Action == ddns.AddRR && have[k]:
			out = append(out, PrettyRR(op.RR.String())+" is there again")
		}
	}
	return out
}

// undoKey: name, type and rdata (TTL and case of the name aside), the way
// RFC 2136 and the file guards match a record.
func undoKey(rr dns.RR) string {
	c := dns.Copy(rr)
	c.Header().Name = strings.ToLower(c.Header().Name)
	c.Header().Ttl = 0
	return c.String()
}
