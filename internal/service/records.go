package service

import (
	"errors"
	"fmt"
	"strings"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/config"
	"github.com/chrismfz/goddns/internal/ddns"
	"github.com/chrismfz/goddns/internal/filezone"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/recordmut"
	"github.com/chrismfz/goddns/internal/store"
	"github.com/chrismfz/goddns/internal/zoned"
	"github.com/chrismfz/goddns/internal/zonefile"
)

// Record edit actions.
const (
	ActionAdd     = "add"
	ActionDel     = "del"
	ActionReplace = "replace" // delete one record and add another, in ONE change
)

// RecordResult is what a record edit did (apply) or would do (preview).
type RecordResult struct {
	Zone           string
	Added, Removed []string // zone-file form

	Static bool // edited in place (file-as-truth) rather than over RFC2136

	// Dynamic path.
	Key      string // TSIG key that signed the UPDATE
	Snapshot int64  // pre-change snapshot id (0 if none)

	// Static path.
	Serial uint32 // the new SOA serial
	Backup string // pre-edit file backup (empty on preview)
	Via    string // "zoned" (root helper) or "direct"
}

// EditRecord adds or deletes one record (line is zone-file syntax). apply=false
// previews the diff and changes nothing; apply=true writes and audits.
//
// Routing follows ownership, matching what Zone reports: an enabled static
// MASTER zone is edited in place (via the zoned root helper when zoned_socket
// is set, else directly); everything else, including a dynamic zone mistakenly
// listed in editable_zones, is RFC2136 — which itself refuses static/panel
// zones and snapshots before writing. CanEdit re-reads the live dynamic flag,
// so routing can't disagree with the display.
func (s *Service) EditRecord(a Actor, zone, action, line string, apply bool) (*RecordResult, error) {
	if action != ActionAdd && action != ActionDel {
		return nil, missing("missing fields")
	}
	return s.edit(a, zone, action, "", line, apply)
}

// ReplaceRecord swaps one record for another (an edit from the forms) as ONE
// change: one UPDATE on a dynamic zone, one file write on a static one — so
// a new record that fails checkzone can never leave the old one deleted.
// The old record must still be in the zone (someone may have changed it
// since the form was opened): otherwise nothing is written.
func (s *Service) ReplaceRecord(a Actor, zone, oldLine, newLine string, apply bool) (*RecordResult, error) {
	return s.edit(a, zone, ActionReplace, oldLine, newLine, apply)
}

func (s *Service) edit(a Actor, zone, action, old, line string, apply bool) (_ *RecordResult, err error) {
	// A write that passed the role and field checks but was refused by the
	// zone (checkzone, the surgical subset, a record changed meanwhile) or
	// failed is logged too: who tried what, and why not. Calls refused by
	// authorization or missing fields are not (they change nothing and say
	// nothing new).
	defer func() {
		if apply && err != nil && !IsForbidden(err) && !IsMissing(err) {
			s.Audit(a, "record-%s-%s zone=%s old=%q rr=%q err=%q", action, refusedOrFailed(err), zone, old, line, err.Error())
		}
	}()
	zone = strings.TrimSpace(zone)
	line = NormalizeRRLine(line, zone) // also what the zoned helper receives
	if zone == "" || line == "" {
		return nil, missing("missing fields")
	}
	if err := s.authZone(a, zone); err != nil {
		return nil, err
	}
	cfg := s.cfg()
	rr, err := ParseRR(line, zone)
	if err != nil {
		return nil, err
	}
	rrs := []dns.RR{rr}
	var oldRR dns.RR
	if action == ActionReplace {
		old = NormalizeRRLine(old, zone)
		if old == "" {
			return nil, missing("the record to replace is missing")
		}
		if oldRR, err = ParseRR(old, zone); err != nil {
			return nil, err
		}
		if dns.IsDuplicate(oldRR, rr) && oldRR.Header().Ttl == rr.Header().Ttl {
			return nil, invalid("nothing changed")
		}
		rrs = append(rrs, oldRR)
	}
	// A granted user's record must belong to THIS zone, not a more specific
	// one served here: a grant on a.com is not one on sub.a.com, and the
	// static path's own check is only "is a subdomain". Admins keep the
	// parent-side delegation records (NS/DS at a child apex, glue below it),
	// which live in the parent zone by definition; the RFC2136 path applies
	// its own rule to them as before. (Both records of a replace.)
	if a.Role != RoleAdmin {
		inv, err := s.inventory(cfg)
		if err != nil {
			return nil, err // can't prove the owner zone: fail closed
		}
		for _, x := range rrs {
			if owner := ownerZone(inv, x.Header().Name); owner != NormZone(zone) {
				if owner == "" {
					return nil, invalid("record %q is not inside any zone served here", x.Header().Name)
				}
				return nil, invalid("record %q belongs to the more specific zone %q — ask for that zone", x.Header().Name, owner)
			}
		}
	}
	ops := []ddns.Op{{Action: opFor(action), RR: rr}}
	if action == ActionReplace {
		// Require: the old record must still be there INSIDE the write
		// (a prerequisite of the UPDATE / checked under the file lock), so
		// a concurrent edit can't turn this replace into a plain add.
		ops = []ddns.Op{{Action: ddns.Require, RR: oldRR}, {Action: ddns.DelRR, RR: oldRR}, {Action: ddns.AddRR, RR: rr}}
	}
	fed := s.fileEditor(cfg)
	if EditsInPlace(fed, zone) {
		return s.editStatic(a, cfg, fed, zone, action, old, line, ops, apply)
	}

	ed := s.recordEditor(cfg)
	if !apply {
		res, err := ed.Preview(zone, ops)
		if err != nil {
			return nil, staleErr(zone, err)
		}
		if action == ActionReplace && len(res.Removed) == 0 {
			return nil, invalid("the record being edited is no longer in %s (changed meanwhile?) — reload the zone", zone)
		}
		return &RecordResult{Zone: zone, Added: res.Added, Removed: res.Removed, Key: res.Key}, nil
	}
	// No preview first: Apply reads the zone once, and a replace's Require
	// refuses there (and again in the UPDATE) when the old record is gone.
	res, err := ed.Apply(zone, ops)
	if err != nil {
		return nil, staleErr(zone, err)
	}
	if action == ActionReplace {
		s.Audit(a, "record-replace zone=%s old=%q rr=%q key=%s snapshot=%d", zone, old, line, res.Key, res.Snapshot)
	} else {
		s.Audit(a, "record-%s zone=%s rr=%q key=%s snapshot=%d", action, zone, line, res.Key, res.Snapshot)
	}
	return &RecordResult{Zone: zone, Added: res.Added, Removed: res.Removed, Key: res.Key, Snapshot: res.Snapshot}, nil
}

// refusedOrFailed names an apply error for the log: "refused" when the
// change itself was turned down (an InvalidError: checkzone, the surgical
// subset, a record changed meanwhile, a CNAME conflict), "failed" when goddns
// couldn't carry it out (the helper unreachable, a reload or AXFR error).
func refusedOrFailed(err error) string {
	if IsInvalid(err) {
		return "refused"
	}
	return "failed"
}

// staleErr maps the errors that refuse a change (nothing written) to a
// 400-class error the form shows: a Require failed inside the write,
// named-checkzone rejected the result, or the file layout can't be edited
// line by line.
func staleErr(zone string, err error) error {
	if errors.Is(err, ddns.ErrChanged) {
		return invalid("the record being edited is no longer in %s (changed meanwhile?) — reload the zone", zone)
	}
	return refusedErr(err)
}

// refusedErr: checkzone or the surgical subset refused the change.
func refusedErr(err error) error {
	var cz *filezone.CheckZoneError
	if errors.As(err, &cz) {
		return invalid("%v — nothing was written", err)
	}
	var unsafe *zonefile.UnsafeError
	if errors.As(err, &unsafe) {
		return invalid("this can't be done line by line in the zone file (%s) — nothing was written; do it by hand or with goddns zone edit", unsafe.Reason)
	}
	return err
}

func opFor(action string) ddns.Action {
	if action == ActionDel {
		return ddns.DelRR
	}
	return ddns.AddRR
}

// editStatic previews or applies one static-zone record edit (a replace is
// its two ops in one write), through the zoned root helper when a socket is
// configured (so the daemon never writes /var/named) or filezone directly.
func (s *Service) editStatic(a Actor, cfg *config.Config, fed *filezone.Editor, zone, action, old, line string, ops []ddns.Op, apply bool) (*RecordResult, error) {
	out := &RecordResult{Zone: zone, Static: true, Via: "direct"}
	run := func(apply bool) error {
		if cfg.ZonedSocket != "" {
			out.Via = "zoned"
			resp, err := zoned.Call(cfg.ZonedSocket, zoned.Request{Zone: zone, Action: action, RR: line, Old: old, Apply: apply})
			if err != nil {
				if resp != nil && resp.Refused {
					return invalid("%s", resp.Error)
				}
				return err
			}
			out.Added, out.Removed, out.Serial, out.Backup = resp.Added, resp.Removed, resp.Serial, resp.Backup
			return nil
		}
		var res *filezone.Result
		var err error
		if apply {
			res, err = fed.Apply(zone, ops)
		} else {
			res, err = fed.Preview(zone, ops)
		}
		if err != nil {
			return staleErr(zone, err)
		}
		out.Added, out.Removed, out.Serial, out.Backup = res.Added, res.Removed, res.Serial, res.Backup
		return nil
	}
	// A replace whose old record is gone must not become an add: the
	// Require op refuses it inside the locked write (preview and apply).
	if !apply {
		if err := run(false); err != nil {
			return nil, err
		}
		if action == ActionReplace && len(out.Removed) == 0 {
			return nil, invalid("the record being edited is no longer in %s (changed meanwhile?) — reload the zone", zone)
		}
		return out, nil
	}
	if err := run(true); err != nil {
		return nil, err
	}
	if action == ActionReplace {
		s.Audit(a, "record-replace zone=%s old=%q rr=%q serial=%d backup=%s via=%s", zone, old, line, out.Serial, out.Backup, out.Via)
	} else {
		s.Audit(a, "record-%s zone=%s rr=%q serial=%d backup=%s via=%s", action, zone, line, out.Serial, out.Backup, out.Via)
	}
	return out, nil
}

// RestoreResult is what rolling a zone back to a snapshot did or would do.
type RestoreResult struct {
	Zone           string
	Snapshot       store.Snapshot // the snapshot restored to
	Added, Removed []string
	Key            string
	PreSnapshot    int64 // snapshot taken before the restore (apply only)

	// A static zone (restored in its file): the new serial, the pre-edit
	// file backup, and whether it went through the root helper.
	Static bool
	Serial uint32
	Backup string
	Via    string
}

// Restore rolls a zone back to snapshot id. apply=false previews the forward
// delta (what the restore would add/remove); apply=true applies it as one
// change — one signed UPDATE for a dynamic zone, one surgical file write (via
// goddns-zoned) for an enabled static one — snapshotted first, so a restore
// is itself undoable.
func (s *Service) Restore(a Actor, zone string, id int64, apply bool) (_ *RestoreResult, err error) {
	defer func() {
		if apply && err != nil && !IsNoChange(err) && !IsForbidden(err) && !IsMissing(err) {
			s.Audit(a, "record-restore-%s zone=%s snapshot=%d err=%q", refusedOrFailed(err), zone, id, err.Error())
		}
	}()
	zone = strings.TrimSpace(zone)
	if err := s.authZone(a, zone); err != nil {
		return nil, err
	}
	if zone == "" || id <= 0 {
		return nil, missing("missing fields")
	}
	snap, ok, err := s.store.SnapshotByID(id)
	if err != nil {
		return nil, fmt.Errorf("read snapshot #%d: %v", id, err)
	}
	if !ok || !strings.EqualFold(strings.TrimSuffix(snap.Zone, "."), strings.TrimSuffix(zone, ".")) {
		return nil, invalid("no snapshot #%d for zone %q", id, zone)
	}
	cfg := s.cfg()
	if fed := s.fileEditor(cfg); EditsInPlace(fed, zone) {
		return s.restoreStatic(a, cfg, fed, zone, snap, apply)
	}
	ed := s.recordEditor(cfg)
	ops, res, err := ed.RestorePlan(zone, snap.Content)
	if err != nil {
		return nil, err
	}
	if len(ops) == 0 {
		return nil, noChange("%s already matches snapshot #%d — nothing to restore", zone, id)
	}
	out := &RestoreResult{Zone: zone, Snapshot: snap, Added: res.Added, Removed: res.Removed, Key: res.Key}
	if !apply {
		return out, nil
	}
	res, err = ed.Apply(zone, ops)
	if err != nil {
		return nil, err
	}
	out.Added, out.Removed, out.Key, out.PreSnapshot = res.Added, res.Removed, res.Key, res.Snapshot
	s.Audit(a, "record-restore zone=%s snapshot=%d key=%s pre-snapshot=%d", zone, id, res.Key, res.Snapshot)
	return out, nil
}

// restoreStatic restores an enabled static zone: the delta between the live
// zone (AXFR) and the snapshot, applied as ONE guarded batch of record ops in
// the file (never a whole file: S2) — through goddns-zoned when configured.
// Before writing, the live zone is snapshotted, so the restore shows in the
// history and can itself be undone; the file write keeps its own pre-edit
// backup as well.
func (s *Service) restoreStatic(a Actor, cfg *config.Config, fed *filezone.Editor, zone string, snap store.Snapshot, apply bool) (*RestoreResult, error) {
	inv, err := s.inventory(cfg)
	if err != nil {
		return nil, err
	}
	live, err := s.zoneRecords(zone)
	if err != nil {
		return nil, fmt.Errorf("read %s to compare with snapshot #%d: %w", zone, snap.ID, err)
	}
	ops, _, err := recordmut.RestoreDelta(inv, zone, snap.Content, live)
	if err != nil {
		return nil, invalid("%v", err)
	}
	if len(ops) == 0 {
		return nil, noChange("%s already matches snapshot #%d — nothing to restore", zone, snap.ID)
	}
	out := &RestoreResult{Zone: zone, Snapshot: snap, Static: true}
	run := func(apply bool) error {
		b, err := s.staticBatch(cfg, fed, zone, ops, apply)
		if err != nil {
			return err
		}
		out.Added, out.Removed, out.Serial, out.Backup, out.Via = b.Added, b.Removed, b.Serial, b.Backup, b.Via
		return nil
	}
	// The preview runs every check the write will (the guards, the surgical
	// subset, checkzone): a restore refused there leaves no restore point.
	if err := run(false); err != nil || !apply {
		return out, err
	}
	// The restore point: the zone as it is now, refused if it can't be kept.
	var serial uint32
	if soa := named.SOAOf(live); soa != nil {
		serial = soa.Serial
	}
	pre, err := s.store.SnapshotPut(zone, serial, named.Canonical(live), cfg.HistoryKeep)
	if err != nil {
		return nil, fmt.Errorf("snapshot before the restore failed (%w) — refusing to write without a restore point", err)
	}
	out.PreSnapshot = pre
	if err := run(true); err != nil {
		return nil, err
	}
	s.Audit(a, "record-restore zone=%s snapshot=%d serial=%d backup=%s via=%s pre-snapshot=%d", zone, snap.ID, out.Serial, out.Backup, out.Via, pre)
	return out, nil
}

// batchResult is what one guarded batch of record ops did to a static zone.
type batchResult struct {
	Added, Removed []string
	Serial         uint32
	Backup         string
	Via            string // "zoned" or "direct"
}

// staticBatch previews or applies ops on an enabled static zone as ONE guarded
// write (each deleted record must still be there, each added one not yet:
// filezone.Guarded, checked under the file lock), through goddns-zoned when a
// socket is configured (the helper adds the same guards) or filezone directly.
// Shared by restore and undo.
func (s *Service) staticBatch(cfg *config.Config, fed *filezone.Editor, zone string, ops []ddns.Op, apply bool) (*batchResult, error) {
	if cfg.ZonedSocket != "" {
		batch := make([]zoned.BatchOp, len(ops))
		for i, op := range ops {
			act := "add"
			if op.Action == ddns.DelRR {
				act = "del"
			}
			batch[i] = zoned.BatchOp{Action: act, RR: op.RR.String()}
		}
		resp, err := zoned.Call(cfg.ZonedSocket, zoned.Request{Zone: zone, Action: "batch", Ops: batch, Apply: apply})
		if err != nil {
			if resp != nil && resp.Refused {
				return nil, invalid("%s", resp.Error)
			}
			return nil, err
		}
		return &batchResult{resp.Added, resp.Removed, resp.Serial, resp.Backup, "zoned"}, nil
	}
	var res *filezone.Result
	var err error
	if apply {
		res, err = fed.Apply(zone, filezone.Guarded(ops))
	} else {
		res, err = fed.Preview(zone, filezone.Guarded(ops))
	}
	if errors.Is(err, ddns.ErrChanged) {
		return nil, invalid("%s changed since this was computed — nothing was written; reload and try again", zone)
	}
	if err != nil {
		return nil, refusedErr(err)
	}
	return &batchResult{res.Added, res.Removed, res.Serial, res.Backup, "direct"}, nil
}
