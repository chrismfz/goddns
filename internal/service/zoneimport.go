package service

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/chrismfz/goddns/internal/ddns"
	"github.com/chrismfz/goddns/internal/named"
	"github.com/chrismfz/goddns/internal/recordmut"
	"github.com/chrismfz/goddns/internal/zoneimport"
)

// Import modes.
const (
	ImportNew     = "new"     // a new zone, made from the file
	ImportAdd     = "add"     // add the file's records the zone doesn't have; delete nothing
	ImportReplace = "replace" // the zone becomes the file (its SOA and apex NS stay)
)

// ImportResult is what an import does (apply) or would do.
type ImportResult struct {
	Zone string
	Mode string
	File *zoneimport.File
	Keep map[int]bool // the records ticked

	Added, Removed []string // the write's delta (preview: what it would be)
	CheckErr       string   // preview: why the write would be refused, as the checks say
	Static         bool
	Serial         uint32 // static: the new serial
	Backup, Via    string // static
	Key            string // dynamic
	PreSnapshot    int64  // the zone as it was before the import

	Create  *ZoneChange // ImportNew: the zone's creation
	Warning string      // ImportNew: the zone was created, but the records weren't written
}

// ImportParse reads a zone file for zone without touching anything (the
// form's first step, and the page that shows it again on a mistake).
func ImportParse(zone string, data []byte) (*zoneimport.File, error) {
	f, err := zoneimport.Parse(NormZone(zone), data)
	if err != nil {
		return nil, invalid("%v", err)
	}
	return f, nil
}

// ZoneImportNew creates zone (admin only, like ZoneCreate) and writes the
// file's kept records into it (keep nil: the default ticks). apply=false
// checks the file and previews the creation; nothing is written. The zone
// is created first (with its own checks), then the records go in as one
// guarded write; if that write is refused, the zone stays, empty, and
// Warning says why (import into it again once the file is fixed).
func (s *Service) ZoneImportNew(a Actor, zone string, ns []string, assignTo string, data []byte, keep map[int]bool, apply bool) (*ImportResult, error) {
	if err := s.requireAdmin(a); err != nil {
		return nil, err
	}
	if strings.Contains(zone, "/") { // a prefix: its reverse zone, as ZoneCreate would name it
		zs, err := ReverseZones(zone)
		if err != nil {
			return nil, err
		}
		if len(zs) != 1 {
			return nil, invalid("%s needs %d reverse zones — import each one by its name: %s", strings.TrimSpace(zone), len(zs), strings.Join(zs, ", "))
		}
		zone = zs[0]
	}
	f, err := ImportParse(zone, data)
	if err != nil {
		return nil, err
	}
	// a record of a zone already served below the new one is that zone's
	// (one owned by the new zone's parent becomes the new zone's)
	inv, err := s.inventory(s.cfg())
	if err != nil {
		return nil, err
	}
	f.MarkOther(func(name string) string {
		if o := ownerZone(inv, name); o != "" && dns.IsSubDomain(dns.Fqdn(f.Zone), dns.Fqdn(o)) && o != f.Zone {
			return o
		}
		return f.Zone
	})
	if keep == nil {
		keep = f.Defaults()
	}
	out := &ImportResult{Zone: f.Zone, Mode: ImportNew, File: f, Keep: keep}
	for _, rr := range f.Selected(keep) {
		out.Added = append(out.Added, rr.String())
	}
	if probs := f.ProblemsFor(keep); len(probs) > 0 {
		if apply {
			return nil, invalid("the file can't be imported as it is: %s", strings.Join(probs, "; "))
		}
		out.CheckErr = strings.Join(probs, "; ")
	}
	if apply && len(out.Added) == 0 {
		return nil, invalid("no records ticked: create an empty zone instead")
	}
	zc, err := s.ZoneCreate(a, f.Zone, ns, assignTo, apply)
	if err != nil {
		return nil, err
	}
	out.Create = zc
	if !apply {
		return out, nil
	}
	if zc.Warning != "" {
		out.Warning = zc.Warning
	}
	// named loads the new zone on reconfig: wait a moment for it to serve.
	var werr error
	for i := 0; i < 10; i++ {
		var r *ImportResult
		if r, werr = s.importInto(a, f, keep, ImportAdd, true); werr == nil {
			r.Create, r.Mode = zc, ImportNew
			if out.Warning != "" {
				r.Warning = out.Warning
			}
			return r, nil
		}
		if !IsInvalid(werr) && !IsNoChange(werr) && i < 9 {
			time.Sleep(300 * time.Millisecond)
			continue
		}
		break
	}
	s.Audit(a, "zone-import-%s zone=%s mode=new err=%q", refusedOrFailed(werr), f.Zone, werr.Error())
	out.Added = nil
	out.Warning = fmt.Sprintf("the zone was created, but its records weren't written: %v — it is empty now; fix the file and import it into %s, or delete the zone", werr, f.Zone)
	return out, nil
}

// ZoneImport imports a zone file into an existing zone: mode ImportAdd (any
// login that may edit the zone) adds the kept records it doesn't have yet;
// ImportReplace (admin only) also deletes the records the file doesn't have.
// SOA, apex NS and DNSSEC stay the zone's own either way. apply=false
// previews the delta and runs the write's checks; apply snapshots the zone
// first, so the import shows in its history and can be undone.
func (s *Service) ZoneImport(a Actor, zone string, data []byte, keep map[int]bool, mode string, apply bool) (_ *ImportResult, err error) {
	zone = NormZone(zone)
	defer func() {
		if apply && err != nil && !IsNoChange(err) && !IsForbidden(err) && !IsMissing(err) {
			s.Audit(a, "zone-import-%s zone=%s mode=%s err=%q", refusedOrFailed(err), zone, mode, err.Error())
		}
	}()
	switch mode {
	case ImportAdd:
	case ImportReplace:
		if err := s.requireAdmin(a); err != nil {
			return nil, err
		}
	default:
		return nil, invalid("import mode must be %q or %q", ImportAdd, ImportReplace)
	}
	if err := s.authZone(a, zone); err != nil {
		return nil, err
	}
	f, err := ImportParse(zone, data)
	if err != nil {
		return nil, err
	}
	// a record of a more specific zone served here is that zone's
	inv, err := s.inventory(s.cfg())
	if err != nil {
		return nil, err
	}
	f.MarkOther(func(name string) string { return ownerZone(inv, name) })
	if keep == nil {
		keep = f.Defaults()
	}
	if probs := f.ProblemsFor(keep); len(probs) > 0 {
		if apply {
			return nil, invalid("the file can't be imported as it is: %s", strings.Join(probs, "; "))
		}
		return &ImportResult{Zone: f.Zone, Mode: mode, File: f, Keep: keep, CheckErr: strings.Join(probs, "; ")}, nil
	}
	return s.importInto(a, f, keep, mode, apply)
}

// importInto computes the delta between the live zone and what it should be
// after the import, and previews or writes it: an enabled static zone as one
// guarded batch (through goddns-zoned), a dynamic one as one signed UPDATE
// whose deletes are prerequisites. A preview that the checks refuse comes
// back with CheckErr, not an error.
func (s *Service) importInto(a Actor, f *zoneimport.File, keep map[int]bool, mode string, apply bool) (*ImportResult, error) {
	zone := f.Zone
	out := &ImportResult{Zone: zone, Mode: mode, File: f, Keep: keep}
	sel := f.Selected(keep)
	if mode == ImportReplace && len(sel) == 0 {
		return nil, invalid("no records ticked: replacing the zone with nothing would empty it")
	}
	cfg := s.cfg()
	inv, err := s.inventory(cfg)
	if err != nil {
		return nil, err
	}
	live, err := s.zoneRecords(zone)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", zone, err)
	}
	ops, err := importOps(inv, zone, live, sel, mode)
	if err != nil {
		return nil, invalid("%v", err)
	}
	if moved := liveClashes(ops, live); len(moved) > 0 {
		err := invalid("the zone already has records these clash with: %s — untick them, or change the zone first", strings.Join(moved, "; "))
		if !apply {
			out.CheckErr = err.Error()
			return out, nil
		}
		return nil, err
	}
	if len(ops) == 0 {
		return nil, noChange("%s already has every ticked record — nothing to import", zone)
	}
	for _, op := range ops {
		if op.Action == ddns.DelRR {
			out.Removed = append(out.Removed, op.RR.String())
		} else {
			out.Added = append(out.Added, op.RR.String())
		}
	}
	preview := func(err error) (*ImportResult, error) {
		if !apply && (IsInvalid(err) || IsNoChange(err)) {
			out.CheckErr = err.Error()
			return out, nil
		}
		return nil, err
	}

	if fed := s.fileEditor(cfg); EditsInPlace(fed, zone) {
		out.Static = true
		if _, err := s.staticBatch(cfg, fed, zone, ops, false); err != nil || !apply {
			if err != nil {
				return preview(err)
			}
			return out, nil
		}
		var serial uint32
		if soa := named.SOAOf(live); soa != nil {
			serial = soa.Serial
		}
		pre, err := s.store.SnapshotPut(zone, serial, named.Canonical(live), cfg.HistoryKeep)
		if err != nil {
			return nil, fmt.Errorf("snapshot before the import failed (%w) — refusing to write without a restore point", err)
		}
		out.PreSnapshot = pre
		b, err := s.staticBatch(cfg, fed, zone, ops, true)
		if err != nil {
			return nil, err
		}
		out.Added, out.Removed, out.Serial, out.Backup, out.Via = b.Added, b.Removed, b.Serial, b.Backup, b.Via
		s.Audit(a, "zone-import zone=%s mode=%s added=%d removed=%d serial=%d backup=%s via=%s pre-snapshot=%d",
			zone, mode, len(out.Added), len(out.Removed), out.Serial, out.Backup, out.Via, pre)
		return out, nil
	}

	ed := s.dynamicEditor(cfg)
	dyn := requireDeletes(ops)
	if !apply {
		res, err := ed.Preview(zone, dyn)
		if err != nil {
			return preview(staleErr(zone, err))
		}
		out.Key = res.Key
		return out, nil
	}
	res, err := ed.Apply(zone, dyn)
	if err != nil {
		return nil, staleErr(zone, err)
	}
	out.Key, out.PreSnapshot = res.Key, res.Snapshot
	s.Audit(a, "zone-import zone=%s mode=%s added=%d removed=%d key=%s pre-snapshot=%d",
		zone, mode, len(out.Added), len(out.Removed), res.Key, res.Snapshot)
	return out, nil
}

// liveClashes: an added record that can't sit next to what the zone will
// still have at its name — a CNAME where there is other data, or data where
// there is a CNAME (BIND refuses it in a file, and silently ignores it in
// an UPDATE).
func liveClashes(ops []ddns.Op, live []dns.RR) []string {
	gone := map[string]bool{}
	for _, op := range ops {
		if op.Action == ddns.DelRR {
			gone[undoKey(op.RR)] = true
		}
	}
	cname, other := map[string]bool{}, map[string]bool{}
	for _, rr := range live {
		h := rr.Header()
		if gone[undoKey(rr)] || dnssecTypes[h.Rrtype] {
			continue
		}
		n := strings.ToLower(h.Name)
		if h.Rrtype == dns.TypeCNAME {
			cname[n] = true
		} else {
			other[n] = true
		}
	}
	var out []string
	for _, op := range ops {
		if op.Action != ddns.AddRR {
			continue
		}
		n := strings.ToLower(op.RR.Header().Name)
		if op.RR.Header().Rrtype == dns.TypeCNAME && other[n] {
			out = append(out, strings.TrimSuffix(n, ".")+" CNAME: the zone has other records there")
		} else if op.RR.Header().Rrtype != dns.TypeCNAME && cname[n] {
			out = append(out, PrettyRR(op.RR.String())+": the zone has a CNAME there")
		}
	}
	return out
}

// importOps is the delta from live to the zone after the import: add keeps
// everything live and adds sel; replace keeps the live SOA and apex NS and
// takes the rest from sel. recordmut.RestoreDelta does the rest (SOA and
// DNSSEC left to BIND, a delegated child's records left alone, TTL-only
// differences not moved).
func importOps(inv *named.Inventory, zone string, live, sel []dns.RR, mode string) ([]ddns.Op, error) {
	apex := dns.CanonicalName(zone)
	var want []dns.RR
	for _, rr := range live {
		h := rr.Header()
		if mode == ImportAdd || h.Rrtype == dns.TypeSOA || (h.Rrtype == dns.TypeNS && strings.EqualFold(h.Name, apex)) {
			want = append(want, rr)
		}
	}
	want = append(want, sel...)
	var b strings.Builder
	for _, rr := range want {
		b.WriteString(rr.String())
		b.WriteByte('\n')
	}
	ops, _, err := recordmut.RestoreDelta(inv, zone, b.String(), live)
	return ops, err
}

// ZoneExport is a zone's records for download: the live zone (snap 0), or
// one of its history's snapshots. Any login that may open the zone.
func (s *Service) ZoneExport(a Actor, zone string, snap int64) (*Export, error) {
	zone = NormZone(zone)
	if err := s.authZone(a, zone); err != nil {
		return nil, err
	}
	out := &Export{Zone: zone, At: time.Now().UTC()}
	if snap > 0 {
		sn, ok, err := s.store.SnapshotByID(snap)
		if err != nil {
			return nil, fmt.Errorf("read snapshot #%d: %v", snap, err)
		}
		if !ok || NormZone(sn.Zone) != zone {
			return nil, invalid("no snapshot #%d of %s", snap, zone)
		}
		p := dns.NewZoneParser(strings.NewReader(sn.Content), dns.Fqdn(zone), "")
		for rr, ok := p.Next(); ok; rr, ok = p.Next() {
			out.Records = append(out.Records, rr)
		}
		if err := p.Err(); err != nil {
			return nil, fmt.Errorf("snapshot #%d: %v", snap, err)
		}
		out.From, out.At = fmt.Sprintf("snapshot #%d", snap), sn.TakenAt.UTC()
	} else {
		rrs, err := s.zoneRecords(zone)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", zone, err)
		}
		out.Records, out.From = rrs, "the zone as served (AXFR)"
	}
	var keep []dns.RR
	for _, rr := range out.Records {
		if dnssecTypes[rr.Header().Rrtype] {
			continue // BIND's signatures: they'd be wrong anywhere else
		}
		if soa, ok := rr.(*dns.SOA); ok {
			out.Serial = soa.Serial
		}
		keep = append(keep, rr)
	}
	sort.SliceStable(keep, func(i, j int) bool { return exportLess(zone, keep[i], keep[j]) })
	out.Records = keep
	return out, nil
}

// Export is a zone ready to download.
type Export struct {
	Zone    string
	Serial  uint32
	From    string // "the zone as served (AXFR)" / "snapshot #N"
	At      time.Time
	Records []dns.RR // no DNSSEC; SOA first, then apex NS, then by name
}

// exportLess: SOA, then the apex NS, then by name and type.
func exportLess(zone string, a, b dns.RR) bool {
	rank := func(rr dns.RR) int {
		h := rr.Header()
		switch {
		case h.Rrtype == dns.TypeSOA:
			return 0
		case h.Rrtype == dns.TypeNS && strings.EqualFold(h.Name, dns.Fqdn(zone)):
			return 1
		}
		return 2
	}
	if ra, rb := rank(a), rank(b); ra != rb {
		return ra < rb
	}
	if na, nb := treeKey(a.Header().Name), treeKey(b.Header().Name); na != nb {
		return na < nb
	}
	return a.Header().Rrtype < b.Header().Rrtype
}

// treeKey orders names as a zone tree: a name, then the names below it.
func treeKey(name string) string {
	l := dns.SplitDomainName(strings.ToLower(name))
	for i, j := 0, len(l)-1; i < j; i, j = i+1, j-1 {
		l[i], l[j] = l[j], l[i]
	}
	return strings.Join(l, "\x00")
}

// skip: the records left out when noSOANS (a new provider sets its own).
func (e *Export) skip(rr dns.RR, noSOANS bool) bool {
	h := rr.Header()
	return noSOANS && (h.Rrtype == dns.TypeSOA || h.Rrtype == dns.TypeNS && strings.EqualFold(h.Name, dns.Fqdn(e.Zone)))
}

// exportRow is one record in the CSV / JSON exports.
type exportRow struct {
	Name string `json:"name"`
	Type string `json:"type"`
	TTL  uint32 `json:"ttl"`
	Data string `json:"data"`
}

func (e *Export) rows(noSOANS bool) []exportRow {
	var out []exportRow
	for _, rr := range e.Records {
		if e.skip(rr, noSOANS) {
			continue
		}
		h := rr.Header()
		out = append(out, exportRow{Name: strings.TrimSuffix(h.Name, "."), Type: dns.TypeToString[h.Rrtype], TTL: h.Ttl,
			Data: strings.TrimSpace(strings.TrimPrefix(rr.String(), h.String()))})
	}
	return out
}

// Export formats.
const (
	ExportZone = "zone"
	ExportCSV  = "csv"
	ExportJSON = "json"
)

// Render is the export in format (zone, csv or json), with its file name and
// content type.
func (e *Export) Render(format string, noSOANS bool) (name, ctype string, body []byte, err error) {
	switch format {
	case "", ExportZone:
		var b strings.Builder
		fmt.Fprintf(&b, "; %s — exported by goddns from %s\n; serial %d · %s UTC\n", e.Zone, e.From, e.Serial, e.At.Format("2006-01-02 15:04"))
		if noSOANS {
			b.WriteString("; SOA and NS left out: the new provider sets its own\n")
		}
		fmt.Fprintf(&b, "$ORIGIN %s\n", dns.Fqdn(e.Zone))
		for _, rr := range e.Records {
			if !e.skip(rr, noSOANS) {
				b.WriteString(rr.String())
				b.WriteByte('\n')
			}
		}
		return e.Zone + ".zone", "text/plain; charset=utf-8", []byte(b.String()), nil
	case ExportCSV:
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		_ = w.Write([]string{"name", "type", "ttl", "data"})
		for _, r := range e.rows(noSOANS) {
			_ = w.Write([]string{csvSafe(r.Name), r.Type, fmt.Sprint(r.TTL), csvSafe(r.Data)})
		}
		w.Flush()
		return e.Zone + ".csv", "text/csv; charset=utf-8", buf.Bytes(), w.Error()
	case ExportJSON:
		b, err := json.MarshalIndent(map[string]any{"zone": e.Zone, "serial": e.Serial, "from": e.From, "at": e.At, "records": e.rows(noSOANS)}, "", "  ")
		return e.Zone + ".json", "application/json", b, err
	}
	return "", "", nil, invalid("export format must be zone, csv or json")
}

// csvSafe keeps a spreadsheet from running a cell as a formula (a TXT record
// is someone else's text).
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
